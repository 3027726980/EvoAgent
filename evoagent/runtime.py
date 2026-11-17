# 定义工具调用协议和可重试的节点运行时，供审查流程复用。
"""EvoAgent's dependency-free durable workflow runtime and tool registry.

The runtime deliberately separates orchestration from agent behaviour:

* ``AgentRuntime`` executes named nodes with budgets, retry policy, cancellation
  checks and application-owned checkpoints.
Tool-using model loops live in ``agentic_core.BoundedRole``. Persistence remains
in the application store so a worker restart does not depend on a
framework-owned checkpoint format.
"""
from contextlib import nullcontext
from dataclasses import dataclass, field
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


class RuntimeBudgetExceeded(RuntimeError):
    """The configured step or wall-clock budget was exhausted."""


class RuntimeCancelled(RuntimeError):
    """The owning task requested cancellation."""


class ToolProtocolError(RuntimeError):
    """A tool request does not match the registered tool contract."""


# 将供模型读取的工具描述与实际执行函数封装在一起。
@dataclass(frozen=True)
class AgentTool:
    name: str
    description: str
    parameters: Dict[str, Any]
    handler: Callable[..., Any]

    # 返回工具名称、说明和参数定义，供模型选择工具。
    def catalog_entry(self) -> Dict[str, Any]:
        return {
            "name": self.name, "description": self.description,
            "parameters": self.parameters,
        }


class ToolRegistry:
    """Explicit tool catalog with JSON-schema-like argument validation."""

    # 初始化工具名称索引，并经统一的注册校验导入已有工具。
    def __init__(self, tools: Iterable[AgentTool] = ()):
        self._tools: Dict[str, AgentTool] = {}
        # 将初始工具逐个通过统一的重名和名称校验注册。
        for tool in tools:
            self.register(tool)

    # 拒绝空名称和重名，保证每次工具调用只对应一个处理函数。
    def register(self, tool: AgentTool) -> None:
        # 拒绝空名称和重复注册，保持名称到处理函数的唯一映射。
        if not tool.name or tool.name in self._tools:
            raise ValueError("tool names must be non-empty and unique")
        self._tools[tool.name] = tool

    # 返回排序后的工具名称，便于执行记录稳定对照。
    def names(self) -> List[str]:
        return sorted(self._tools)

    # 将工具按名称序列化成模型可读的目录。
    def catalog(self) -> List[Dict[str, Any]]:
        return [self._tools[name].catalog_entry() for name in self.names()]

    # 调用入口按名称查找工具，并在执行前校验参数。
    def invoke(self, name: str, arguments: Dict[str, Any]) -> Any:
        tool = self._tools.get(name)
        # 模型请求未登记工具时在执行前拒绝。
        if tool is None:
            raise ToolProtocolError("unknown agent tool: %s" % name)
        self._validate(tool.parameters, arguments)
        return tool.handler(**arguments)

    # 检查参数对象、必填和额外字段，以及声明的类型和数值边界。
    @staticmethod
    def _validate(schema: Dict[str, Any], arguments: Dict[str, Any]) -> None:
        # 参数必须是对象，才能按字段校验和传给处理函数。
        if not isinstance(arguments, dict):
            raise ToolProtocolError("tool arguments must be an object")
        properties = dict(schema.get("properties") or {})
        required = set(schema.get("required") or [])
        missing = required.difference(arguments)
        # 缺少必填字段时报告具体字段。
        if missing:
            raise ToolProtocolError(
                "missing required tool arguments: %s" % ", ".join(sorted(missing))
            )
        # 定义禁止额外参数时，比较请求键与允许字段。
        if schema.get("additionalProperties", False) is False:
            unknown = set(arguments).difference(properties)
            # 未声明的字段不传给工具处理函数。
            if unknown:
                raise ToolProtocolError(
                    "unknown tool arguments: %s" % ", ".join(sorted(unknown))
                )
        expected_types = {
            "string": str, "integer": int, "number": (int, float),
            "boolean": bool, "object": dict, "array": list,
        }
        # 逐个参数检查声明的类型与数值范围。
        for key, value in arguments.items():
            spec = properties.get(key) or {}
            expected = expected_types.get(spec.get("type"))
            # 类型不匹配时拒绝调用，数值定义也拒绝 Python 布尔值。
            if expected and (not isinstance(value, expected) or (
                spec.get("type") in {"integer", "number"} and isinstance(value, bool)
            )):
                raise ToolProtocolError(
                    "tool argument %s must be %s" % (key, spec.get("type"))
                )
            # 只有数值类型才应用最小值和最大值约束。
            if isinstance(value, (int, float)):
                # 小于工具定义的最小值时报告参数错误。
                if "minimum" in spec and value < spec["minimum"]:
                    raise ToolProtocolError("tool argument %s is below minimum" % key)
                # 大于工具定义的最大值时报告参数错误。
                if "maximum" in spec and value > spec["maximum"]:
                    raise ToolProtocolError("tool argument %s exceeds maximum" % key)


# 描述单个节点及它的持久化和重试策略。
@dataclass(frozen=True)
class RuntimeNode:
    name: str
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    retries: Optional[int] = None
    checkpoint: bool = True


@dataclass(frozen=True)
class RuntimeEvent:
    kind: str
    node: str
    step: int
    attempt: int = 0
    detail: Dict[str, Any] = field(default_factory=dict)


class AgentRuntime:
    """Execute a bounded node graph without a third-party orchestration engine."""

    # 校验节点步数、超时和重试配置，建立运行时默认预算。
    def __init__(
        self, max_steps: int = 8, timeout_seconds: int = 120,
        node_retries: int = 0,
    ):
        # 步数预算至少要允许执行一个节点。
        if max_steps < 1:
            raise ValueError("runtime max_steps must be at least 1")
        # 节点运行必须有大于零的超时预算。
        if timeout_seconds < 1:
            raise ValueError("runtime timeout_seconds must be at least 1")
        # 允许禁用重试，重试次数不能为负数。
        if node_retries < 0:
            raise ValueError("runtime node_retries cannot be negative")
        self.max_steps = max_steps
        self.timeout_seconds = timeout_seconds
        self.node_retries = node_retries

    # 依次执行节点，合并各节点输出为状态，并记录可用于恢复的检查点。
    def execute(
        self, initial_state: Dict[str, Any], nodes: Iterable[RuntimeNode],
        task_id: str = "", checkpoint_store=None,
        cancel_check: Optional[Callable[[], bool]] = None,
        event_sink: Optional[Callable[[RuntimeEvent], None]] = None,
        span_factory: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
        non_retryable: Tuple[type, ...] = (ValueError, RuntimeCancelled, RuntimeBudgetExceeded),
    ) -> Dict[str, Any]:
        state = dict(initial_state)
        started = time.monotonic()
        steps = 0
        checkpoints = (
            checkpoint_store.load_checkpoints(task_id)
            if checkpoint_store is not None and task_id else {}
        )

        # 将节点状态与附带信息交给可选的事件接收方。
        def emit(kind: str, node: str, attempt: int = 0, **detail) -> None:
            # 只在接入了事件接收方时构造并发送运行事件。
            if event_sink:
                event_sink(RuntimeEvent(kind, node, steps, attempt, detail))

        # 在每次节点执行前检查取消标志和当前预算。
        def guard(node: str) -> None:
            # 每次执行前检查取消标志，记录取消事件后终止。
            if cancel_check and cancel_check():
                emit("cancelled", node)
                raise RuntimeCancelled("Task was cancelled")
            # 达到步数或时间上限时停止后续执行和重试。
            if steps >= self.max_steps or time.monotonic() - started > self.timeout_seconds:
                emit("budget_exhausted", node)
                raise RuntimeBudgetExceeded("task execution budget exceeded")

        # 已完成节点直接合并保存的输出，后续节点从同一状态继续。
        for node in nodes:
            cached = checkpoints.get(node.name) if node.checkpoint else None
            # 已完成节点直接合并保存的输出，跳过重复执行。
            if cached and cached.get("status") == "completed":
                output = dict(cached.get("state") or {})
                state.update(output)
                emit("checkpoint_restored", node.name, int(cached.get("attempt", 0)))
                continue

            retries = self.node_retries if node.retries is None else node.retries
            previous_attempt = int((cached or {}).get("attempt", 0))
            last_error: Optional[Exception] = None
            # 每次执行前重新检查共享步数、耗时和取消条件，重试同样消耗预算。
            for offset in range(1, retries + 2):
                guard(node.name)
                steps += 1
                attempt = previous_attempt + offset
                emit("node_started", node.name, attempt)
                # 执行当前节点，验证输出后保存完成状态和追踪事件。
                try:
                    attrs = {
                        "task_id": task_id, "node": node.name,
                        "attempt": attempt, "runtime_step": steps,
                    }
                    context = (
                        span_factory("runtime.%s" % node.name, attrs)
                        if span_factory else nullcontext()
                    )
                    with context:
                        output = node.handler(state) or {}
                    # 节点输出需要合并进任务状态，必须返回字典。
                    if not isinstance(output, dict):
                        raise TypeError("runtime node %s must return a dict" % node.name)
                    state.update(output)
                    # 节点允许持久化且有任务 ID 和存储时，记录完成的状态。
                    if checkpoint_store is not None and task_id and node.checkpoint:
                        checkpoint_store.save_checkpoint(
                            task_id, node.name, output, "completed", attempt
                        )
                    emit("node_completed", node.name, attempt, output_keys=sorted(output))
                    last_error = None
                    break
                # 取消和预算耗尽等终止信号交给上层落库。
                except non_retryable:
                    raise
                # 保存节点失败的错误与检查点，之后按剩余预算判断能否重试。
                except Exception as exc:
                    last_error = exc
                    # 可持久化节点执行失败时记录错误和尝试次数，供下次恢复。
                    if checkpoint_store is not None and task_id and node.checkpoint:
                        checkpoint_store.save_checkpoint(
                            task_id, node.name, {}, "failed", attempt, str(exc)
                        )
                    emit(
                        "node_failed", node.name, attempt,
                        error=str(exc)[:1000], will_retry=offset <= retries,
                    )
            # 所有可重试尝试耗尽时抛出最后一次执行异常。
            if last_error is not None:
                raise last_error
        return state
