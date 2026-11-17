# 为审查角色提供只读仓库查询和受约束的检查工具。
"""Repository-level factual tools exposed to LLM agents through strict schemas."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import shlex
import time
from typing import Any, Dict, Iterable, List, Optional, Set

from .diff_parser import ParsedDiff
from .runtime import AgentTool, ToolRegistry
from .telemetry import ExecutionLedger


SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "dist", "build", ".venv", "venv"}
CONFIG_NAMES = {
    "package.json", "package-lock.json", "requirements.txt", "pyproject.toml",
    "poetry.lock", "Pipfile", "Dockerfile", "docker-compose.yml", ".github",
    "CODEOWNERS", "Cargo.toml", "go.mod", "pom.xml", "build.gradle",
}


# 为工具输出生成基于内容的短标识，供问题引用和门禁核对。
def _evidence(tool: str, payload: Any) -> Dict[str, Any]:
    rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return {
        "evidence_id": "%s:%s" % (
            tool, hashlib.sha256(rendered.encode("utf-8")).hexdigest()[:16]
        ),
        "tool": tool,
        "output": payload,
    }


class RepositoryToolSuite:
    # 保存原始 diff、仓库路径、任务账本与管理员配置的检查命令。
    def __init__(
        self, root: str, diff: str, parsed: ParsedDiff,
        ledger: Optional[ExecutionLedger] = None,
        test_command: str = "",
    ):
        candidate = os.path.abspath(root) if root else ""
        self.root = candidate if candidate and os.path.isdir(candidate) else ""
        self.diff = diff
        self.parsed = parsed
        self.ledger = ledger
        self.test_command = test_command

    # 判断当前审查是否有可供查询的本地检出目录。
    @property
    def repository_available(self) -> bool:
        return bool(self.root)

    # 将相对路径解析到仓库根目录，拒绝解析后越界的路径。
    def _safe_path(self, relative: str) -> str:
        # 需要文件访问的工具必须有本地仓库检出目录。
        if not self.root:
            raise ValueError("repository checkout is unavailable for this review")
        relative = str(relative).replace("\\", "/").lstrip("/")
        target = os.path.abspath(os.path.join(self.root, relative))
        # 规范化后的路径必须位于仓库根目录范围内。
        if target != self.root and not target.startswith(self.root + os.sep):
            raise ValueError("path escapes repository root")
        return target

    # 遍历时排除常见依赖和元数据目录，限制查询候选规模。
    def _files(self) -> Iterable[str]:
        # 没有检出目录时返回空文件候选。
        if not self.root:
            return []
        values = []
        # 遍历工作树，并在递归前排除依赖、缓存和元数据目录。
        for current, dirs, files in os.walk(self.root):
            dirs[:] = [item for item in dirs if item not in SKIP_DIRS]
            # 检查当前目录中的每个候选文件及其大小。
            for name in files:
                path = os.path.join(current, name)
                # 读取候选文件大小，用于筛掉超出查询上限的文件。
                try:
                    # 只把不超过两百万字节的文件加入候选列表。
                    if os.path.getsize(path) <= 2_000_000:
                        values.append(os.path.relpath(path, self.root).replace("\\", "/"))
                # 文件不可访问时跳过，继续遍历其余候选。
                except OSError:
                    continue
                # 到达全量候选上限后提前结束遍历。
                if len(values) >= 20_000:
                    return values
        return values

    # 列出仓库内可访问的文件，按数量上限返回工具证据。
    def list_repository(self, limit: int = 500) -> dict:
        files = list(self._files())[:max(1, min(int(limit), 2000))]
        return _evidence("list_repository", {
            "available": self.repository_available, "files": files,
            "truncated": len(files) >= min(int(limit), 2000),
        })

    # 在候选文件中搜索文本并返回匹配位置。
    def search_repository(self, query: str, limit: int = 50) -> dict:
        query = str(query).strip()
        # 空搜索词缺少匹配条件，直接拒绝。
        if not query:
            raise ValueError("query is required")
        hits = []
        # 逐个读取候选文件，直到收集足够的文本匹配。
        for relative in self._files():
            # 打开仓库内的候选文件并逐行检查文本匹配。
            try:
                with open(self._safe_path(relative), "r", encoding="utf-8", errors="replace") as handle:
                    # 按文件实际行号检查每行是否包含关键词。
                    for number, line in enumerate(handle, 1):
                        # 搜索忽略大小写，结果保留位置及有界代码片段。
                        if query.lower() in line.lower():
                            hits.append({"path": relative, "line": number, "content": line.rstrip()[:500]})
                            # 命中数量达到请求上限后立即返回证据。
                            if len(hits) >= max(1, min(int(limit), 200)):
                                return _evidence("search_repository", hits)
            # 单个文件读取失败时继续搜索其他文件。
            except OSError:
                continue
        return _evidence("search_repository", hits)

    # 在统一 diff 中查找匹配文本，供纯 diff 审查获取证据。
    def search_diff(self, query: str, limit: int = 50) -> dict:
        query = str(query).strip().lower()
        # diff 搜索同样要求非空关键词。
        if not query:
            raise ValueError("query is required")
        hits = [
            {"diff_line": number, "content": line[:500]}
            for number, line in enumerate(self.diff.splitlines(), 1)
            if query in line.lower()
        ][:max(1, min(int(limit), 200))]
        return _evidence("search_diff", hits)

    # 在仓库路径约束和行数上限内读取文件片段。
    def read_file(self, path: str, start_line: int = 1, end_line: int = 240) -> dict:
        start = max(1, int(start_line))
        end = min(max(start, int(end_line)), start + 499)
        target = self._safe_path(path)
        with open(target, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
        payload = {
            "path": str(path), "start_line": start, "end_line": min(end, len(lines)),
            "content": "".join(lines[start - 1:end])[:40_000],
        }
        return _evidence("read_file", payload)

    # 用新文件坐标从解析结果中查询准确的新增行。
    def changed_line(self, path: str, line: int) -> dict:
        match = next((
            item for item in self.parsed.added_lines
            if item.path == str(path) and item.line == int(line)
        ), None)
        payload = (
            {"found": True, "path": match.path, "line": match.line, "content": match.content}
            if match else {"found": False, "path": path, "line": line}
        )
        return _evidence("changed_line", payload)

    # 使用 AST 和文本线索定位符号及其上下游调用。
    def symbol(self, name: str) -> dict:
        name = str(name).strip()
        # 符号查询必须明确提供目标名称。
        if not name:
            raise ValueError("symbol name is required")
        definitions, callers, callees = [], [], []
        # 逐个解析 Python 候选文件，寻找目标的定义和调用。
        for relative in self._files():
            # 非 Python 文件不进入 AST 符号扫描。
            if not relative.endswith(".py"):
                continue
            # 读取 Python 源码并构建 AST，以定位符号定义和调用。
            try:
                target = self._safe_path(relative)
                source = Path(target).read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=relative)
            # 文件无法读取或解析时跳过该文件，不影响其他符号候选。
            except (OSError, SyntaxError):
                continue
            # 遍历 AST 节点并收集定义与调用两类证据。
            for node in ast.walk(tree):
                # 记录名称相同的函数、异步函数或类定义。
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
                    definitions.append({"path": relative, "line": node.lineno, "kind": type(node).__name__})
                    # 函数定义可以进一步查询体内调用。
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        # 扫描目标函数的子节点，定位它调用的符号。
                        for child in ast.walk(node):
                            # 仅在调用表达式中提取被调用者名称。
                            if isinstance(child, ast.Call):
                                called = (
                                    child.func.id if isinstance(child.func, ast.Name)
                                    else child.func.attr if isinstance(child.func, ast.Attribute) else ""
                                )
                                # 能解析出被调用名称时记录路径、行号和符号。
                                if called:
                                    callees.append({"path": relative, "line": child.lineno, "symbol": called})
                # 检查全文件的调用节点，寻找对目标符号的引用。
                if isinstance(node, ast.Call):
                    called = (
                        node.func.id if isinstance(node.func, ast.Name)
                        else node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    # 被调用名称与目标相同则记录调用方位置。
                    if called == name:
                        callers.append({"path": relative, "line": node.lineno})
            # 结果达到规模上限后停止继续扫描仓库。
            if len(definitions) + len(callers) > 300:
                break
        return _evidence("symbol", {
            "symbol": name, "definitions": definitions[:100],
            "callers": callers[:100], "callees": callees[:100],
        })

    # 按文件或符号名称查找相关的测试路径。
    def locate_tests(self, path: str = "", symbol: str = "") -> dict:
        tokens = {str(symbol).lower()} if symbol else set()
        # 提供文件路径时，从文件名派生测试定位关键词。
        if path:
            stem = Path(str(path)).stem.lower()
            tokens.update({stem, "test_" + stem})
        candidates = []
        # 在工作树中筛选可能包含相关测试的文件。
        for relative in self._files():
            lowered = relative.lower()
            # 文件路径不含测试命名线索时跳过。
            if "test" not in lowered and "spec" not in lowered:
                continue
            score = sum(token and token in lowered for token in tokens)
            # 路径命中检索词或未限定关键词时纳入测试候选。
            if score or not tokens:
                candidates.append({"path": relative, "relevance": score})
        candidates.sort(key=lambda item: (-item["relevance"], item["path"]))
        return _evidence("locate_tests", candidates[:100])

    # 收集常用依赖、权限与 CI 配置片段，供模型核对项目约束。
    def read_project_controls(self) -> dict:
        selected = []
        # 遍历仓库文件，筛选已知配置名和控制目录。
        for relative in self._files():
            parts = set(relative.split("/"))
            # 读取匹配的 CI、依赖或权限配置，保留有限正文。
            if Path(relative).name in CONFIG_NAMES or parts.intersection({".github", "config", "permissions"}):
                # 读取可用的项目控制文件并保留有限片段。
                try:
                    content = Path(self._safe_path(relative)).read_text(
                        encoding="utf-8", errors="replace"
                    )[:20_000]
                # 跳过不存在或无法读取的控制文件。
                except OSError:
                    continue
                selected.append({"path": relative, "content": content})
                # 最多收集四十份控制文件，避免工具结果过大。
                if len(selected) >= 40:
                    break
        return _evidence("read_project_controls", selected)

    # 解析指定文件，提取 Python AST 结构或其他语言的有限线索。
    def ast_analyze(self, path: str) -> dict:
        target = self._safe_path(path)
        source = Path(target).read_text(encoding="utf-8", errors="replace")
        # 只有 Python 源码走 AST 解析分支。
        if str(path).endswith(".py"):
            # 将仓库中的 Python 源码解析为 AST。
            try:
                tree = ast.parse(source, filename=str(path))
            # 语法错误也作为结构化分析结果返回，保留路径和错误详情。
            except SyntaxError as exc:
                return _evidence("ast_analyze", {
                    "path": path, "valid": False, "error": str(exc),
                })
            nodes = {}
            dangerous = []
            # 统计各类 AST 节点，并检查是否含需核验的调用。
            for node in ast.walk(tree):
                kind = type(node).__name__
                nodes[kind] = nodes.get(kind, 0) + 1
                # 仅从调用节点提取被调用符号。
                if isinstance(node, ast.Call):
                    called = (
                        node.func.id if isinstance(node.func, ast.Name)
                        else node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    # 将需要进一步核验的符号及位置作为 AST 线索返回。
                    if called in {"eval", "exec", "system", "Popen", "run", "loads"}:
                        dangerous.append({"symbol": called, "line": node.lineno})
            return _evidence("ast_analyze", {
                "path": path, "valid": True, "node_counts": nodes,
                "dangerous_calls": dangerous,
            })
        return _evidence("ast_analyze", {
            "path": path, "valid": None,
            "note": "Tree-sitter is not installed; non-Python AST analysis is unavailable.",
        })

    # 读取指定文件附近的 Git 历史与行级 blame。
    def git_context(self, path: str, line: int = 1) -> dict:
        target = self._safe_path(path)
        # 检出目录缺少 Git 元数据或本机未装 Git 时报告不可用。
        if not os.path.isdir(os.path.join(self.root, ".git")) or not shutil.which("git"):
            return _evidence("git_context", {"available": False, "path": path})
        commands = [
            ["git", "log", "-n", "8", "--format=%h%x09%ad%x09%s", "--date=short", "--", str(path)],
            ["git", "blame", "-L", "%d,%d" % (max(1, int(line) - 3), max(1, int(line) + 3)), "--", str(path)],
        ]
        outputs = []
        # 依次执行已构造的 Git 历史和 blame 查询。
        for command in commands:
            result = subprocess.run(
                command, cwd=self.root, capture_output=True, text=True,
                timeout=20, check=False,
            )
            outputs.append({
                "command": command[1], "returncode": result.returncode,
                "output": (result.stdout + result.stderr)[-12_000:],
            })
        return _evidence("git_context", {"available": True, "path": path, "results": outputs})

    # 调用已安装且参数固定的扫描器，记录每个检查的运行状态。
    def run_scanners(self) -> dict:
        """Run installed, fixed-command analyzers. User input never becomes a command."""
        # 无本地仓库时无法执行扫描器，返回不可用状态。
        if not self.root:
            return _evidence("run_scanners", {"available": False, "runs": []})
        specs = [
            ("semgrep", ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "."]),
            ("bandit", ["bandit", "-r", ".", "-f", "json", "-q"]),
            ("eslint", ["eslint", ".", "--format", "json"]),
            ("mypy", ["mypy", ".", "--no-error-summary"]),
            ("pyright", ["pyright", "--outputjson"]),
        ]
        runs = []
        # 逐一检查并运行受支持的固定命令扫描器。
        for name, command in specs:
            # 缺少扫描器可执行文件时记为未安装并继续。
            if not shutil.which(command[0]):
                runs.append({"name": name, "available": False})
                continue
            # 在时间限制内执行已安装的固定命令扫描器。
            try:
                result = subprocess.run(
                    command, cwd=self.root, capture_output=True, text=True,
                    timeout=90, check=False,
                    env={key: value for key, value in os.environ.items() if key in {
                        "PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TMP", "TEMP"
                    }},
                )
                runs.append({
                    "name": name, "available": True, "returncode": result.returncode,
                    "output": (result.stdout + result.stderr)[-50_000:],
                })
            # 将扫描超时记录到结果中，继续处理后续扫描器。
            except subprocess.TimeoutExpired:
                runs.append({"name": name, "available": True, "timed_out": True})
        return _evidence("run_scanners", {"available": True, "runs": runs})

    # 检查使用配置好的命令和受限环境，在临时仓库副本中执行。
    def run_repository_checks(self, kind: str = "compile") -> dict:
        """Run fixed checks in an isolated repository copy with a restricted environment."""
        kind = str(kind).strip().lower()
        # 只接受预定义的编译与测试两种检查类型。
        if kind not in {"compile", "tests"}:
            raise ValueError("kind must be compile or tests")
        # 没有仓库副本时返回检查不可用。
        if not self.root:
            return _evidence("test", {"available": False, "kind": kind})
        # 请求仓库测试但未配置命令时报告缺少配置。
        if kind == "tests" and not self.test_command:
            return _evidence("test", {
                "available": False, "kind": kind,
                "reason": "no administrator-configured test command",
            })
        with tempfile.TemporaryDirectory(prefix="evoagent-review-check-") as temp:
            checkout = os.path.join(temp, "checkout")
            shutil.copytree(
                self.root, checkout,
                ignore=shutil.ignore_patterns(*SKIP_DIRS),
            )
            command = (
                [sys.executable, "-m", "compileall", "-q", "."]
                if kind == "compile" else
                shlex.split(self.test_command, posix=os.name != "nt")
            )
            env = {
                key: value for key, value in os.environ.items()
                if key in {"PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TMP", "TEMP"}
            }
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            # 在临时工作树与受限环境内执行配置好的仓库检查。
            try:
                result = subprocess.run(
                    command, cwd=checkout, env=env, capture_output=True, text=True,
                    timeout=120, check=False,
                )
                payload = {
                    "available": True, "kind": kind,
                    "isolation": "temporary-copy+restricted-environment",
                    "network_disabled": False,
                    "returncode": result.returncode,
                    "passed": result.returncode == 0,
                    "output": (result.stdout + result.stderr)[-40_000:],
                }
            # 将执行超时转换为工具可以返回的失败证据。
            except subprocess.TimeoutExpired:
                payload = {
                    "available": True, "kind": kind,
                    "isolation": "temporary-copy+restricted-environment",
                    "network_disabled": False, "passed": False, "timed_out": True,
                }
        return _evidence("test", payload)

    # 向模型暴露当前角色允许的工具，同时记录参数、结果和耗时。
    def registry(self, role: str, allowed: Optional[Set[str]] = None) -> ToolRegistry:
        specs = {
            "list_repository": (
                "列出仓库文件。",
                {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 2000}}, "additionalProperties": False},
                self.list_repository,
            ),
            "search_repository": (
                "在整个仓库中搜索文本。",
                {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "required": ["query"], "additionalProperties": False},
                self.search_repository,
            ),
            "search_diff": (
                "在统一 diff 中搜索。",
                {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "required": ["query"], "additionalProperties": False},
                self.search_diff,
            ),
            "read_file": (
                "读取仓库文件中指定且受限的行区间。",
                {"type": "object", "properties": {"path": {"type": "string"}, "start_line": {"type": "integer", "minimum": 1}, "end_line": {"type": "integer", "minimum": 1}}, "required": ["path"], "additionalProperties": False},
                self.read_file,
            ),
            "changed_line": (
                "从 diff 中读取一条新增行。",
                {"type": "object", "properties": {"path": {"type": "string"}, "line": {"type": "integer", "minimum": 1}}, "required": ["path", "line"], "additionalProperties": False},
                self.changed_line,
            ),
            "symbol": (
                "查找符号的定义、调用方和被调用方。",
                {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"], "additionalProperties": False},
                self.symbol,
            ),
            "locate_tests": (
                "定位与路径或符号相关的测试。",
                {"type": "object", "properties": {"path": {"type": "string"}, "symbol": {"type": "string"}}, "additionalProperties": False},
                self.locate_tests,
            ),
            "read_project_controls": (
                "读取依赖、配置和权限文件。",
                {"type": "object", "properties": {}, "additionalProperties": False},
                self.read_project_controls,
            ),
            "ast_analyze": (
                "解析源码并返回 AST 中可核验的事实。",
                {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False},
                self.ast_analyze,
            ),
            "git_context": (
                "读取相关 Git 历史和 blame 上下文。",
                {"type": "object", "properties": {"path": {"type": "string"}, "line": {"type": "integer", "minimum": 1}}, "required": ["path"], "additionalProperties": False},
                self.git_context,
            ),
            "run_scanners": (
                "以固定参数运行已安装的 Semgrep、Bandit、ESLint 和类型检查器。",
                {"type": "object", "properties": {}, "additionalProperties": False},
                self.run_scanners,
            ),
            "run_repository_checks": (
                "在隔离的仓库副本中编译，或运行管理员配置的测试。",
                {"type": "object", "properties": {"kind": {"type": "string"}}, "required": ["kind"], "additionalProperties": False},
                self.run_repository_checks,
            ),
        }
        selected = allowed or set(specs)
        tools = []
        # 只为当前角色获准且已实现的工具创建注册项。
        for name in sorted(selected.intersection(specs)):
            description, schema, handler = specs[name]

            # 为当前工具绑定处理函数，在调用成功或异常时都写入执行账本。
            def wrapped(_handler=handler, _name=name, **arguments):
                started = time.monotonic()
                # 调用已绑定的工具实现，并在返回前记录成功结果。
                try:
                    value = _handler(**arguments)
                    # 有账本时登记成功结果及耗时。
                    if self.ledger:
                        self.ledger.record_tool(
                            role, _name, arguments, True,
                            int((time.monotonic() - started) * 1000), value,
                        )
                    return value
                # 记录工具的失败耗时和异常，再把异常交给角色循环生成观察。
                except Exception as exc:
                    # 有账本时登记失败原因及耗时，便于任务追踪。
                    if self.ledger:
                        self.ledger.record_tool(
                            role, _name, arguments, False,
                            int((time.monotonic() - started) * 1000), error=str(exc),
                        )
                    raise
            tools.append(AgentTool(name, description, schema, wrapped))
        return ToolRegistry(tools)
