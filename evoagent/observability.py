# 提供可选的 OpenTelemetry 追踪，以及基于持久化任务统计的告警。
"""Tracing helpers that degrade cleanly when OpenTelemetry is not installed."""
import logging
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Optional


trace_id_var: ContextVar[str] = ContextVar("trace_id", default="")
logger = logging.getLogger("evoagent")


class Observability:
    # 根据配置初始化追踪组件，初始化失败时记录可诊断的状态。
    def __init__(self, service_name: str = "evoagent", endpoint: str = ""):
        self.tracer = None
        # 加载可选追踪依赖并配置当前服务的 Tracer。
        try:
            from opentelemetry import trace
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
            provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
            # 配置 OTLP 地址时启用批量 span 导出。
            if endpoint:
                from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
                provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
            trace.set_tracer_provider(provider)
            self.tracer = trace.get_tracer(service_name)
        # 缺少可选依赖时关闭追踪，仍可使用业务服务。
        except ImportError:
            self.tracer = None

    # 未启用追踪时返回空上下文，让业务路径使用相同的调用方式。
    @contextmanager
    def span(self, name: str, trace_id: str = "", **attributes):
        token = trace_id_var.set(trace_id or trace_id_var.get())
        # 启用追踪时将当前业务操作置于新 span 的上下文中。
        if self.tracer:
            with self.tracer.start_as_current_span(name) as span:
                # 遍历调用方提供的属性，补充仓库、任务等追踪信息。
                for key, value in attributes.items():
                    # 空值不写入 span 属性。
                    if value is not None:
                        span.set_attribute(key, value)
                # 将追踪 span 交给业务代码执行。
                try:
                    yield span
                # 将业务异常写入 span，并保持异常传播。
                except Exception as exc:
                    span.record_exception(exc)
                    raise
                # 退出 span 时恢复之前的 trace ID，避免跨请求串用。
                finally:
                    trace_id_var.reset(token)
        # 未启用 Tracer 时仍进入统一的业务上下文管理。
        else:
            # 未启用追踪时仍为业务路径提供同样的上下文接口。
            try:
                yield None
            # 退出无追踪路径时恢复此前的上下文变量。
            finally:
                trace_id_var.reset(token)


class AlertManager:
    # 绑定告警存储与任务失败率阈值。
    def __init__(self, store, failure_rate: float = .2, min_samples: int = 10):
        self.store = store
        self.failure_rate = failure_rate
        self.min_samples = min_samples

    # 从任务统计检查失败率等条件，必要时写入告警。
    def evaluate(self, tenant_id: str) -> None:
        stats = self.store.dashboard_stats(tenant_id)
        # 任务样本数达到门槛后才计算失败率，降低小样本波动。
        if stats["tasks_total"] >= self.min_samples:
            rate = stats["tasks_failed"] / stats["tasks_total"]
            # 失败率超过配置阈值时持久化租户告警。
            if rate > self.failure_rate:
                self.store.create_alert(
                    tenant_id, "review-failure-rate", "critical",
                    "Review failure rate %.1f%% exceeds the %.1f%% threshold."
                    % (rate * 100, self.failure_rate * 100),
                )
