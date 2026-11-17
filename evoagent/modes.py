# 维护运行模式和组件分类，统一报告、管理台及评测中的表示。
"""Agentic execution mode and product component taxonomy."""
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Iterable, Optional

from .models import ComponentKind


class RunMode(str, Enum):
    AGENTIC = "agentic"

    # 将输入模式规范化为公开枚举，并拒绝不支持的取值。
    @classmethod
    def parse(cls, value: Optional[str], default: "RunMode" = None) -> "RunMode":
        fallback = default or cls.AGENTIC
        # 缺失或纯空白的模式值采用调用方提供的默认模式。
        if value is None or not str(value).strip():
            return fallback
        # 规范化模式字符串并按枚举解析。
        try:
            return cls(str(value).strip().lower())
        # 未知模式值转换为统一的输入错误。
        except ValueError as exc:
            raise ValueError("mode must be agentic") from exc


@dataclass(frozen=True)
class ModeResolution:
    requested: RunMode
    effective: RunMode
    model_configured: bool
    fallback_reason: str = ""

    # 生成模式解析的 API 表示，附带是否启用相应能力的信息。
    def to_dict(self) -> Dict[str, Any]:
        return {
            "requested": self.requested.value,
            "effective": self.effective.value,
            "model_configured": self.model_configured,
            "fallback_reason": self.fallback_reason,
        }


# 将请求模式映射为实际运行模式，并记录解析后的元数据。
def resolve_mode(requested: Optional[str], model_configured: bool) -> ModeResolution:
    selected = RunMode.parse(requested, RunMode.AGENTIC)
    unavailable = "" if model_configured else "Agentic review requires a configured model."
    return ModeResolution(selected, selected, model_configured, unavailable)


# 统一生成扫描器、模型角色和门禁的组件描述。
def component(kind: ComponentKind, name: str, enabled: bool = True, **detail) -> dict:
    return {"kind": kind.value, "name": name, "enabled": bool(enabled), **detail}


# 返回管理台和评测可用的运行模式与组件分类。
def public_taxonomy() -> Dict[str, Any]:
    return {
        "component_kinds": {
            ComponentKind.LLM_AGENT.value: (
                "Reasons from a goal, autonomously selects tools or stops, and may revise."
            ),
            ComponentKind.TOOL_SCANNER.value: (
                "Produces facts through rules, AST, Semgrep, code search or command execution."
            ),
            ComponentKind.GATE.value: (
                "Validates format, evidence, confidence and release eligibility."
            ),
        },
        "run_modes": {
            RunMode.AGENTIC.value: (
                "A Lead delegates to Security and Correctness/Reliability workers, a blind "
                "Critic verifies once, and the Lead performs final synthesis."
            ),
        },
    }
