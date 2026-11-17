# 定义任务状态、严重级别和报告数据结构，供审查、存储及 API 共用。
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class TaskState(str, Enum):
    PENDING = "PENDING"
    PLANNING = "PLANNING"
    EXECUTING = "EXECUTING"
    REVIEWING = "REVIEWING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ComponentKind(str, Enum):
    """Product-level component taxonomy; names describe behavior, not branding."""

    LLM_AGENT = "llm-agent"
    TOOL_SCANNER = "tool-scanner"
    GATE = "gate"


# 使用新文件中的行号，供规则扫描和证据校验对齐定位。
@dataclass
class ChangedLine:
    path: str
    line: int
    content: str


# 保存问题定位、修复建议和验证依据，含协作裁决与门禁结果。
@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    explanation: str
    path: str
    line: int
    evidence: str
    fix: str
    test: str
    # 门禁结合置信度、工具引用和调用链判断问题能否发布。
    confidence: float = 0.8
    evidence_refs: List[Dict[str, Any]] = field(default_factory=list)
    call_chain: List[Dict[str, Any]] = field(default_factory=list)
    source: str = "unknown"
    gate: Dict[str, Any] = field(default_factory=dict)
    # CWE 是跨审查器评测标识。rule_id 可保留各审查器自己的规则标签。
    cwe: Optional[str] = None

    # 将 Finding 转为接口和存储使用的普通字典，严重级别使用协议值。
    def to_dict(self) -> Dict[str, Any]:
        value = asdict(self)
        value["severity"] = self.severity.value
        return value


# 将审查结果与运行模式、组件和执行统计一并持久化。
@dataclass
class ReviewReport:
    repository: str
    pull_request: Optional[int]
    summary: str
    risk: str
    findings: List[Finding] = field(default_factory=list)
    files_reviewed: List[str] = field(default_factory=list)
    reviewer: str = "local-rules"
    # 分开记录角色协作、模式解析、组件类别和实际调用统计。
    collaboration: Dict[str, Any] = field(default_factory=dict)
    run_mode: Dict[str, Any] = field(default_factory=dict)
    components: List[Dict[str, Any]] = field(default_factory=list)
    execution: Dict[str, Any] = field(default_factory=dict)

    # 将嵌套问题与执行摘要展开为可直接序列化的报告。
    def to_dict(self) -> Dict[str, Any]:
        return {
            "repository": self.repository,
            "pull_request": self.pull_request,
            "summary": self.summary,
            "risk": self.risk,
            "findings": [item.to_dict() for item in self.findings],
            "files_reviewed": self.files_reviewed,
            "reviewer": self.reviewer,
            "collaboration": self.collaboration,
            "run_mode": self.run_mode,
            "components": self.components,
            "execution": self.execution,
        }


@dataclass
class TraceEvent:
    step: int
    state: TaskState
    message: str
    created_at: str

    # 将轨迹中的状态枚举转换为持久化字符串。
    def to_dict(self) -> Dict[str, Any]:
        value = asdict(self)
        value["state"] = self.state.value
        return value
