# 以可核验的定位、工具证据和置信度筛选可发布的审查问题。
"""Deterministic finding and release gates shared by all run modes."""
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Tuple

from .diff_parser import ParsedDiff
from .models import Finding, Severity


@dataclass
class GateResult:
    accepted: List[Finding]
    rejected: List[Dict[str, Any]]
    checks: Dict[str, Any]


class FindingGate:
    STRONG_EVIDENCE_TOOLS = {
        "ast_analyze", "symbol", "git_context", "run_scanners",
        "semgrep", "bandit", "eslint", "typecheck", "test", "diff-ast-analyze",
    }

    # 设置问题发布门禁要求的最低置信度。
    def __init__(self, minimum_confidence: float = 0.55):
        self.minimum_confidence = minimum_confidence

    # 为每条问题记录通过或拒绝的原因，保留发布决定的依据。
    def apply(self, findings: Iterable[Finding], parsed: ParsedDiff) -> GateResult:
        valid_locations = {(item.path, item.line): item.content for item in parsed.added_lines}
        accepted, rejected = [], []
        counters = {"format": 0, "evidence": 0, "confidence": 0, "release": 0}
        # 对每个候选独立检查定位、证据、置信度和发布要求。
        for finding in findings:
            reasons = []
            location = (finding.path, finding.line)
            # 定位须命中新增行，且规则、标题和说明均须填写。
            if (
                location not in valid_locations or not finding.rule_id.strip()
                or not finding.title.strip() or not finding.explanation.strip()
            ):
                reasons.append("format gate: invalid location or required field")
                counters["format"] += 1

            quoted = finding.evidence.strip()
            line = valid_locations.get(location, "").strip()
            exact_line = bool(quoted and quoted in line)
            refs = [item for item in finding.evidence_refs if isinstance(item, dict)]
            valid_refs = [item for item in refs if item.get("evidence_id") and item.get("tool")]
            strong_refs = [
                item for item in valid_refs
                if str(item.get("tool")) in self.STRONG_EVIDENCE_TOOLS
            ]
            # 原文、可识别工具引用和调用链均缺失时判定证据不足。
            if not exact_line and not valid_refs and not finding.call_chain:
                reasons.append("evidence gate: no matching code, call chain or tool evidence")
                counters["evidence"] += 1
            # 高严重级别需要更强的来源支撑，例如工具证据或具体调用链。
            if finding.severity in {Severity.CRITICAL, Severity.HIGH} and not (
                strong_refs or finding.call_chain
            ):
                reasons.append(
                    "evidence gate: high-risk finding requires AST/scanner/call-chain evidence"
                )
                counters["evidence"] += 1
            # 置信度低于发布门槛时加入拦截原因。
            if finding.confidence < self.minimum_confidence:
                reasons.append("confidence gate: score below %.2f" % self.minimum_confidence)
                counters["confidence"] += 1
            # 高严重级别的问题必须给出修复和测试指引。
            if finding.severity in {Severity.CRITICAL, Severity.HIGH} and (
                not finding.fix.strip() or not finding.test.strip()
            ):
                reasons.append("release gate: high-risk finding lacks fix or test guidance")
                counters["release"] += 1

            finding.gate = {
                "passed": not reasons, "reasons": reasons,
                "exact_location_evidence": exact_line,
                "strong_evidence_count": len(strong_refs),
            }
            # 有任一门禁原因时保存完整拒绝记录，供报告解释。
            if reasons:
                rejected.append({
                    "rule_id": finding.rule_id, "path": finding.path,
                    "line": finding.line, "reasons": reasons,
                })
            # 只有各项门禁都满足的问题才进入可发布列表。
            else:
                accepted.append(finding)
        return GateResult(
            accepted, rejected,
            {
                "format": {"rejected": counters["format"]},
                "evidence": {"rejected": counters["evidence"]},
                "confidence": {
                    "minimum": self.minimum_confidence,
                    "rejected": counters["confidence"],
                },
                "release": {"rejected": counters["release"]},
                "accepted": len(accepted), "rejected": len(rejected),
            },
        )
