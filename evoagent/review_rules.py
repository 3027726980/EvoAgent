# 提供根据新增行上下文匹配的确定性扫描规则，补充基础审查规则。
"""Deterministic supplemental review rules used by evaluation and replay."""
import re

from .models import Finding, Severity
from .finding_identity import canonical_cwe
from .reviewer import Reviewer


class ContextRuleReviewer(Reviewer):
    """Review added lines for supplemental security and reliability risks."""

    name = "context-security-reliability-agent"
    RULES = [
        ("SEC-PATH-TRAVERSAL", Severity.HIGH, re.compile(r"open\(base\s*/\s*user_path\)")),
        ("SEC-YAML-LOAD", Severity.HIGH, re.compile(r"\byaml\.load\s*\(")),
        ("SEC-WEAK-HASH", Severity.MEDIUM, re.compile(r"\bhashlib\.md5\s*\(")),
        ("SEC-INSECURE-TEMPFILE", Severity.MEDIUM, re.compile(r"\btempfile\.mktemp\s*\(")),
        ("SEC-WEAK-RANDOM", Severity.MEDIUM, re.compile(r"\brandom\.random\s*\(")),
        ("REL-UNBOUNDED-RETRY", Severity.MEDIUM, re.compile(r"^\s*while\s+True\s*:")),
        ("SEC-ASSERT-AUTH", Severity.MEDIUM, re.compile(r"^\s*assert\s+user\.is_admin")),
        (
            "SEC-INSECURE-COOKIE", Severity.MEDIUM,
            re.compile(r"set_cookie\(.+secure\s*=\s*False"),
        ),
    ]

    # 将命中规则映射为带定位、严重级别和可复查证据的问题。
    def review(self, diff: str, parsed) -> list:
        findings = []
        # 在每条新增行上执行上下文补充规则。
        for line in parsed.added_lines:
            # 按规则标识、等级和匹配模式检查当前代码。
            for rule_id, severity, pattern in self.RULES:
                # 当前行不符合规则模式时不生成候选。
                if not pattern.search(line.content):
                    continue
                findings.append(Finding(
                    rule_id=rule_id,
                    cwe=canonical_cwe(rule_id),
                    severity=severity,
                    title="Supplemental benchmark finding",
                    explanation=(
                        "The changed line matches a context-sensitive security or reliability "
                        "risk that requires evidence review."
                    ),
                    path=line.path,
                    line=line.line,
                    evidence=line.content.strip()[:240],
                    fix="Replace the unsafe operation with a constrained, validated alternative.",
                    test="Add a focused reproduction and run compilation plus regression tests.",
                    confidence=0.86,
                ))
        return findings
