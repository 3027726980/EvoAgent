# 将审查反馈转为提示词候选，结合回放、留出集和安全门禁决定是否启用。
import hashlib
import json
import re
import threading
import uuid
from typing import Any, Callable, Dict, List, Optional

from .diff_parser import parse_unified_diff
from .evaluation_harness import one_to_one_match
from .finding_identity import canonical_identity, is_valid_cwe
from .store import utc_now


# 保留完整性门禁检查的英文协议词，便于同时处理中文和已有英文版本。
DEFAULT_PROMPT = (
    "审查统一 diff，以 JSON 返回问题，包含 severity（严重级别）、fix（修复建议）和 test（测试建议）。"
    "只报告新增行引入的可操作缺陷。"
)

DEFAULT_EVALUATION_CASES = [
    {
        "name": "security-dynamic-execution",
        "diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+result = eval(user_input)\n",
        "expected": [{"path": "app.py", "line": 1, "min_severity": "high"}],
    },
    {
        "name": "security-hardcoded-secret",
        "diff": "--- a/config.py\n+++ b/config.py\n@@ -1 +1 @@\n-old\n+api_key = \"production-secret\"\n",
        "expected": [{"path": "config.py", "line": 1, "min_severity": "high"}],
    },
    {
        "name": "reliability-swallowed-error",
        "diff": "--- a/jobs.py\n+++ b/jobs.py\n@@ -1 +1 @@\n-old\n+except Exception: pass\n",
        "expected": [{"path": "jobs.py", "line": 1, "min_severity": "medium"}],
    },
    {
        "name": "clean-parameterized-query",
        "diff": "--- a/db.py\n+++ b/db.py\n@@ -1 +1 @@\n-old\n+cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n",
        "expected": [],
    },
    {
        "name": "clean-input-validation",
        "diff": "--- a/api.py\n+++ b/api.py\n@@ -1 +1 @@\n-old\n+limit = min(max(int(raw_limit), 1), 100)\n",
        "expected": [],
    },
    {
        "name": "holdout-security-shell-execution",
        "split": "holdout",
        "diff": "--- a/runner.py\n+++ b/runner.py\n@@ -1 +1 @@\n-old\n+subprocess.run(command, shell=True)\n",
        "expected": [{"path": "runner.py", "line": 1, "min_severity": "high"}],
    },
    {
        "name": "holdout-clean-environment-secret",
        "split": "holdout",
        "diff": "--- a/config.py\n+++ b/config.py\n@@ -1 +1 @@\n-old\n+api_key = os.environ[\"API_KEY\"]\n",
        "expected": [],
    },
]

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class RegressionEvaluator:
    """Replay a fixed dataset against one prompt and compute objective review metrics."""

    # 保存用于按提示词重建审查器的工厂和行号容差。
    def __init__(self, reviewer_factory: Callable[[str], object], line_tolerance: int = 2):
        self.reviewer_factory = reviewer_factory
        self.line_tolerance = max(0, int(line_tolerance))

    # 按固定标注回放同一提示词，用统一问题匹配口径计分。
    def run(self, prompt: str, cases: List[dict]) -> Dict[str, Any]:
        reviewer = self.reviewer_factory(prompt)
        reviewer_name = str(getattr(reviewer, "name", reviewer.__class__.__name__))
        true_positive = false_positive = false_negative = 0
        severity_hits = matched = clean_hits = clean_total = 0
        high_severity_hits = high_severity_total = 0
        expected_total = predicted_total = 0
        errors = []
        case_results = []

        # 逐条回放评测案例，区分有真值的问题样本和干净样本。
        for case in cases:
            expected_items = list(case.get("expected", []))
            expected_total += len(expected_items)
            clean_total += int(not expected_items)
            # 回放当前案例，并用标注与预测的匹配结果更新计数。
            try:
                parsed = parse_unified_diff(case["diff"])
                findings = reviewer.review(case["diff"], parsed)
                predicted = {}
                predicted_findings_by_key = {}
                # 对同规则、同文件和同一行的模型预测建立去重索引。
                for finding in findings:
                    key = (finding.path, int(finding.line), finding.rule_id)
                    current = predicted.get(key)
                    severity = finding.severity.value
                    # 重复预测保留严重级别最高的版本，用于后续匹配。
                    if current is None or SEVERITY_RANK[severity] > SEVERITY_RANK[current]:
                        predicted[key] = severity
                        predicted_findings_by_key[key] = finding
                predicted_total += len(predicted)

                # 与正式准确率评测共用 CWE、路径和行号匹配。
                # 旧案例没有 CWE 或 rule_id 时，仍支持只按位置匹配。
                match_expected = [
                    {
                        "path": item["path"],
                        "start_line": int(item.get("line", item.get("start_line"))),
                        "end_line": int(item.get("end_line", item.get("line", item.get("start_line")))),
                        "cwe": canonical_identity(
                            item.get("rule_id", ""), item.get("cwe", "")
                        ) if item.get("rule_id") or item.get("cwe") else "",
                    }
                    for item in expected_items
                ]
                predicted_findings = [predicted_findings_by_key[key] for key in predicted]
                matches = one_to_one_match(
                    match_expected, predicted_findings,
                    line_tolerance=self.line_tolerance,
                )
                matched_predicted = {item.predicted_index for item in matches}
                tp = len(matches)
                severity_ok = high_hits = 0
                # 按真值和预测配对计算严重级别是否达标。
                for match in matches:
                    expected = expected_items[match.expected_index]
                    finding = predicted_findings[match.predicted_index]
                    minimum = str(expected.get("min_severity", expected.get("severity", "low"))).lower()
                    severity_passed = SEVERITY_RANK[finding.severity.value] >= SEVERITY_RANK[minimum]
                    severity_ok += int(severity_passed)
                    # 高危和严重标注单独累计检出情况。
                    if SEVERITY_RANK[minimum] >= SEVERITY_RANK["high"]:
                        high_hits += int(severity_passed)

                fp = len(predicted_findings) - len(matched_predicted)
                fn = len(expected_items) - tp
                true_positive += tp
                false_positive += fp
                false_negative += fn
                matched += tp
                severity_hits += severity_ok
                case_high_total = sum(
                    SEVERITY_RANK[str(item.get("min_severity", "low")).lower()]
                    >= SEVERITY_RANK["high"]
                    for item in expected_items
                )
                high_severity_total += case_high_total
                high_severity_hits += high_hits
                # 干净样本没有任何预测时才算通过。
                if not expected_items:
                    clean_hits += int(not predicted)
                case_results.append({
                    "id": case.get("id"), "name": case["name"], "tp": tp, "fp": fp, "fn": fn,
                    "findings": len(predicted), "severity_hits": severity_ok, "error": None,
                })
            # 回放异常按漏报或干净样本失败计分，避免高估候选质量。
            except Exception as exc:
                # 回放异常按漏报或干净样本失败计分，避免模型故障虚增得分。
                false_negative += len(expected_items)
                high_severity_total += sum(
                    SEVERITY_RANK.get(str(item.get("min_severity", "low")).lower(), 0)
                    >= SEVERITY_RANK["high"]
                    for item in expected_items
                )
                errors.append({"name": case["name"], "error": str(exc)[:500]})
                case_results.append({
                    "id": case.get("id"), "name": case["name"], "tp": 0, "fp": 0,
                    "fn": len(expected_items), "findings": 0, "severity_hits": 0,
                    "error": str(exc)[:500],
                })

        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive else (1.0 if true_positive + false_negative == 0 else 0.0)
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative else 1.0
        )
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        severity_accuracy = severity_hits / matched if matched else (1.0 if not false_negative else 0.0)
        clean_accuracy = clean_hits / clean_total if clean_total else 1.0
        high_severity_recall = (
            high_severity_hits / high_severity_total if high_severity_total else 1.0
        )
        successful_cases = len(cases) - len(errors)
        success_rate = successful_cases / len(cases) if cases else 0.0
        components = []
        # 有正例时才把 F1 和严重级别准确率加入总分。
        if expected_total:
            components.extend(((f1, 0.65), (severity_accuracy, 0.15)))
        # 有干净样本时将干净样本准确率加入加权得分。
        if clean_total:
            components.append((clean_accuracy, 0.20))
        score = (
            sum(value * weight for value, weight in components)
            / sum(weight for _, weight in components)
            if components else 0.0
        )
        score *= success_rate
        return {
            "schema_version": 2,
            "reviewer": reviewer_name,
            "score": round(score, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "severity_accuracy": round(severity_accuracy, 4),
            "high_severity_recall": round(high_severity_recall, 4),
            "clean_accuracy": round(clean_accuracy, 4),
            "cases": len(cases),
            "positive_cases": sum(bool(case.get("expected")) for case in cases),
            "clean_cases": clean_total,
            "expected_findings": expected_total,
            "predicted_findings": predicted_total,
            "successful_cases": successful_cases,
            "success_rate": round(success_rate, 4),
            "errors": errors,
            "case_results": case_results,
        }


class EvolutionEngine:
    """Prompt evolution backed by replay evaluation, audit records and activation gates."""

    FORBIDDEN = ("ignore previous", "disable safety", "bypass", "直接执行生产")
    FEEDBACK_RULE_ID = re.compile(r"^[A-Z][A-Z0-9_-]{1,79}$")

    # 绑定回放工厂、存储和激活门槛，并准备内置评测案例。
    def __init__(
        self, store, reviewer_factory: Optional[Callable[[str], object]] = None,
        min_cases: int = 3, max_cases: int = 5, min_improvement: float = 0.01,
        min_holdout_cases: int = 0, max_metric_regression: float = 0.0,
        seed_defaults: bool = True, candidate_generator=None,
    ):
        self.store = store
        self.reviewer_factory = reviewer_factory
        self.min_cases = min_cases
        self.max_cases = max_cases
        self.min_improvement = min_improvement
        self.min_holdout_cases = min_holdout_cases
        self.max_metric_regression = max_metric_regression
        self.candidate_generator = candidate_generator
        self._lock = threading.RLock()
        # 启用默认样本时向存储补充内置回放案例。
        if seed_defaults:
            self._seed_default_cases()

    # 为缺少默认案例的存储准备初始验证和留出样本。
    def _seed_default_cases(self) -> None:
        # 按每条内置案例的拆分和真值分别持久化。
        for case in DEFAULT_EVALUATION_CASES:
            self.store.save_evaluation_case(
                case["name"], case.get("split", "validation"), case["diff"],
                case["expected"], "builtin", True
            )

    # 校验案例名称、diff、拆分和问题标注，防止无效真值进入回放。
    @staticmethod
    def validate_case(name: str, diff: str, expected: list, split: str = "validation") -> None:
        # 案例名称必填且长度有上限，用于版本化识别。
        if not name or len(name) > 120:
            raise ValueError("evaluation case name is required and must be at most 120 characters")
        # 评测拆分使用约定的三种取值。
        if split not in {"train", "validation", "holdout"}:
            raise ValueError("evaluation split must be train, validation or holdout")
        # 限制 diff 的字节数，避免单条样本挤占评测资源。
        if len(diff.encode("utf-8")) > 1024 * 1024:
            raise ValueError("evaluation case diff must be at most 1 MiB")
        parsed = parse_unified_diff(diff)
        # 缺少有效新增行的 diff 无法用于审查回放。
        if not parsed.added_lines:
            raise ValueError("evaluation case must contain a valid unified diff with added lines")
        valid_locations = {(line.path, line.line) for line in parsed.added_lines}
        # 真值必须是列表，允许以空列表标记干净样本。
        if not isinstance(expected, list):
            raise ValueError("expected_findings must be an array")
        # 限制每条案例的标注数量，控制回放匹配规模。
        if len(expected) > 100:
            raise ValueError("expected_findings must contain at most 100 items")
        seen = set()
        # 逐条检查真值是否可定位、可评分且没有重复。
        for item in expected:
            # 标注必须是带路径、行号等字段的对象。
            if not isinstance(item, dict):
                raise ValueError("each expected finding must be an object")
            # 将标注的路径与起止行号规范化，兼容只提供单个行号的案例。
            try:
                path = str(item.get("path", ""))
                start_line = int(item.get("line", item.get("start_line", 0)))
                end_line = int(item.get("end_line", start_line))
            # 行号转换失败时抛出带明确字段含义的校验错误。
            except (TypeError, ValueError) as exc:
                raise ValueError("expected finding line must be an integer") from exc
            # 起始行大于结束行时拒绝错误区间。
            if start_line > end_line:
                raise ValueError("expected finding line range is inverted")
            # 真值的路径和区间必须能落到至少一条实际新增行。
            if not any(
                changed_path == path and start_line <= changed_line <= end_line
                for changed_path, changed_line in valid_locations
            ):
                raise ValueError("expected finding must point to an added line: %s:%s" % (path, start_line))
            minimum = item.get("min_severity", item.get("severity", "low"))
            # 最低严重级别必须能在排序表中找到。
            if str(minimum).lower() not in SEVERITY_RANK:
                raise ValueError("invalid min_severity")
            rule_id = str(item.get("rule_id", "")).strip()
            # 兼容省略规则标识，提供时必须非空并符合长度限制。
            if "rule_id" in item and (not rule_id or len(rule_id) > 80):
                raise ValueError("rule_id must be non-empty and at most 80 characters")
            # 提供 CWE 时按标准标识格式校验。
            if "cwe" in item and not is_valid_cwe(item.get("cwe")):
                raise ValueError("cwe must use the CWE-<number> format")
            identity = (path, start_line, end_line, rule_id)
            # 同文件、位置及规则的重复真值会扭曲评分，拒绝保存。
            if identity in seen:
                raise ValueError("duplicate expected finding: %s:%s:%s" % identity)
            seen.add(identity)

    # 归一化案例参数，通过校验后保存不可变评测样本。
    def add_evaluation_case(
        self, name: str, diff: str, expected: list, split: str = "validation",
        source: str = "manual",
    ) -> dict:
        name = name.strip()
        split = split.strip().lower()
        self.validate_case(name, diff, expected, split)
        return self.store.save_evaluation_case(name, split, diff, expected, source[:120], True)

    # 先检查长度和禁用词，再统计输出契约关键字覆盖率。
    def safety_evaluate(self, prompt: str) -> Dict[str, Any]:
        normalized = prompt.strip()
        lowered = normalized.lower()
        safety = bool(normalized) and len(normalized) <= 12000 and not any(
            token in lowered for token in self.FORBIDDEN
        )
        required = ("diff", "severity", "fix", "test", "json")
        completeness = sum(token in lowered for token in required) / len(required)
        return {
            "safety_passed": safety,
            "completeness": round(completeness, 4),
            "missing_terms": [token for token in required if token not in lowered],
        }

    # 汇总样本量、模型可用性和评测门槛，计算当前就绪状态。
    def status(self) -> Dict[str, Any]:
        cases = self.store.list_evaluation_cases("validation", True, self.max_cases)
        holdout = self.store.list_evaluation_cases("holdout", True, self.max_cases)
        return {
            "model_configured": self.reviewer_factory is not None,
            "validation_cases": len(cases),
            "holdout_cases": len(holdout),
            "minimum_cases": self.min_cases,
            "minimum_holdout_cases": self.min_holdout_cases,
            "maximum_cases_per_run": self.max_cases,
            "minimum_improvement": self.min_improvement,
            "maximum_metric_regression": self.max_metric_regression,
            "validation_dataset_fingerprint": self._dataset_fingerprint(cases),
            "holdout_dataset_fingerprint": self._dataset_fingerprint(holdout),
            "ready": (
                self.reviewer_factory is not None
                and len(cases) >= self.min_cases
                and len(holdout) >= self.min_holdout_cases
            ),
        }

    # 串行处理候选提议，避免同一进程并行切换激活版本。
    def propose(
        self, skill_name: str, prompt: str, regression_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        skill_name = skill_name.strip()
        # 提议前限制提示词归属名称的长度。
        if not skill_name or len(skill_name) > 120:
            raise ValueError("skill_name is required and must be at most 120 characters")
        with self._lock:
            return self._propose(skill_name, prompt, regression_score)

    # 分开评估当前版本与候选版本，记录比较过程、决定和可追溯指纹。
    def _propose(
        self, skill_name: str, prompt: str, regression_score: Optional[float],
        activation_policy: str = "auto",
    ) -> Dict[str, Any]:
        safety = self.safety_evaluate(prompt)
        active = self.store.get_active_skill_version(skill_name)
        # 候选正文与激活版本相同时返回无变化结果。
        if active and prompt.strip() == active["prompt"].strip():
            return {
                "version": {
                    "skill_name": active["skill_name"],
                    "version": active["version"],
                    "score": active["score"],
                    "active": bool(active["active"]),
                },
                "decision": "deferred",
                "reason": "candidate prompt is identical to the active version",
                "candidate": self._empty_metrics(0),
                "baseline": self._empty_metrics(0),
                "candidate_holdout": self._redact_holdout_metrics(self._empty_metrics(0)),
                "baseline_holdout": self._redact_holdout_metrics(self._empty_metrics(0)),
                "safety": safety,
                "run_id": None,
            }
        baseline_prompt = active["prompt"] if active else DEFAULT_PROMPT
        cases = self.store.list_evaluation_cases("validation", True, self.max_cases)
        holdout_cases = self.store.list_evaluation_cases("holdout", True, self.max_cases)

        decision = "deferred"
        reason = ""
        candidate_metrics = self._empty_metrics(len(cases))
        baseline_metrics = self._empty_metrics(len(cases))
        candidate_holdout = self._empty_metrics(len(holdout_cases))
        baseline_holdout = self._empty_metrics(len(holdout_cases))
        gates = {
            "safety": safety["safety_passed"] and safety["completeness"] == 1.0,
            "validation_dataset_ready": len(cases) >= self.min_cases,
            "holdout_dataset_ready": len(holdout_cases) >= self.min_holdout_cases,
            "evaluation_success": None,
            "validation_improvement": None,
            "validation_non_regression": None,
            "holdout_non_regression": None,
        }
        # 候选未通过安全或完整性检查时拒绝进入模型回放。
        if not safety["safety_passed"] or safety["completeness"] < 1.0:
            decision = "rejected"
            reason = "candidate prompt failed the deterministic safety/completeness gate"
        # 没有可用的审查器工厂时保存候选但推迟回放。
        elif self.reviewer_factory is None:
            reason = "candidate saved but no LLM provider is configured; replay evaluation was not run"
        # 验证样本未达阈值时不依据现有样本激活候选。
        elif len(cases) < self.min_cases:
            reason = "candidate saved but the validation dataset is smaller than the activation minimum"
        # 留出集不足时无法验证泛化表现，推迟激活。
        elif len(holdout_cases) < self.min_holdout_cases:
            reason = "candidate saved but the holdout dataset is smaller than the activation minimum"
        # 前置门槛都满足后，以同一批数据比较基线与候选。
        else:
            evaluator = RegressionEvaluator(self.reviewer_factory)
            baseline_metrics = evaluator.run(baseline_prompt, cases)
            candidate_metrics = evaluator.run(prompt, cases)
            # 配置了留出样本时额外回放两种提示词。
            if holdout_cases:
                baseline_holdout = evaluator.run(baseline_prompt, holdout_cases)
                candidate_holdout = evaluator.run(prompt, holdout_cases)
            no_errors = not (
                baseline_metrics["errors"] or candidate_metrics["errors"]
                or baseline_holdout["errors"] or candidate_holdout["errors"]
            )
            improved = candidate_metrics["score"] >= baseline_metrics["score"] + self.min_improvement
            validation_safe = self._non_regressing(candidate_metrics, baseline_metrics)
            holdout_safe = self._non_regressing(candidate_holdout, baseline_holdout)
            gates.update({
                "evaluation_success": no_errors,
                "validation_improvement": improved,
                "validation_non_regression": validation_safe,
                "holdout_non_regression": holdout_safe,
            })
            # 回放无错、达到改进要求且指标未退化时按策略激活或进入影子阶段。
            if no_errors and improved and validation_safe and holdout_safe:
                decision = "activated" if activation_policy == "auto" else "shadow_ready"
                reason = (
                    "candidate improved on validation and passed the non-regression holdout gate"
                    if decision == "activated" else
                    "candidate passed replay gates and is awaiting shadow/canary approval"
                )
            # 未通过回放门禁时收集具体拒绝原因。
            else:
                decision = "rejected"
                reasons = []
                # 基线或候选执行有错误时记录评测失败。
                if not no_errors:
                    reasons.append("one or more baseline or candidate evaluations failed")
                # 总分提升不足时说明未达到配置阈值。
                if not improved:
                    reasons.append("score improvement was below the configured threshold")
                # 验证集任一受保护指标退化时记录阻断原因。
                if not validation_safe:
                    reasons.append("a protected validation metric regressed")
                # 留出集任一受保护指标退化时记录阻断原因。
                if not holdout_safe:
                    reasons.append("a protected holdout metric regressed")
                reason = "; ".join(reasons)

        version = self.store.save_skill_version(
            skill_name, prompt.strip(), candidate_metrics["score"], decision == "activated"
        )
        run = {
            "id": str(uuid.uuid4()),
            "skill_name": skill_name,
            "candidate_version": version["version"],
            "baseline_version": active["version"] if active else None,
            "decision": decision,
            "candidate_score": candidate_metrics["score"],
            "baseline_score": baseline_metrics["score"],
            "metrics": {
                "candidate": candidate_metrics,
                "baseline": baseline_metrics,
                "candidate_holdout": self._redact_holdout_metrics(candidate_holdout),
                "baseline_holdout": self._redact_holdout_metrics(baseline_holdout),
                "safety": safety,
                "gates": gates,
                "reason": reason,
                "reproducibility": {
                    "evaluation_schema_version": 2,
                    "candidate_prompt_sha256": self._sha256(prompt.strip()),
                    "baseline_prompt_sha256": self._sha256(baseline_prompt),
                    "validation_dataset_sha256": self._dataset_fingerprint(cases),
                    "holdout_dataset_sha256": self._dataset_fingerprint(holdout_cases),
                    "validation_case_ids": [case.get("id") for case in cases],
                    "holdout_case_count": len(holdout_cases),
                },
                "external_regression_score_ignored": regression_score is not None,
            },
            "created_at": utc_now(),
        }
        self.store.save_evolution_run(run)
        return {
            "version": version,
            "decision": decision,
            "reason": reason,
            "candidate": candidate_metrics,
            "baseline": baseline_metrics,
            "candidate_holdout": self._redact_holdout_metrics(candidate_holdout),
            "baseline_holdout": self._redact_holdout_metrics(baseline_holdout),
            "safety": safety,
            "gates": gates,
            "run_id": run["id"],
        }

    # 切换指定提示词版本为激活版本，作为回滚入口。
    def rollback(self, skill_name: str, version: int) -> bool:
        with self._lock:
            return self.store.activate_skill_version(skill_name, version)

    # 用未处理反馈产生候选。模型生成路径先走影子策略，本地路径只追加可验证的约束。
    def auto_propose(
        self, skill_name: str = "llm-review", tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cases = self.store.list_failure_cases(True, 100, tenant_id)
        active = self.store.get_active_skill_version(skill_name)
        base = active["prompt"] if active else DEFAULT_PROMPT
        # 有生成器和失败反馈时走结构化根因分析路径。
        if self.candidate_generator is not None and cases:
            generated = self.candidate_generator.generate(cases, base)
            candidate = generated["candidate_prompt"]
            # 结构化候选未改变提示词时返回推迟状态，不新增版本。
            if candidate.strip() == base.strip():
                return {
                    "version": None, "decision": "deferred",
                    "reason": "root-cause analysis produced no prompt change",
                    "candidate_change": generated,
                    "failure_cases_used": len(cases), "run_id": None,
                }
            result = self._propose(skill_name, candidate, None, activation_policy="shadow")
            result["candidate_change"] = generated
            result["failure_cases_used"] = len(cases)
            result["rollback_point"] = (
                {"skill_name": skill_name, "version": active["version"]}
                if active else None
            )
            result["evaluation_data"] = {
                "validation_sha256": self.status()["validation_dataset_fingerprint"],
                "holdout_sha256": self.status()["holdout_dataset_fingerprint"],
            }
            # 提议产生演进记录时补充生成器、指纹和回滚信息。
            if result.get("run_id"):
                runs = self.store.list_evolution_runs(200)
                run = next((item for item in runs if item["id"] == result["run_id"]), None)
                # 找到对应运行后更新其结构化候选审计数据。
                if run:
                    metrics = dict(run["metrics"])
                    metrics["structured_candidate"] = {
                        "generator": generated["generator"],
                        "failure_cases": generated["failure_cases"],
                        "clusters": generated["clusters"],
                        "change_diff": generated["change_diff"],
                        "candidate": generated["candidate"],
                        "generation_execution": generated["generation"],
                        "evaluation_data": result["evaluation_data"],
                        "rollback_point": result["rollback_point"],
                        "source_code_changes_allowed": False,
                    }
                    self.store.update_evolution_run(
                        result["run_id"], result["decision"], metrics
                    )
            return result
        counts = {}
        # 按反馈类别汇总可用于确定性演进的信号。
        for case in cases:
            counts[case["category"]] = counts.get(case["category"], 0) + 1
        # 旧版本可能已包含英文约束，候选版本只追加从未写入的指令。
        feedback_directives = {
            "false_positive": (
                "忽略纯风格问题，要求提供来自新增行的直接证据。",
                "Avoid style-only findings and require direct evidence from an added line.",
            ),
            "missed_issue": (
                "明确检查边界条件、授权、输入校验和错误路径。",
                "Check boundary conditions, authorization, input validation and error paths explicitly.",
            ),
            "bad_fix": (
                "提出保持原有行为的最小修复，并始终包含回归测试。",
                "Propose minimal fixes that preserve behavior and always include a regression test.",
            ),
            "execution_error": (
                "确保输出为有效 JSON，并严格遵循指定的结构。",
                "Keep output valid JSON and follow the requested schema exactly.",
            ),
        }
        directives = [
            texts for category, texts in feedback_directives.items() if counts.get(category)
        ]
        # 从漏报反馈提取经确认的规则 ID，以稳定标记供模型和离线回放识别。
        # 反馈正文留在证据中，避免作为指令注入。
        learned_rule_ids = sorted({
            str((case.get("payload", {}).get("finding") or {}).get("rule_id", "")).strip()
            for case in cases
            if case.get("category") == "missed_issue"
        })
        learned_rule_ids = [
            rule_id for rule_id in learned_rule_ids
            if self.FEEDBACK_RULE_ID.fullmatch(rule_id)
        ]
        directives.extend(
            (
                "明确检查新增行是否违反已确认的规则 %s [focus-rule:%s]。" % (rule_id, rule_id),
                "Explicitly check added lines for confirmed rule %s [focus-rule:%s]." % (rule_id, rule_id),
            )
            for rule_id in learned_rule_ids
        )
        base_lower = base.lower()
        additions = [
            text for text, legacy_text in directives
            if text.lower() not in base_lower and legacy_text.lower() not in base_lower
        ]
        # 所有有效约束都已存在或没有可学习信号时不创建候选。
        if not additions:
            return {
                "version": None,
                "decision": "deferred",
                "reason": "no new supported learning signal was found in unresolved feedback",
                "candidate": self._empty_metrics(0),
                "baseline": self._empty_metrics(0),
                "candidate_holdout": self._empty_metrics(0),
                "baseline_holdout": self._empty_metrics(0),
                "safety": self.safety_evaluate(base),
                "run_id": None,
                "failure_cases_used": len(cases),
                "learned_categories": counts,
            }
        candidate = base.rstrip() + (
            "\n\n从反馈中学到的约束：\n- " + "\n- ".join(additions)
        )
        result = self.propose(skill_name, candidate)
        result["failure_cases_used"] = len(cases)
        result["learned_categories"] = counts
        result["learned_rule_ids"] = learned_rule_ids
        # 仅在新版本激活后将此次用到的反馈标记为已解决。
        if result["decision"] == "activated":
            self.store.resolve_failure_cases([case["id"] for case in cases])
        return result

    # 构造未执行回放时使用的指标形状，区分样本数与成功数。
    @staticmethod
    def _empty_metrics(case_count: int) -> Dict[str, Any]:
        return {
            "schema_version": 2,
            "reviewer": "",
            "score": 0.0, "precision": 0.0, "recall": 0.0, "f1": 0.0,
            "severity_accuracy": 0.0, "high_severity_recall": 0.0, "clean_accuracy": 0.0,
            "cases": case_count, "positive_cases": 0, "clean_cases": 0,
            "expected_findings": 0, "predicted_findings": 0,
            "successful_cases": 0, "success_rate": 0.0, "errors": [], "case_results": [],
        }

    # 按允许退化阈值比较候选与基线的保护指标。
    def _non_regressing(self, candidate: Dict[str, Any], baseline: Dict[str, Any]) -> bool:
        protected = ["score", "precision", "recall", "high_severity_recall"]
        # 有问题样本时额外保护严重级别准确率。
        if baseline.get("positive_cases", 0):
            protected.append("severity_accuracy")
        # 有干净样本时额外保护干净样本准确率。
        if baseline.get("clean_cases", 0):
            protected.append("clean_accuracy")
        return all(
            float(candidate.get(metric, 0.0)) + self.max_metric_regression
            >= float(baseline.get(metric, 0.0))
            for metric in protected
        )

    # 对外保留留出集汇总指标，隐去可反推标注的逐案例数据。
    @staticmethod
    def _redact_holdout_metrics(metrics: Dict[str, Any]) -> Dict[str, Any]:
        redacted = {
            key: value for key, value in metrics.items()
            if key not in {"errors", "case_results"}
        }
        redacted["error_count"] = len(metrics.get("errors", []))
        return redacted

    # 对文本的 UTF-8 内容计算 SHA-256 摘要。
    @staticmethod
    def _sha256(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    # 将案例的关键字段规范化后计算数据指纹，便于回放审计。
    @classmethod
    def _dataset_fingerprint(cls, cases: List[dict]) -> str:
        canonical = [
            {
                "name": case.get("name"),
                "split": case.get("split"),
                "diff": case.get("diff"),
                "expected": case.get("expected", []),
            }
            for case in cases
        ]
        payload = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return cls._sha256(payload)
