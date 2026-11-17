# 生成和回放 Agent Skill 版本，记录按租户隔离的候选、启用和回滚决定。
"""Replay-gated evolution of standard Agent Skill ``SKILL.md`` packages."""
import hashlib
import json
import re
import threading
import uuid
from typing import Any, Callable, Dict, Optional

from .diff_parser import parse_unified_diff
from .evolution import RegressionEvaluator
from .reviewer import Reviewer
from .skills import AgentSkill, SKILL_NAME
from .store import utc_now


ARTIFACT_SCHEMA_VERSION = 2
RULE_ID = re.compile(r"[A-Z][A-Z0-9_-]{1,79}")


# 用稳定的 JSON 键顺序和分隔符序列化 Skill 制品。
def _canonical_json(value: dict) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# 根据规范化的制品内容计算版本摘要。
def _sha256(value: dict) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


# 构造尚未学习项目规则时的最小中文 Skill。
def _default_skill_markdown(name: str) -> str:
    return """---
name: %s
description: 当代码变更可能涉及项目特有的故障模式时，采用根据已确认反馈生成并经回放验证的审查指引。
---

# 审查项目特有的故障模式

依据仓库证据检查当前变更。只报告新增行引入的可操作缺陷，并给出具体的修复建议和回归测试。
""" % name


# 将旧版结构化规则转换为标准 SKILL.md，并保留可定位的规则标记。
def _migrate_legacy_artifact(artifact: dict, expected_name: str) -> dict:
    name = str(artifact.get("name", expected_name)).strip().lower()
    description = str(artifact.get("description") or (
        "审查代码时应用迁移而来的项目专属指引。"
    )).replace("\n", " ").strip()
    lines = [
        "---", "name: %s" % name,
        "description: %s" % json.dumps(description, ensure_ascii=False), "---", "",
        "# 迁移后的审查指引", "",
        "对生产代码的新增行应用以下检查，并结合仓库上下文验证。", "",
    ]
    # 逐条把旧版结构化规则转换为可识别的学习段落。
    for rule in artifact.get("rules") or []:
        rule_id = str(rule.get("rule_id", "REVIEW")).strip().upper()
        match = str(rule.get("match", "")).replace("`", "'").strip()
        # 没有匹配文本的旧规则无法生成有依据的指引。
        if not match:
            continue
        lines.extend([
            "<!-- evoagent:learned:%s:start -->" % rule_id,
            "## %s" % rule_id, "",
            "检查新增代码中与 `%s` 等价的行为。" % match,
            "仅在上下文确认缺陷时，以 `%s` 为规则标识、`%s` 为严重级别报告。"
            % (rule_id, str(rule.get("severity", "medium"))),
            "引用变更行，说明影响，提出修复建议并要求提供测试。",
            "<!-- evoagent:learned:%s:end -->" % rule_id, "",
        ])
    return {"name": name, "files": {"SKILL.md": "\n".join(lines).strip() + "\n"}}


# 校验包名、必需入口和资源路径，并归一化制品结构以便计算指纹。
def validate_artifact(artifact: Any, expected_name: str = "") -> dict:
    """Validate and canonicalize one versioned Agent Skill package."""
    expected_name = str(expected_name).strip().lower()
    # 外部指定名称必须符合标准 Skill 标识格式。
    if expected_name and not SKILL_NAME.fullmatch(expected_name):
        raise ValueError("invalid Agent Skill name")
    # 允许直接传入 Markdown，内部统一为文件映射制品。
    if isinstance(artifact, str):
        artifact = {"name": expected_name, "files": {"SKILL.md": artifact}}
    # 归一化后制品必须是对象。
    if not isinstance(artifact, dict):
        raise ValueError("agent skill artifact must be an object")
    # 兼容只有规则数组的历史制品，并迁移为 Markdown。
    if "rules" in artifact and "files" not in artifact and "skill_md" not in artifact:
        artifact = _migrate_legacy_artifact(artifact, expected_name)
    # 兼容通过 skill_md 字段携带正文的旧形状。
    if "skill_md" in artifact and "files" not in artifact:
        artifact = {
            **artifact,
            "files": {
                "SKILL.md": artifact.get("skill_md"),
                **dict(artifact.get("supporting_files") or {}),
            },
        }
    name = str(artifact.get("name", expected_name)).strip().lower()
    # 制品名称必须与目标 Skill 一致，避免覆盖另一能力。
    if expected_name and name != expected_name:
        raise ValueError("agent skill artifact name must match skill_name")
    skill = AgentSkill.from_artifact({
        "name": name, "files": dict(artifact.get("files") or {}),
    })
    normalized = skill.to_artifact()
    normalized["schema_version"] = ARTIFACT_SCHEMA_VERSION
    return normalized


class _ReplayTaskStore:
    # 保存回放任务应启用的候选 Skill 名称。
    def __init__(self, skill_name: str):
        self.skill_name = skill_name

    # 提供案例审查所需的任务输入，隔离线上存储。
    def get(self, _task_id: str, _tenant_id: Optional[str] = None) -> dict:
        return {"input": {
            "mode": "agentic",
            "enabled_agents": ["lead", "security", "correctness-reliability", "critic"],
            "enabled_skills": [self.skill_name],
        }}


class AgentSkillReplayReviewer(Reviewer):
    """Replay a candidate through the product Lead/worker Skill runtime."""

    # 用指定 Skill 构造实际 Lead 和 Worker 的回放审查器。
    def __init__(self, artifact: dict, client, token_budget: int = 8000, time_budget_seconds: int = 60):
        from .agentic_core import AgenticReviewer

        self.skill = AgentSkill.from_artifact(artifact)
        self.name = "%s-agent-skill-replay" % self.skill.name
        self._sequence = 0
        self._last_task_id = ""
        self.token_budget = int(token_budget)
        self.time_budget_seconds = int(time_budget_seconds)
        self.agentic = AgenticReviewer(
            _ReplayTaskStore(self.skill.name), client,
            default_token_budget=token_budget,
            default_time_budget=time_budget_seconds,
            skill_provider=lambda _tenant: [self.skill],
        )

    # 将通用审查请求适配为单案例的 Skill 回放。
    def review(self, diff: str, parsed) -> list:
        return self.review_case({"diff": diff, "repository": ""}, parsed)

    # 通过产品协作入口回放候选，实际检查 Skill 能否被分派并使用。
    def review_case(self, case: dict, parsed) -> list:
        self._sequence += 1
        self._last_task_id = "skill-replay:%s:%d" % (self.skill.name, self._sequence)
        return self.agentic.review_with_context(
            self._last_task_id, case["diff"], parsed,
            repository=str(case.get("repository_root") or case.get("repository") or ""),
        )

    # 返回最近案例的 Token、工具和门禁记录。
    def evaluation_execution(self) -> dict:
        return dict(
            self.agentic.collaboration_summary(self._last_task_id).get("execution") or {}
        )

    # 返回最近案例中角色分派、Skill 使用和裁决摘要。
    def evaluation_collaboration(self) -> dict:
        return dict(
            self.agentic.collaboration_summary(self._last_task_id).get("collaboration") or {}
        )

    # 提供评测报告所需的运行配置和 Skill 版本信息。
    def evaluation_config(self) -> dict:
        return {
            "mode": "agentic", "roles": [
                "lead", "security", "correctness-reliability", "critic",
            ],
            "skill": self.skill.name,
            "per_role_token_budget": self.token_budget,
            "per_role_time_budget_seconds": self.time_budget_seconds,
        }


class SkillEvolutionEngine:
    """Create, replay, activate and roll back Agent Skill package versions."""

    # 保存回放工厂和版本激活阈值，初始化提议锁。
    def __init__(
        self, store, reviewer_factory: Optional[Callable[[dict], Reviewer]] = None,
        min_cases: int = 3, max_cases: int = 100, min_improvement: float = .01,
        min_holdout_cases: int = 2, max_metric_regression: float = 0.0,
    ):
        self.store = store
        self.reviewer_factory = reviewer_factory
        self.min_cases = min_cases
        self.max_cases = max_cases
        self.min_improvement = min_improvement
        self.min_holdout_cases = min_holdout_cases
        self.max_metric_regression = max_metric_regression
        self._lock = threading.RLock()

    # 创建经过标准校验的初始 Skill 制品。
    @staticmethod
    def empty_artifact(skill_name: str) -> dict:
        return validate_artifact(_default_skill_markdown(skill_name), skill_name)

    # 只从带具体证据的漏报追加规则块，从误报反馈移除对应的学习块。
    @classmethod
    def build_candidate_artifact(
        cls, skill_name: str, base_artifact: dict, feedback: list,
    ) -> dict:
        """Pure artifact mutation used by controlled and production experiments.

        Feedback must already contain concrete evidence; no task-store lookup is
        performed here. This keeps experiment arms isolated and reproducible.
        """
        artifact = validate_artifact(base_artifact, skill_name)
        content = artifact["files"]["SKILL.md"]
        learned, removed, used = [], [], []
        # 按反馈顺序应用学习规则增删，并保留用到的反馈 ID。
        for index, case in enumerate(feedback):
            finding = (case.get("payload") or {}).get("finding") or {}
            rule_id = str(finding.get("rule_id", "")).strip().upper()
            # 非法规则标识不能用于生成稳定的学习段落标记。
            if not RULE_ID.fullmatch(rule_id):
                continue
            category = str(case.get("category", ""))
            # 误报用于撤掉对应学习规则，避免把它写成新规则。
            if category == "false_positive":
                updated = cls._remove_learned_block(content, rule_id)
                # 确实删除了段落时才记为已采用的误报反馈。
                if updated != content:
                    content = updated
                    removed.append(rule_id)
                    used.append(case.get("id", index))
                continue
            # 只有漏报可以产生新的学习规则。
            if category != "missed_issue":
                continue
            evidence = str(finding.get("evidence", "")).strip()
            # 学习证据须为非空且有界的单行文本。
            if not evidence or len(evidence) > 240 or "\n" in evidence or "\r" in evidence:
                continue
            # 已存在该规则的学习段落时不重复追加。
            if "evoagent:learned:%s:start" % rule_id in content:
                continue
            content = content.rstrip() + "\n\n" + cls._learned_block(
                rule_id, finding, evidence,
            )
            learned.append(rule_id)
            used.append(case.get("id", index))
        candidate = validate_artifact({
            "name": skill_name,
            "files": {**artifact["files"], "SKILL.md": content},
        }, skill_name)
        return {
            "artifact": candidate,
            "learned_rule_ids": sorted(set(learned)),
            "removed_rule_ids": sorted(set(removed)),
            "used_feedback_ids": used,
        }

    # 将评测传入的 JSON 制品还原后交给回放审查器工厂。
    def _factory(self, serialized: str) -> Reviewer:
        # 缺少模型回放工厂时无法执行候选评测。
        if self.reviewer_factory is None:
            raise RuntimeError("Agent Skill replay requires a configured model")
        return self.reviewer_factory(json.loads(serialized))

    # 对外隐藏留出集的逐样本结果和错误明细。
    @staticmethod
    def _redact_holdout(metrics: dict) -> dict:
        return {key: value for key, value in metrics.items() if key not in {"case_results", "errors"}}

    # 逐项检查关键回放指标是否超出允许退化范围。
    def metrics_non_regressing(self, candidate: dict, baseline: dict) -> bool:
        protected = ["score", "precision", "recall", "high_severity_recall", "success_rate"]
        # 正例存在时才将严重级别准确率列为保护指标。
        if baseline.get("positive_cases", 0):
            protected.append("severity_accuracy")
        # 有干净样本时额外保护干净样本准确率。
        if baseline.get("clean_cases", 0):
            protected.append("clean_accuracy")
        return all(
            float(candidate.get(key, 0)) + self.max_metric_regression
            >= float(baseline.get(key, 0)) for key in protected
        )

    # 在提议流程中复用公开的指标保护检查。
    def _non_regressing(self, candidate: dict, baseline: dict) -> bool:
        return self.metrics_non_regressing(candidate, baseline)

    # 查询指定租户 Skill 的激活版本、回放样本与就绪条件。
    def status(self, skill_name: str = "evolved-review", tenant_id: str = "default") -> dict:
        validation = self.store.list_evaluation_cases("validation", True, self.max_cases)
        holdout = self.store.list_evaluation_cases("holdout", True, self.max_cases)
        active = self.store.get_active_skill_artifact(skill_name, tenant_id)
        return {
            "tenant_id": tenant_id, "skill_name": skill_name, "format": "agent-skill",
            "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
            "active_version": active.get("version") if active else None,
            "active_artifact_sha256": active.get("artifact_sha256") if active else None,
            "validation_cases": len(validation), "holdout_cases": len(holdout),
            "minimum_cases": self.min_cases, "minimum_holdout_cases": self.min_holdout_cases,
            "minimum_improvement": self.min_improvement,
            "maximum_metric_regression": self.max_metric_regression,
            "model_configured": self.reviewer_factory is not None,
            "ready": self.reviewer_factory is not None
            and len(validation) >= self.min_cases and len(holdout) >= self.min_holdout_cases,
        }

    # 校验候选制品并串行执行当前进程内的提议流程。
    def propose(self, skill_name: str, artifact: Any, tenant_id: str = "default") -> dict:
        skill_name = skill_name.strip().lower()
        candidate = validate_artifact(artifact, skill_name)
        with self._lock:
            return self._propose(skill_name, candidate, tenant_id)

    # 对候选和当前 Skill 使用同样的验证集与留出集，只有满足门槛才激活。
    def _propose(self, skill_name: str, artifact: dict, tenant_id: str) -> dict:
        active = self.store.get_active_skill_artifact(skill_name, tenant_id)
        baseline_artifact = (
            validate_artifact(active["artifact"], skill_name)
            if active else self.empty_artifact(skill_name)
        )
        # 制品指纹与已启用版本相同时直接返回无变化。
        if active and _sha256(baseline_artifact) == _sha256(artifact):
            return {
                "version": self._public_version(active), "decision": "deferred",
                "reason": "candidate Agent Skill is identical to the active version",
                "candidate": {}, "baseline": {}, "candidate_holdout": {},
                "baseline_holdout": {}, "gates": {}, "run_id": None,
            }
        validation = self.store.list_evaluation_cases("validation", True, self.max_cases)
        holdout = self.store.list_evaluation_cases("holdout", True, self.max_cases)
        baseline_metrics = self._empty_metrics(len(validation))
        candidate_metrics = self._empty_metrics(len(validation))
        baseline_holdout = self._empty_metrics(len(holdout))
        candidate_holdout = self._empty_metrics(len(holdout))
        decision, reason = "deferred", ""
        gates = {
            "artifact_valid": True, "runtime_is_agent_skill": True,
            "model_configured": self.reviewer_factory is not None,
            "validation_dataset_ready": len(validation) >= self.min_cases,
            "holdout_dataset_ready": len(holdout) >= self.min_holdout_cases,
            "evaluation_success": None, "validation_improvement": None,
            "validation_non_regression": None, "holdout_non_regression": None,
        }
        # 缺少模型回放配置时保存候选并推迟决策。
        if self.reviewer_factory is None:
            reason = "candidate saved but no model-backed Agent Skill replay is configured"
        # 验证样本量不足时不激活候选。
        elif len(validation) < self.min_cases:
            reason = "candidate saved but the validation dataset is smaller than the activation minimum"
        # 留出样本不足时无法验证候选泛化，继续保留基线。
        elif len(holdout) < self.min_holdout_cases:
            reason = "candidate saved but the holdout dataset is smaller than the activation minimum"
        # 样本和模型就绪后用同一验证及留出数据回放两种制品。
        else:
            evaluator = RegressionEvaluator(self._factory)
            baseline_metrics = evaluator.run(_canonical_json(baseline_artifact), validation)
            candidate_metrics = evaluator.run(_canonical_json(artifact), validation)
            baseline_holdout = evaluator.run(_canonical_json(baseline_artifact), holdout)
            candidate_holdout = evaluator.run(_canonical_json(artifact), holdout)
            no_errors = not (
                baseline_metrics["errors"] or candidate_metrics["errors"]
                or baseline_holdout["errors"] or candidate_holdout["errors"]
            )
            improved = candidate_metrics["score"] >= baseline_metrics["score"] + self.min_improvement
            validation_safe = self._non_regressing(candidate_metrics, baseline_metrics)
            holdout_safe = self._non_regressing(candidate_holdout, baseline_holdout)
            gates.update({
                "evaluation_success": no_errors, "validation_improvement": improved,
                "validation_non_regression": validation_safe,
                "holdout_non_regression": holdout_safe,
            })
            # 各轮无错且提升与非退化门槛均满足时激活候选。
            if no_errors and improved and validation_safe and holdout_safe:
                decision = "activated"
                reason = "candidate SKILL.md improved validation and passed holdout non-regression"
            # 候选未通过门禁时累计具体拒绝原因。
            else:
                decision = "rejected"
                failures = []
                # 基线或候选评测发生错误时记录失败原因。
                if not no_errors:
                    failures.append("evaluation failed")
                # 验证指标改进不足时记录分数门槛未达。
                if not improved:
                    failures.append("validation improvement was below threshold")
                # 验证集的保护指标出现退化时记录阻断原因。
                if not validation_safe:
                    failures.append("a protected validation metric regressed")
                # 留出集的保护指标出现退化时记录阻断原因。
                if not holdout_safe:
                    failures.append("a protected holdout metric regressed")
                reason = "; ".join(failures)
        version = self.store.save_skill_artifact(
            skill_name, artifact, candidate_metrics.get("score", 0.0),
            decision == "activated", tenant_id,
        )
        candidate_change = self._skill_diff(baseline_artifact, artifact)
        run = {
            "id": str(uuid.uuid4()), "tenant_id": tenant_id, "skill_name": skill_name,
            "candidate_version": version["version"],
            "baseline_version": active.get("version") if active else None,
            "decision": decision, "candidate_score": candidate_metrics.get("score", 0.0),
            "baseline_score": baseline_metrics.get("score", 0.0), "created_at": utc_now(),
            "metrics": {
                "candidate": candidate_metrics, "baseline": baseline_metrics,
                "candidate_holdout": self._redact_holdout(candidate_holdout),
                "baseline_holdout": self._redact_holdout(baseline_holdout),
                "gates": gates, "reason": reason, "candidate_change": candidate_change,
                "reproducibility": {
                    "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
                    "candidate_artifact_sha256": version["artifact_sha256"],
                    "baseline_artifact_sha256": active.get("artifact_sha256")
                    if active else _sha256(baseline_artifact),
                },
            },
        }
        self.store.save_skill_evolution_run(run)
        return {
            "version": version, "decision": decision, "reason": reason,
            "candidate": candidate_metrics, "baseline": baseline_metrics,
            "candidate_holdout": self._redact_holdout(candidate_holdout),
            "baseline_holdout": self._redact_holdout(baseline_holdout),
            "gates": gates, "run_id": run["id"], "candidate_change": candidate_change,
        }

    # 从当前租户的未处理反馈构造候选，激活后标记已采纳的反馈。
    def auto_propose(
        self, skill_name: str = "evolved-review", tenant_id: Optional[str] = None,
    ) -> dict:
        skill_name = skill_name.strip().lower()
        # 自动演进前校验目标 Skill 名称。
        if not SKILL_NAME.fullmatch(skill_name):
            raise ValueError("invalid Agent Skill name")
        failures = self.store.list_failure_cases(True, 100, tenant_id)
        tenant_id = tenant_id or "default"
        active = self.store.get_active_skill_artifact(skill_name, tenant_id)
        artifact = (
            validate_artifact(active["artifact"], skill_name)
            if active else self.empty_artifact(skill_name)
        )
        content = artifact["files"]["SKILL.md"]
        used_ids, learned, removed = [], [], []
        # 从当前租户的待处理反馈中提取规则和变更证据。
        for case in failures:
            finding = (case.get("payload") or {}).get("finding") or {}
            rule_id = str(finding.get("rule_id", "")).strip().upper()
            # 无有效规则 ID 的反馈无法绑定学习段落，跳过。
            if not RULE_ID.fullmatch(rule_id):
                continue
            # 误报反馈尝试删除已学习的对应规则。
            if case.get("category") == "false_positive":
                updated = self._remove_learned_block(content, rule_id)
                # 删除成功后才记录已用反馈及移除的规则。
                if updated != content:
                    content = updated
                    removed.append(rule_id)
                    used_ids.append(case["id"])
                continue
            # 除误报外只处理漏报，其他反馈不改变制品。
            if case.get("category") != "missed_issue":
                continue
            evidence = str(finding.get("evidence", "")).strip()
            # 反馈未带直接证据时按其位置从原任务提取新增行。
            if not evidence:
                evidence = self._evidence_from_task(case["task_id"], finding)
            # 缺少可信单行证据或证据过长时跳过反馈。
            if not evidence or len(evidence) > 240 or "\n" in evidence or "\r" in evidence:
                continue
            # 同一规则已有学习标记时避免重复生成。
            if "evoagent:learned:%s:start" % rule_id in content:
                continue
            content = content.rstrip() + "\n\n" + self._learned_block(rule_id, finding, evidence)
            learned.append(rule_id)
            used_ids.append(case["id"])
        # 未找到能改变制品的反馈时返回推迟结果。
        if not used_ids:
            return {
                "version": None, "decision": "deferred",
                "reason": "no supported SKILL.md mutation signal was found in unresolved feedback",
                "failure_cases_used": len(failures), "learned_rule_ids": [],
                "removed_rule_ids": [], "run_id": None,
            }
        candidate = validate_artifact({
            "name": skill_name,
            "files": {**artifact["files"], "SKILL.md": content},
        }, skill_name)
        result = self.propose(skill_name, candidate, tenant_id)
        result.update({
            "failure_cases_used": len(used_ids),
            "learned_rule_ids": sorted(set(learned)),
            "removed_rule_ids": sorted(set(removed)),
        })
        # 新版本通过回放并激活后，才解决此次使用的反馈。
        if result["decision"] == "activated":
            self.store.resolve_failure_cases(used_ids)
        return result

    # 用稳定的首尾标记包裹已确认的指导文字，便于跨语言识别和按规则删除。
    @staticmethod
    def _learned_block(rule_id: str, finding: dict, evidence: str) -> str:
        evidence = evidence.replace("`", "'")
        severity = str(finding.get("severity", "medium")).lower()
        return "\n".join([
            "<!-- evoagent:learned:%s:start -->" % rule_id,
            "## 已确认的 %s 审查指引" % rule_id, "",
            "检查新增代码中与 `%s` 等价的行为。" % evidence,
            "仅在仓库上下文确认缺陷时，以 `%s` 为规则标识、`%s` 为严重级别报告。"
            % (rule_id, severity),
            "引用变更行，说明影响，提出最小修复并要求提供回归测试。",
            "<!-- evoagent:learned:%s:end -->" % rule_id, "",
        ])

    # 按稳定的开始和结束标记移除指定规则的学习段落。
    @staticmethod
    def _remove_learned_block(content: str, rule_id: str) -> str:
        pattern = re.compile(
            r"\n*<!-- evoagent:learned:%s:start -->.*?"
            r"<!-- evoagent:learned:%s:end -->\n*" % (re.escape(rule_id), re.escape(rule_id)),
            re.DOTALL,
        )
        return pattern.sub("\n", content).rstrip() + "\n"

    # 从已保存任务的 diff 查找与反馈位置吻合的原始新增行。
    def _evidence_from_task(self, task_id: str, finding: dict) -> str:
        diff = self.store.get_task_payload(task_id)
        # 任务原始 diff 不可用时无法补全变更证据。
        if not diff:
            return ""
        # 根据反馈的路径和行号，在任务 diff 中查找可核验的新增行。
        try:
            path, line = str(finding.get("path", "")), int(finding.get("line", 0))
            # 遍历原任务新增行，按反馈提供的路径和行号定位。
            for changed in parse_unified_diff(diff).added_lines:
                # 路径与行号同时命中时返回实际变更原文。
                if changed.path == path and changed.line == line:
                    return changed.content.strip()
        # 反馈定位无法转换时返回空证据，候选生成将据此过滤。
        except (TypeError, ValueError):
            return ""
        return ""

    # 将指定租户的旧 Skill 版本重新设为激活版本。
    def rollback(self, skill_name: str, version: int, tenant_id: str = "default") -> bool:
        return self.store.activate_skill_artifact(skill_name, version, tenant_id)

    # 对比候选和基线的制品内容，输出文件变更摘要。
    @staticmethod
    def _skill_diff(baseline: dict, candidate: dict) -> dict:
        before, after = baseline.get("files") or {}, candidate.get("files") or {}
        names = sorted(set(before).union(after))
        return {
            "changed_files": [name for name in names if before.get(name) != after.get(name)],
            "baseline_skill_md_sha256": hashlib.sha256(
                str(before.get("SKILL.md", "")).encode("utf-8")
            ).hexdigest(),
            "candidate_skill_md_sha256": hashlib.sha256(
                str(after.get("SKILL.md", "")).encode("utf-8")
            ).hexdigest(),
        }

    # 返回回放未执行时的指标结构和样本数。
    @staticmethod
    def _empty_metrics(cases: int) -> Dict[str, Any]:
        return {
            "schema_version": 2, "reviewer": "", "score": 0.0,
            "precision": 0.0, "recall": 0.0, "f1": 0.0,
            "severity_accuracy": 0.0, "high_severity_recall": 0.0,
            "clean_accuracy": 0.0, "cases": cases, "positive_cases": 0,
            "clean_cases": 0, "expected_findings": 0, "predicted_findings": 0,
            "successful_cases": 0, "success_rate": 0.0, "errors": [],
            "case_results": [],
        }

    # 从版本记录中移除完整制品，避免在摘要中重复返回正文。
    @staticmethod
    def _public_version(value: dict) -> dict:
        return {
            key: value[key] for key in (
                "tenant_id", "skill_name", "version", "score", "active", "parent_version",
                "artifact_sha256", "created_at",
            ) if key in value
        }
