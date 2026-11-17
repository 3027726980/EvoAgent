# 覆盖协作角色、模型生成候选、补丁约束和真实数据就绪门禁。
import json
import os
import tempfile
import unittest

from evoagent.agentic_core import AgenticReviewer
from evoagent.config import Settings
from evoagent.diff_parser import parse_unified_diff
from evoagent.evaluation_v2 import validate_real_dataset
from evoagent.evolution_v2 import RootCauseEvolutionGenerator
from evoagent.patching import apply_file_patch, parse_unified_patch
from evoagent.service import ReviewService
from evoagent.store import TaskStore
from evoagent.verifier import RepairVerifier


DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+eval(user_input)\n"


class FakeChatClient:
    provider = "fake"
    model = "fake-model"

    # 为各角色与演进生成路径返回确定性结构，并捕获请求内容。
    def complete_json(self, role, system, user, ledger=None, max_tokens=None):
        # 提供执行账本时记录替身的用量，便于断言真实调用统计。
        if ledger:
            ledger.record_model(
                role, self.provider, self.model,
                {"prompt_tokens": 10, "completion_tokens": 5}, 1,
            )
        # Lead 按当前协作阶段返回固定响应。
        if role == "lead":
            managed = json.loads(user)
            task = json.loads(managed["task"])
            # 在分派阶段返回预设 Worker 任务，用于驱动后续协作。
            if task["phase"] == "delegate":
                return {
                    "action": "final", "delegations": [
                        {
                            "assignment_id": "security-1", "worker": "security",
                            "objective": "Trace user input", "files": ["app.py"],
                        },
                        {
                            "assignment_id": "reliability-1",
                            "worker": "correctness-reliability",
                            "objective": "Check failures", "files": ["app.py"],
                        },
                    ], "risk_level": "high",
                }
            # 返回首轮评估的复核目标和返工决定。
            if task["phase"] == "assess-workers":
                return {
                    "action": "final", "revision_requests": [],
                    "critic_objective": "Challenge every candidate.",
                }
            # 按预设的候选索引生成最终汇总。
            if task["phase"] == "finalize":
                return {
                    "action": "final",
                    "accepted_finding_indices": list(
                        range(len(task["candidate_findings"]))
                    ),
                    "confidence_adjustments": [],
                }
            raise AssertionError(task["phase"])
        # 安全 Worker 返回可接受的结构化候选，用于后续角色验证。
        if role == "security":
            return {
                "action": "final", "findings": [{
                    "rule_id": "SEC-EVAL", "severity": "critical",
                    "title": "Dynamic execution", "explanation": "User input reaches eval.",
                    "path": "app.py", "line": 1, "evidence": "eval(user_input)",
                    "call_chain": [{"path": "app.py", "line": 1, "symbol": "eval"}],
                    "fix": "Use a strict parser.", "test": "Pass malicious expressions.",
                    "confidence": 0.9,
                }],
            }
        # 正确性 Worker 返回空清单，仍计入真实角色调用统计。
        if role == "correctness-reliability":
            return {"action": "final", "findings": []}
        # Critic 返回匹配索引的裁决，使候选进入最终汇总。
        if role == "critic":
            return {"action": "final", "decisions": [{
                "finding_index": 0, "accepted": True, "objections": [],
                "confidence_adjustment": 0.0,
            }]}
        # 根因分析路径返回固定候选约束，用于验证演进差异和用量。
        if role == "evolution-root-cause":
            return {
                "clusters": [{"name": "weak evidence", "failure_case_ids": [1], "root_cause": "No call chain"}],
                "candidate": {
                    "prompt_additions": ["Require a call chain for high-risk claims."],
                    "few_shot_examples": [], "lead_delegation_rules": [],
                    "tool_selection_policy": [], "budget_parameters": {"critic": 2000},
                },
                "rationale": "Improve evidence quality.",
            }
        raise AssertionError(role)


class PhaseImplementationTests(unittest.TestCase):
    # 为本用例准备隔离的临时数据库及所需的测试对象。
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)

    # 用例结束后移除临时 SQLite 文件，避免影响下一次运行。
    def tearDown(self):
        # 尝试删除本用例创建的 SQLite 文件。
        try:
            os.unlink(self.path)
        # Windows 仍有打开的句柄时保留临时文件，避免清理错误覆盖测试结果。
        except PermissionError:
            pass

    # 生成使用临时库和测试模型配置的服务设置。
    def settings(self):
        return Settings(
            host="127.0.0.1", port=8080, db_path=self.path, max_diff_bytes=10000,
            max_steps=8, timeout_seconds=10, llm_base_url="", llm_api_key="",
            llm_model="", github_webhook_secret="", github_token="",
            auto_post_review=False,
        )

    # 验证 agentic 审查在没有模型配置时明确拒绝请求。
    def test_agentic_mode_rejects_missing_model_configuration(self):
        service = ReviewService(self.settings())
        # 在无模型配置下调用审查入口并断言错误。
        try:
            with self.assertRaisesRegex(RuntimeError, "requires a configured model"):
                service.create_review("org/repo", DIFF, mode="agentic")
        # 无论断言结果如何，都关闭测试服务的队列。
        finally:
            service.queue.close()

    # 核对产品协作入口确实执行四种角色，而报告统计与调用一致。
    def test_agentic_mode_runs_exact_four_real_roles(self):
        store = TaskStore(self.path)
        store.create("task", "org/repo", 1, {
            "mode": "agentic",
            "enabled_agents": ["lead", "security", "correctness-reliability", "critic"],
        })
        reviewer = AgenticReviewer(store, FakeChatClient())
        parsed = parse_unified_diff(DIFF)
        findings = reviewer.review_with_context("task", DIFF, parsed, "org/repo")
        summary = reviewer.collaboration_summary("task")
        self.assertEqual(["SEC-EVAL"], [item.rule_id for item in findings])
        self.assertEqual(6, summary["execution"]["llm_calls"])
        self.assertEqual("high", summary["collaboration"]["risk_level"])
        self.assertEqual(
            ["lead", "security", "correctness-reliability", "critic"],
            summary["collaboration"]["roles"],
        )
        # 逐个检查报告中的角色是否有持久化决定。
        for role in summary["collaboration"]["roles"]:
            decisions = [
                item for item in summary["execution"]["agent_traces"][role]
                if item["event"] == "autonomous_decision"
            ]
            self.assertTrue(decisions)

    # 验证根因分析生成可回放的候选差异，并记录模型用量。
    def test_structured_evolution_candidate_has_diff_and_usage(self):
        generated = RootCauseEvolutionGenerator(FakeChatClient()).generate([
            {"id": 1, "category": "false_positive", "payload": {"note": "weak"}}
        ], "Review diff JSON severity fix test.")
        self.assertIn("Require a call chain", generated["candidate_prompt"])
        self.assertIn("candidate-prompt", generated["change_diff"])
        self.assertEqual(1, generated["generation"]["llm_calls"])

    # 检查补丁限制在允许路径内，且应用时验证原始上下文。
    def test_unified_patch_is_path_bounded_and_context_checked(self):
        patch = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-value = eval(raw)\n+value = parse(raw)\n return value\n"
        parsed = parse_unified_patch(patch, ["app.py"])
        self.assertEqual("value = parse(raw)\nreturn value\n", apply_file_patch(
            "value = eval(raw)\nreturn value\n", parsed[0]
        ))
        with self.assertRaises(ValueError):
            parse_unified_patch(patch.replace("app.py", "../app.py"), ["../app.py"])

    # 确认前后测试证据齐全且通过才允许判定修复成功。
    def test_fix_success_requires_before_after_test_evidence(self):
        self.assertFalse(RepairVerifier.compare(
            {"passed": True, "checks": []}, {"passed": True, "checks": []}
        )["passed"])
        result = RepairVerifier.compare(
            {"passed": True, "checks": [{"name": "repository-tests", "passed": True}]},
            {"passed": True, "checks": [{"name": "repository-tests", "passed": True}]},
        )
        self.assertTrue(result["passed"])

    # 验证生产数据门禁检查最小样本量和仓库拆分。
    def test_real_dataset_gate_requires_300_repository_isolated_prs(self):
        cases = []
        # 构造三个各一百条的分组，验证正式规模和仓库隔离。
        for index in range(300):
            split = "train" if index < 100 else "validation" if index < 200 else "holdout"
            cases.append({
                "id": "pr-%d" % index, "repository": "%s/repo-%d" % (split, index),
                "pull_request": index + 1, "split": split,
                "source": {"kind": "public-github-pr"}, "diff": DIFF,
                "expected_findings": [{
                    "severity": "critical", "path": "app.py", "start_line": 1,
                    "should_comment": True,
                }],
            })
        self.assertTrue(validate_real_dataset(cases)["ready"])


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()
