# 核对消融实验的角色拓扑、规则集和正式结论的数据门槛。
import json
import unittest

from evoagent.diff_parser import parse_unified_diff
from evoagent.review_rules import ContextRuleReviewer
from evoagent.evaluation_v2 import (
    FairAblationSuite,
    ProductArmReviewer,
    product_reviewer_factories,
)
from evoagent.reviewer import LocalRuleReviewer


DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -0,0 +1 @@\n"
    "+value = open(base / user_path)\n"
)


class FakeClient:
    provider = "fake"
    model = "fake-model"

    # 根据实验角色返回指定的 JSON，保留可断言的模型调用统计。
    def complete_json(self, role, _system, user, ledger=None, max_tokens=None):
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
                    "action": "final",
                    "delegations": [
                        {
                            "assignment_id": "security-1", "worker": "security",
                            "objective": "Review security",
                        },
                        {
                            "assignment_id": "reliability-1",
                            "worker": "correctness-reliability",
                            "objective": "Review correctness",
                        },
                    ],
                }
            # 返回首轮评估的复核目标和返工决定。
            if task["phase"] == "assess-workers":
                return {
                    "action": "final", "revision_requests": [],
                    "critic_objective": "Blindly verify every candidate.",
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
        # Worker 返回空候选，使测试只关注当前实验的编排路径。
        if role in {"security", "correctness-reliability"}:
            return {"action": "final", "findings": []}
        # 读取实际发送给 Critic 的候选并构造对应裁决。
        if role == "critic":
            managed = json.loads(user)
            task = json.loads(managed["task"])
            return {
                "action": "final",
                "decisions": [
                    {
                        "finding_index": index,
                        "accepted": True,
                        "objections": [],
                        "confidence_adjustment": 0.0,
                    }
                    for index, _item in enumerate(task["candidates"])
                ],
            }
        raise AssertionError(role)


class AgenticEvaluationTests(unittest.TestCase):
    # 核对各协作组共享规则集，同时按配置调用实际角色。
    def test_agentic_arms_share_exactly_fourteen_rules_and_real_role_topologies(self):
        self.assertEqual(14, len(LocalRuleReviewer.RULES) + len(ContextRuleReviewer.RULES))
        expected_calls = {
            "multi-llm-no-critic": {
                "lead": 2, "security": 1,
                "correctness-reliability": 1,
            },
            "full-agentic": {
                "lead": 2, "security": 1,
                "correctness-reliability": 1, "critic": 1,
            },
        }
        parsed = parse_unified_diff(DIFF)
        # 依次运行各实验组，核对共用规则和真实角色次数。
        for arm, calls in expected_calls.items():
            reviewer = ProductArmReviewer(arm, FakeClient(), 4096, 40)
            findings = reviewer.review(DIFF, parsed)
            self.assertEqual(["SEC-PATH-TRAVERSAL"], [item.rule_id for item in findings])
            actual = {}
            # 从实际模型账本统计每个角色的调用数。
            for item in reviewer.evaluation_execution()["model_call_log"]:
                actual[item["role"]] = actual.get(item["role"], 0) + 1
            self.assertEqual(calls, actual)
            self.assertEqual(14, reviewer.evaluation_config()["deterministic_rules"])

    # 验证非生产数据可用于离线调试，并被正式结论门禁拦截。
    def test_non_production_data_can_debug_but_cannot_prove_claims(self):
        cases = []
        # 为训练、验证和留出各构造一条隔离仓库的样本。
        for index, split in enumerate(("train", "validation", "holdout"), 1):
            cases.append({
                "id": "case-%d" % index,
                "repository": "repo-%d" % index,
                "pull_request": index,
                "split": split,
                "source": {"kind": "offline-fixture"},
                "diff": DIFF,
                "expected_findings": [{
                    "path": "app.py", "start_line": 1, "end_line": 1,
                    "rule_id": "SEC-PATH-TRAVERSAL", "cwe": "CWE-22",
                    "severity": "high", "should_comment": True,
                }],
            })
        suite = FairAblationSuite(
            product_reviewer_factories(FakeClient(), 40),
            "fake-model", 4096, require_production_ready=False,
            bootstrap_iterations=200,
        )
        report = suite.run(cases)
        self.assertFalse(report["dataset"]["ready"])
        self.assertFalse(report["critic_gate"]["passed"])
        self.assertEqual(
            {
                "lead": 6, "security": 3,
                "correctness-reliability": 3, "critic": 3,
            },
            report["arms"]["full-agentic"]["execution"]["model_role_calls"],
        )


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()
