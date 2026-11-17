# 验证上下文压缩、观察摘要及历史记忆是否真正进入模型请求。
import json
import os
import tempfile
import unittest

from evoagent.agentic_core import AgenticReviewer
from evoagent.context_manager import ContextManager, estimate_tokens
from evoagent.diff_parser import parse_unified_diff
from evoagent.memory import MemoryManager
from evoagent.store import TaskStore


# 构造带高风险变更的大 diff，观察排序是否在裁剪时保留关键代码。
def large_diff():
    values = []
    # 构造多个普通变更块，制造需要上下文裁剪的输入。
    for index in range(12):
        path = "src/module_%02d.py" % index
        content = "value_%d = transform(input_%d)" % (index, index)
        # 在靠后的认证文件中放置高风险片段，检验排序能否保留。
        if index == 9:
            path = "src/auth.py"
            content = "result = eval(user_token)"
        values.extend([
            "--- a/%s" % path,
            "+++ b/%s" % path,
            "@@ -1,2 +1,3 @@ function_%d" % index,
            " context = True",
            "+%s" % content,
            "+audit(value_%d)" % index,
            *["+trace_%d_%d = normalize(value_%d)" % (index, line, index) for line in range(18)],
        ])
    return "\n".join(values) + "\n"


class CapturingClient:
    provider = "fake"
    model = "fake-model"

    # 初始化捕获列表，用于检查实际发给模型的上下文。
    def __init__(self):
        self.tasks = []

    # 记录本轮角色与输入，返回满足流程协议的替身结果。
    def complete_json(self, role, _system, user, ledger=None, max_tokens=None):
        managed = json.loads(user)
        task = json.loads(managed["task"])
        self.tasks.append((role, task, managed))
        # 提供执行账本时记录替身的用量，便于断言真实调用统计。
        if ledger:
            ledger.record_model(
                role, self.provider, self.model,
                {"prompt_tokens": 20, "completion_tokens": 5}, 1,
            )
        # Lead 先返回预设分派，使 Worker 能读取后续上下文。
        if role == "lead" and task["phase"] == "delegate":
            return {"action": "final", "delegations": [{
                "assignment_id": "security-1", "worker": "security",
                "objective": "Review authentication and dynamic execution.",
                "files": ["src/auth.py"], "risk_domains": ["authorization"],
            }], "risk_level": "high"}
        # Lead 评估阶段返回固定的后续决定。
        if role == "lead" and task["phase"] == "assess-workers":
            return {
                "action": "final", "revision_requests": [],
                "critic_objective": "Verify candidates.",
            }
        # Lead 汇总阶段返回固定结论，测试可以核对上下文而无需真实模型。
        if role == "lead" and task["phase"] == "finalize":
            return {
                "action": "final", "accepted_finding_indices": [],
                "confidence_adjustments": [],
            }
        # Worker 返回空清单，使测试聚焦实际传入的上下文。
        if role in {"security", "correctness-reliability"}:
            return {"action": "final", "findings": []}
        # Critic 替身提供有效的空裁决结果。
        if role == "critic":
            return {"action": "final", "decisions": []}
        raise AssertionError((role, task))


class ContextManagerTests(unittest.TestCase):
    # 构造超长 diff，检查压缩后优先保留高风险块。
    def test_large_diff_uses_risk_ranked_hunk_map_reduce(self):
        manager = ContextManager(
            context_window_tokens=4096, input_token_budget=2500,
            diff_token_budget=900, map_chunk_tokens=160,
        )

        compressed = manager.compress_diff(
            large_diff(), "task", "security", focus_files=["src/auth.py"],
            risk_domains=["authorization", "token"],
        )

        self.assertEqual("semantic-diff-v1", compressed["format"])
        self.assertTrue(compressed["compression"]["applied"])
        self.assertGreater(compressed["compression"]["map_chunks"], 1)
        self.assertIn(
            "src/auth.py", {item["path"] for item in compressed["selected_hunks"]}
        )
        self.assertLess(compressed["compressed_estimated_tokens"], compressed["original_estimated_tokens"])
        self.assertLessEqual(estimate_tokens(compressed), 1000)

    # 核对旧工具观察压缩后仍能用证据 ID 引用。
    def test_old_observations_are_summarized_and_evidence_is_retained(self):
        manager = ContextManager(
            observation_token_budget=350, recent_observations=1,
        )
        observations = [
            {
                "step": index, "tool": "read_file", "ok": True,
                "result": {
                    "evidence_id": "read_file:%d" % index,
                    "tool": "read_file",
                    "output": {"path": "app.py", "content": "x" * 1600},
                },
            }
            for index in range(1, 5)
        ]

        compact, stats = manager.compact_observations(observations, 350)

        self.assertGreater(stats["summarized"], 0)
        rendered = json.dumps(compact)
        self.assertIn("read_file:4", rendered)
        self.assertLess(estimate_tokens(compact), 500)

    # 验证管理后的上下文在发给模型前已经符合预算。
    def test_managed_context_is_trimmed_before_model_call(self):
        manager = ContextManager(
            context_window_tokens=3000, input_token_budget=1200,
            observation_token_budget=300, recent_observations=1,
        )
        task = json.dumps({
            "phase": "review", "diff": "a" * 12000,
            "candidate_findings": [
                {"finding_index": index, "explanation": "b" * 1200}
                for index in range(8)
            ],
        })

        managed, stats = manager.build_managed_context(
            task, [], [], 4000, 60, system_prompt="review", max_output_tokens=512,
        )

        self.assertLessEqual(stats["estimated_input_tokens_after"], stats["input_token_limit"])
        compact_task = json.loads(managed["task"])
        self.assertEqual(8, len(compact_task["candidate_findings"]))
        self.assertEqual(7, compact_task["candidate_findings"][7]["finding_index"])


class ContextMemoryIntegrationTests(unittest.TestCase):
    # 为本用例准备隔离的临时数据库及所需的测试对象。
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        self.store = TaskStore(self.path)

    # 用例结束后移除临时 SQLite 文件，避免影响下一次运行。
    def tearDown(self):
        os.unlink(self.path)

    # 通过实际协作入口验证记忆召回与压缩 diff 同时进入模型输入。
    def test_review_recall_and_semantic_diff_reach_agent_context(self):
        diff = large_diff()
        self.store.create("task", "org/repo", 1, {
            "mode": "agentic", "enabled_agents": ["lead", "security"],
        }, "tenant-a")
        memory = MemoryManager(self.store)
        memory.remember(
            "tenant-a", "org/repo", "semantic", "review_feedback",
            "Dynamic execution in auth token handling was a confirmed missed issue.",
            importance=0.95,
        )
        client = CapturingClient()
        manager = ContextManager(
            context_window_tokens=6000, input_token_budget=4000,
            diff_token_budget=1200,
        )
        reviewer = AgenticReviewer(
            self.store, client, memory_manager=memory, context_manager=manager,
        )

        reviewer.review_with_context(
            "task", diff, parse_unified_diff(diff), "org/repo", "tenant-a",
        )
        summary = reviewer.collaboration_summary("task")

        self.assertTrue(client.tasks)
        # 逐个核对角色实际接收的压缩 diff 和管理后上下文。
        for _role, task, managed in client.tasks:
            self.assertIsInstance(task["diff"], str)
            self.assertIn("semantic-diff-v1", task["diff"])
            self.assertEqual("semantic-diff-v1", task["diff_context"]["format"])
            self.assertTrue(task["recalled_memory"]["items"])
            self.assertLessEqual(
                estimate_tokens(managed), managed["context_policy"]["input_token_limit"],
            )
        context = summary["context_management"]
        self.assertTrue(context["semantic_compression_enabled"])
        self.assertGreater(context["compression_calls"], 0)
        self.assertEqual(1, context["memory_recall"]["recalled"])
        self.assertIn("context_management", summary["execution"])


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()
