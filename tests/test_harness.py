# 验证审查节点的状态轨迹与解析失败的落库行为。
import os
import tempfile
import unittest

from evoagent.harness import ReviewHarness
from evoagent.reviewer import LocalRuleReviewer
from evoagent.store import TaskStore


class HarnessTests(unittest.TestCase):
    # 为本用例准备隔离的临时数据库及所需的测试对象。
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        self.store = TaskStore(self.path)

    # 用例结束后移除临时 SQLite 文件，避免影响下一次运行。
    def tearDown(self):
        os.unlink(self.path)

    # 提交合法 diff 后，核对任务的终态、阶段轨迹与报告。
    def test_successful_state_flow_is_persisted(self):
        task_id = "test-task"
        self.store.create(task_id, "demo/repo", 7, {"source": "test"})
        diff = "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-old\n+eval(value)\n"
        report = ReviewHarness(self.store, LocalRuleReviewer()).run(task_id, "demo/repo", 7, diff)
        task = self.store.get(task_id)
        self.assertEqual("SUCCESS", task["state"])
        self.assertEqual(["PLANNING", "EXECUTING", "REVIEWING", "SUCCESS"], [x["state"] for x in task["trace"]])
        self.assertEqual("high", report.risk)

    # 提交非法 diff 后，核对任务失败原因已写入存储。
    def test_invalid_diff_is_recorded_as_failure(self):
        task_id = "bad-task"
        self.store.create(task_id, "demo/repo", None, {"source": "test"})
        with self.assertRaises(ValueError):
            ReviewHarness(self.store, LocalRuleReviewer()).run(task_id, "demo/repo", None, "not a diff")
        self.assertEqual("FAILED", self.store.get(task_id)["state"])


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()

