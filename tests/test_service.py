# 通过服务入口验证审查报告、输入大小限制和反馈记录。
import os
import tempfile
import unittest
from unittest.mock import patch

from evoagent.api import ApiHandler
from evoagent.config import Settings
from evoagent.service import ReviewService
from agentic_fake import enable_agentic_service


class ServiceTests(unittest.TestCase):
    # 为本用例准备隔离的临时数据库及所需的测试对象。
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        self.settings = Settings(
            host="127.0.0.1", port=8080, db_path=self.path, max_diff_bytes=10000,
            max_steps=8, timeout_seconds=10, llm_base_url="", llm_api_key="", llm_model="",
            github_webhook_secret="", github_token="", auto_post_review=False,
        )

    # 用例结束后移除临时 SQLite 文件，避免影响下一次运行。
    def tearDown(self):
        os.unlink(self.path)

    # 通过服务入口运行审查，核对报告、协作记录与租户信息。
    def test_end_to_end_review(self):
        diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+eval(data)\n"
        service = enable_agentic_service(ReviewService(self.settings))
        result = service.create_review("org/repo", diff, 1)
        task = service.store.get(result["task_id"])
        service.queue.close()
        self.assertEqual("SUCCESS", result["state"])
        self.assertEqual("SEC-EVAL", result["report"]["findings"][0]["rule_id"])
        self.assertEqual("agentic", result["report"]["run_mode"]["effective"])
        self.assertEqual(
            ["lead", "security", "correctness-reliability", "critic"],
            result["report"]["collaboration"]["roles"],
        )
        self.assertEqual(5, result["report"]["execution"]["llm_calls"])
        self.assertEqual("normal", result["report"]["collaboration"]["risk_level"])
        role_calls = {}
        # 从报告的实际调用日志累计各角色次数。
        for call in result["report"]["execution"]["model_call_log"]:
            role_calls[call["role"]] = role_calls.get(call["role"], 0) + 1
        self.assertEqual({
            "lead": 2, "security": 1,
            "correctness-reliability": 1, "critic": 1,
        }, role_calls)
        self.assertEqual(0, result["report"]["collaboration"]["revision_rounds"])
        self.assertGreater(result["report"]["execution"]["tool_calls"], 0)
        self.assertEqual([], task["collaboration"])

    # 提交超过配置大小的 diff，确认服务拒绝输入。
    def test_rejects_large_diff(self):
        service = enable_agentic_service(ReviewService(self.settings))
        with self.assertRaises(ValueError):
            service.create_review("org/repo", "x" * 10001)

    # 在模型返回前读取任务详情，验证轮询能看到当前角色和已经落库的结果。
    def test_task_detail_shows_live_workflow_and_final_report(self):
        service = enable_agentic_service(ReviewService(self.settings))
        self.addCleanup(service.queue.close)
        diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        complete = service.chat_client.complete_json
        snapshots = {}
        handler = object.__new__(ApiHandler)
        handler.service = service
        handler.settings = service.settings

        with patch.object(service.queue, "submit") as submit:
            task_id = service.enqueue_review("org/repo", diff)["task_id"]
            payload = submit.call_args.args[0]
        handler.path = "/v1/tasks/" + task_id

        def observe(role, *args, **kwargs):
            # 并行 Worker 只采样一个角色，避免多个线程共享模拟 HTTP 响应。
            if role != "correctness-reliability":
                with patch.object(handler, "_send_json") as send:
                    handler.do_GET()
                status, body = send.call_args.args
                self.assertEqual(200, status)
                progress = body["review_progress"]
                snapshots[progress["active_node"]] = progress
                self.assertNotIn("execution", progress)
                self.assertNotIn("context_management", progress)
            return complete(role, *args, **kwargs)

        with patch.object(service.chat_client, "complete_json", side_effect=observe):
            service._process_queued(payload)

        self.assertEqual({"delegate", "workers", "critic", "finalize"}, set(snapshots))
        self.assertTrue(snapshots["delegate"]["scanner_complete"])
        self.assertEqual(2, len(snapshots["workers"]["assignments"]))
        self.assertEqual(2, len(snapshots["critic"]["worker_results"]))
        self.assertTrue(snapshots["finalize"]["critic_complete"])
        with patch.object(handler, "_send_json") as send:
            handler.do_GET()
        status, body = send.call_args.args
        self.assertEqual(200, status)
        self.assertEqual("SUCCESS", body["state"])
        self.assertNotIn("review_progress", body)
        self.assertEqual(2, len(body["report"]["collaboration"]["worker_results"]))

    # 已取消任务从原检查点恢复，重复提交只会入队一次。
    def test_cancelled_review_reuses_planning_checkpoint(self):
        diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        service = enable_agentic_service(ReviewService(self.settings))
        self.addCleanup(service.queue.close)
        repository = "org/repo"
        with patch.object(service.queue, "submit") as submit:
            task_id = service.enqueue_review(repository, diff)["task_id"]
            payload = submit.call_args.args[0]
            submit.reset_mock()
            plan = service.harness._planning

            def cancel_after_planning(state):
                result = plan(state)
                service.cancel_task(task_id, "default")
                return result

            with patch.object(service.harness, "_planning", side_effect=cancel_after_planning):
                service._process_queued(payload)
            self.assertEqual("CANCELLED", service.store.get(task_id)["state"])
            self.assertTrue(service.store.is_cancelled(task_id))
            checkpoint = service.store.load_checkpoints(task_id)["planning"]

            resumed = service.resume_task(task_id, "default", expected_state="CANCELLED")
            self.assertEqual({"task_id": task_id, "state": "PENDING", "resumed": True}, resumed)
            duplicate = service.resume_task(task_id, "default", expected_state="CANCELLED")
            self.assertFalse(duplicate["resumed"])
            submit.assert_called_once()
            self.assertFalse(service.store.is_cancelled(task_id))
            service._process_queued(submit.call_args.args[0])

        self.assertEqual("SUCCESS", service.store.get(task_id)["state"])
        self.assertEqual(checkpoint, service.store.load_checkpoints(task_id)["planning"])

    # 自带重试结束后才开放手动续跑，提交失败时保留原状态及原因。
    def test_failed_review_can_retry_after_queue_exhaustion(self):
        diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        service = enable_agentic_service(ReviewService(self.settings))
        self.addCleanup(service.queue.close)
        with patch.object(service.queue, "submit") as submit:
            task_id = service.enqueue_review("org/repo", diff)["task_id"]
            payload = submit.call_args.args[0]
            submit.reset_mock()
            with patch.object(service.harness, "_executing", side_effect=RuntimeError("model timeout")):
                with self.assertRaisesRegex(RuntimeError, "model timeout"):
                    service._process_queued(payload)
            early_retry = service.resume_task(task_id, "default", expected_state="FAILED")
            self.assertFalse(early_retry["resumed"])
            submit.assert_not_called()

            service._on_dead_letter(payload, "model timeout")
            with patch.object(service.queue, "submit", side_effect=RuntimeError("queue offline")):
                with self.assertRaisesRegex(RuntimeError, "queue offline"):
                    service.resume_task(task_id, "default", expected_state="FAILED")
            failed = service.store.get(task_id)
            self.assertEqual(("FAILED", "model timeout"), (failed["state"], failed["error"]))

            resumed = service.resume_task(task_id, "default", expected_state="FAILED")
            self.assertTrue(resumed["resumed"])
            service._process_queued(submit.call_args.args[0])

        finished = service.store.get(task_id)
        self.assertEqual(("SUCCESS", None), (finished["state"], finished["error"]))
        self.assertEqual(1, sum(event["state"] == "PLANNING" for event in finished["trace"]))

    # 为成功任务提交反馈，再读取任务关联的反馈记录。
    def test_completed_review_feedback_is_persisted_and_listed_per_task(self):
        diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+eval(data)\n"
        service = enable_agentic_service(ReviewService(self.settings))
        result = service.create_review("org/repo", diff, 1)
        task_id = result["task_id"]

        feedback = service.record_feedback(
            task_id, "false_positive", result["report"]["findings"][0], "不是实际风险",
        )

        self.assertEqual({"recorded": True, "category": "false_positive"}, feedback)
        cases = service.store.list_task_failure_cases(task_id, "default")
        self.assertEqual(1, len(cases))
        self.assertEqual("false_positive", cases[0]["category"])
        self.assertEqual("SEC-EVAL", cases[0]["payload"]["finding"]["rule_id"])
        service.queue.close()


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()
