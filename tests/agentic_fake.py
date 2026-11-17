# 提供确定性的模型替身，测试协作流程时可以断言请求阶段和返回结构。
import json


class FakeAgenticClient:
    provider = "fake"
    model = "fake-model"

    # 按角色和阶段返回确定性的模型结果，供服务集成测试驱动协作流程。
    def complete_json(self, role, _system, user, ledger=None, max_tokens=None):
        # 提供执行账本时记录替身的用量，便于断言真实调用统计。
        if ledger:
            ledger.record_model(
                role, self.provider, self.model,
                {"prompt_tokens": 10, "completion_tokens": 5}, 1,
            )
        managed = json.loads(user)
        task = json.loads(managed["task"])
        # Lead 按当前协作阶段返回固定响应。
        if role == "lead":
            # 在分派阶段返回预设 Worker 任务，用于驱动后续协作。
            if task["phase"] == "delegate":
                skills = [
                    item["name"] for item in task.get("available_agent_skills") or []
                ]
                return {
                    "action": "final",
                    "delegations": [
                        {
                            "assignment_id": "security-1", "worker": "security",
                            "objective": "Review security",
                            "skills": skills,
                        },
                        {
                            "assignment_id": "reliability-1",
                            "worker": "correctness-reliability",
                            "objective": "Review correctness and reliability",
                            "skills": skills,
                        },
                    ], "risk_level": "normal",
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
        # 正确性 Worker 根据收到的 Skill 检查测试 diff。
        if role == "correctness-reliability":
            instructions = "\n".join(
                item.get("instructions", "")
                for item in task.get("active_agent_skills") or []
            )
            rendered_diff = json.dumps(task.get("diff"), ensure_ascii=False)
            # TODO 同时出现在 Skill 指令和变更中时，模拟实际规则命中。
            if "TODO" in instructions and "TODO" in rendered_diff:
                return {"action": "final", "findings": [{
                    "rule_id": "QUALITY-UNFINISHED", "severity": "low",
                    "title": "Unfinished production behavior",
                    "explanation": "The added TODO marks unfinished production behavior.",
                    "path": "a.py", "line": 2,
                    "evidence": "# TODO finish validation",
                    "fix": "Complete the behavior before merge.",
                    "test": "Add a regression test for the unfinished path.",
                    "confidence": 0.8,
                }]}
            return {"action": "final", "findings": []}
        # 安全 Worker 保持空结果，使断言只观察预期角色产出。
        if role == "security":
            return {"action": "final", "findings": []}
        # Critic 按候选索引生成接受结果。
        if role == "critic":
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


# 将替身注入服务，沿用正常审查入口和任务持久化路径。
def enable_agentic_service(service):
    service.chat_client = FakeAgenticClient()
    service.reviewer = service._build_agentic_reviewer()
    service.harness.reviewer = service.reviewer
    return service
