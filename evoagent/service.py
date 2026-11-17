# 组装审查、任务队列、存储、GitHub 和演进模块，为 API 提供业务入口。
import hashlib
import uuid
from typing import Any, Dict, Optional

from .agentic_core import AgenticReviewer
from .auth import AuthManager
from .config import Settings
from .context_manager import ContextManager
from .evolution import EvolutionEngine
from .evolution_v2 import RootCauseEvolutionGenerator
from .fixer import SafeFixer
from .patching import SuggestionOnlyFixer, VerifiedPatchFixer
from .github import GitHubAppAuthenticator, GitHubClient
from .harness import ReviewHarness, TaskCancelled
from .metrics import metrics
from .llm import JsonChatClient
from .modes import RunMode
from .memory import MemoryManager
from .models import TaskState, TraceEvent
from .observability import AlertManager, Observability
from .postgres_store import create_store
from .report import to_markdown
from .reviewer import (
    OpenAICompatibleReviewer, ReliabilityRuleReviewer, SecurityRuleReviewer,
)
from .skills import AgentSkill, SkillRegistry
from .skill_evolution import AgentSkillReplayReviewer, SkillEvolutionEngine, validate_artifact
from .store import utc_now
from .task_queue import PermanentTaskError, TaskQueue
from .rollout import ReleaseManager
from .verifier import RepairVerifier


RETRYABLE_TASK_STATES = (TaskState.FAILED.value, TaskState.CANCELLED.value)


class ReviewService:
    # 组装存储、身份认证、模型、审查器、演进和异步队列。
    def __init__(self, settings: Settings):
        self.settings = settings
        settings.validate_evolution()
        self.llm_config = settings.resolved_llm()
        self.store = create_store(settings.database_url, settings.db_path)
        self.memory = MemoryManager(
            self.store, settings.memory_enabled, settings.memory_recall_limit,
            settings.memory_working_ttl_seconds,
        )
        self.context_manager = ContextManager(
            settings.agent_context_window_tokens,
            settings.agent_context_input_tokens,
            settings.context_diff_token_budget,
            settings.context_observation_token_budget,
            settings.context_recent_observations,
            settings.context_map_chunk_tokens,
        )
        self.observability = Observability(settings.otel_service_name, settings.otel_endpoint)
        self.registry = SkillRegistry(settings.skills_dir)
        self.registry.register(
            "security-review", SecurityRuleReviewer(),
            "1.0.0", "Security, injection and secret detection",
        )
        self.registry.register(
            "reliability-review", ReliabilityRuleReviewer(),
            "1.0.0", "Reliability and observability review",
        )
        # 有模型配置时注册使用当前提示词的模型审查器。
        if self.llm_config:
            active = self.store.get_active_skill_version("llm-review")
            self.registry.register(
                "llm-review",
                self._build_llm_reviewer(active["prompt"] if active else ""),
                "1.0.0", "Context-aware AI code review via %s" % self.llm_config["provider"],
            )
        self.registry.reload()
        self.chat_client = (
            JsonChatClient(
                str(self.llm_config["base_url"]), str(self.llm_config["api_key"]),
                str(self.llm_config["model"]), str(self.llm_config["provider"]),
                settings.timeout_seconds, dict(self.llm_config.get("headers") or {}),
            ) if self.llm_config else None
        )
        self.reviewer = self._build_agentic_reviewer()
        self.harness = ReviewHarness(
            self.store, self.reviewer, settings.max_steps, settings.timeout_seconds,
            observability=self.observability,
        )
        self.github = GitHubClient(settings.github_token)
        repair_verifier = RepairVerifier(
            settings.repair_test_command, settings.repair_verify_timeout_seconds
        )
        self.fixer = (
            VerifiedPatchFixer(self.chat_client, repair_verifier)
            if self.chat_client else SuggestionOnlyFixer()
        )
        self.auth = AuthManager(
            self.store, settings.auth_secret, settings.session_ttl_seconds,
            settings.bootstrap_admin_username, settings.bootstrap_admin_password,
            settings.default_tenant_id,
        )
        self.releases = ReleaseManager(self.store)
        self.alerts = AlertManager(
            self.store, settings.alert_failure_rate, settings.alert_min_samples
        )
        self.evolution = EvolutionEngine(
            self.store,
            reviewer_factory=self._build_llm_reviewer if self.llm_config else None,
            min_cases=settings.eval_min_cases,
            max_cases=settings.eval_max_cases,
            min_improvement=settings.eval_min_improvement,
            min_holdout_cases=settings.eval_min_holdout_cases,
            max_metric_regression=settings.eval_max_metric_regression,
            candidate_generator=(
                RootCauseEvolutionGenerator(self.chat_client)
                if self.chat_client else None
            ),
        )
        self.skill_evolution = SkillEvolutionEngine(
            self.store,
            reviewer_factory=(lambda artifact: AgentSkillReplayReviewer(
                    artifact, self.chat_client,
                    settings.agent_token_budget,
                    settings.agent_time_budget_seconds,
                )) if self.chat_client else None,
            min_cases=settings.eval_min_cases,
            max_cases=settings.eval_max_cases,
            min_improvement=settings.eval_min_improvement,
            min_holdout_cases=settings.eval_min_holdout_cases,
            max_metric_regression=settings.eval_max_metric_regression,
        )
        self.queue = TaskQueue(
            self._process_queued, settings.async_workers, settings.redis_url,
            settings.queue_max_attempts, settings.queue_lease_seconds,
            self._on_dead_letter,
        )

    # 使用已解析的端点与密钥创建兼容模型接口的审查器。
    def _build_llm_reviewer(self, prompt: str = "") -> OpenAICompatibleReviewer:
        # 缺少模型配置时拒绝创建需要访问模型的审查器。
        if not self.llm_config:
            raise RuntimeError("no LLM provider is configured")
        return OpenAICompatibleReviewer(
            str(self.llm_config["base_url"]),
            str(self.llm_config["api_key"]),
            str(self.llm_config["model"]),
            self.settings.timeout_seconds,
            system_prompt=prompt,
            provider=str(self.llm_config["provider"]),
            extra_headers=dict(self.llm_config.get("headers") or {}),
        )

    # 将当前提示词、回放通过的运行策略与租户启用的 Skill 注入协作审查器。
    def _build_agentic_reviewer(self) -> AgenticReviewer:
        enabled = {
            item.strip() for item in self.settings.enabled_agents.split(",") if item.strip()
        }
        unknown = enabled.difference({
            "lead", "security", "correctness-reliability", "critic"
        })
        # 无法调度未知角色，启动前报告配置项。
        if unknown:
            raise ValueError("unsupported enabled Agent role(s): %s" % ", ".join(sorted(unknown)))
        active_prompt = self.store.get_active_skill_version("llm-review")
        structured_config = {}
        # 有激活提示词版本时查询它关联的结构化演进决定。
        if active_prompt:
            run = next((
                item for item in self.store.list_evolution_runs(200)
                if int(item.get("candidate_version") or 0) == int(active_prompt["version"])
                and (item.get("metrics") or {}).get("structured_candidate")
            ), None)
            # 匹配到演进记录时把其中的候选策略用于当前审查器。
            if run:
                structured_config = (
                    run["metrics"]["structured_candidate"].get("candidate") or {}
                )
        return AgenticReviewer(
            self.store, self.chat_client,
            self.settings.agent_token_budget,
            self.settings.agent_time_budget_seconds,
            self.settings.llm_input_cost_per_million,
            self.settings.llm_output_cost_per_million,
            enabled,
            [
                item for item in self.registry.reviewers()
                if not isinstance(item, OpenAICompatibleReviewer)
            ],
            None,
            self.settings.repair_test_command,
            active_prompt["prompt"] if active_prompt else "",
            structured_config,
            self.memory,
            self.context_manager,
            self._active_agent_skills,
        )

    # 把任务、仓库、租户和 diff 交给统一审查流程执行。
    def _run_review(
        self, task_id: str, repository: str, pull_request: Optional[int],
        diff: str, tenant_id: str, *, fail_task: bool = True,
    ):
        return self.harness.run(
            task_id, repository, pull_request, diff, tenant_id, fail_task=fail_task,
        )

    # 重载磁盘 Skill 与当前提示词，再刷新审查器和流程实例。
    def reload_skills(self) -> list:
        # 模型已经配置时重新读取激活提示词并更新模型审查器。
        if self.llm_config:
            active = self.store.get_active_skill_version("llm-review")
            self.registry.register(
                "llm-review",
                self._build_llm_reviewer(active["prompt"] if active else ""),
                "1.0.0", "Context-aware AI code review via %s" % self.llm_config["provider"],
            )
        self.registry.reload()
        skills = self.registry.list()
        self.reviewer = self._build_agentic_reviewer()
        self.harness = ReviewHarness(
            self.store, self.reviewer, self.settings.max_steps, self.settings.timeout_seconds,
            observability=self.observability,
        )
        return skills

    # 合并磁盘上的内置 Skill 与租户启用的版本，同名时使用租户版本。
    def _active_agent_skills(self, tenant_id: str) -> list:
        values = {skill.name: skill for skill in self.registry.agent_skills()}
        # 将租户启用的制品逐个加载，按 Skill 名覆盖磁盘默认版本。
        for version in self.store.list_active_skill_artifacts(tenant_id):
            artifact = validate_artifact(version["artifact"], version["skill_name"])
            values[version["skill_name"]] = AgentSkill.from_artifact(
                artifact, str(version["version"])
            )
        return [values[name] for name in sorted(values)]

    # 返回基础扫描器及当前租户可用的 Agent Skill。
    def list_skills(self, tenant_id: str) -> list:
        scanners = [item for item in self.registry.list() if item.get("kind") == "scanner"]
        return scanners + [{
            "name": skill.name, "version": skill.version,
            "description": skill.description, "source": skill.source,
            "kind": "agent-skill", "sandboxed": False,
            "permissions": list(skill.allowed_tools),
            "content_sha256": skill.content_sha256,
            "resources": list(skill.resource_paths),
        } for skill in self._active_agent_skills(tenant_id)]

    # 检查仓库名称和 diff 字节数，拦截无效或超限请求。
    def _validate_review(self, repository: str, diff: str) -> None:
        # 拒绝缺失或超过存储长度限制的仓库标识。
        if not repository or len(repository) > 250:
            raise ValueError("repository is required and must be at most 250 characters")
        size = len(diff.encode("utf-8"))
        # 空 diff 无可审查的变更，返回参数错误。
        if size == 0:
            raise ValueError("diff is required")
        # 限制 diff 字节数，避免超大载荷占用存储和模型上下文。
        if size > self.settings.max_diff_bytes:
            raise ValueError("diff exceeds maximum size of %d bytes" % self.settings.max_diff_bytes)

    # 在进入 agentic 流程前确认模型已经配置。
    def _require_agentic_model(self) -> None:
        # agentic 模式需要模型客户端，缺少时拒绝创建任务。
        if self.chat_client is None:
            raise RuntimeError("agentic review requires a configured model")

    # 生成任务 ID，保存租户、目标仓库和后续执行所需的选项。
    def _create_task(
        self, repository: str, diff: str, pull_request: Optional[int], source: str,
        tenant_id: str = "default", repository_root: str = "",
        enabled_agents: Optional[list] = None,
        enabled_skills: Optional[list] = None,
    ) -> str:
        task_id = str(uuid.uuid4())
        encoded = diff.encode("utf-8")
        assignment = self.releases.assignment(tenant_id, "llm-review", task_id)
        self.store.create(task_id, repository, pull_request, {
            "source": source, "diff_bytes": len(encoded), "diff_sha256": hashlib.sha256(encoded).hexdigest(),
            "release_lane": assignment["lane"], "shadow": assignment["shadow"],
            "mode": RunMode.AGENTIC.value,
            "repository_root": repository_root,
            "enabled_agents": enabled_agents or [],
            "enabled_skills": enabled_skills or [],
        }, tenant_id)
        self.store.save_task_payload(task_id, diff)
        return task_id

    # 先持久化任务及其输入，再把待执行载荷交给队列。
    def _create_deferred_task(
        self, repository: str, pull_request: Optional[int], source: str,
        tenant_id: str, payload: Dict[str, Any],
    ) -> str:
        task_id = str(uuid.uuid4())
        assignment = self.releases.assignment(tenant_id, "llm-review", task_id)
        self.store.create(task_id, repository, pull_request, {
            "source": source, "diff_pending": True,
            "release_lane": assignment["lane"], "shadow": assignment["shadow"],
            **payload,
            "mode": RunMode.AGENTIC.value,
        }, tenant_id)
        return task_id

    # 通过同步入口校验并创建任务，等待报告生成后返回。
    def create_review(
        self, repository: str, diff: str, pull_request: Optional[int] = None,
        source: str = "api", tenant_id: str = "default", mode: str = "",
        repository_root: str = "", enabled_agents: Optional[list] = None,
        enabled_skills: Optional[list] = None,
    ) -> Dict[str, Any]:
        self._validate_review(repository, diff)
        RunMode.parse(mode) if mode else None
        self._require_agentic_model()
        self._validate_repository_root(repository_root)
        self._validate_enabled_agents(enabled_agents)
        self._validate_enabled_skills(enabled_skills, tenant_id)
        self._authorize_repository(tenant_id, repository)
        task_id = self._create_task(
            repository, diff, pull_request, source, tenant_id,
            repository_root, enabled_agents, enabled_skills,
        )
        # 在追踪范围内同步执行审查，成功后计入对应发布通道的结果。
        try:
            with self.observability.span(
                "review", task_id, task_id=task_id, tenant_id=tenant_id,
                repository=repository,
            ), metrics.timer("review_duration"):
                report = self._run_review(
                    task_id, repository, pull_request, diff, tenant_id
                )
            metrics.inc("reviews_total")
            lane = (self.store.get(task_id, tenant_id).get("input") or {}).get(
                "release_lane", "stable"
            )
            self.releases.observe(tenant_id, "llm-review", False, lane)
            return {"task_id": task_id, "state": "SUCCESS", "report": report.to_dict()}
        # 同步执行失败时记录灰度失败与统计，然后继续抛出原错误。
        except Exception:
            task = self.store.get(task_id, tenant_id) or {}
            lane = (task.get("input") or {}).get("release_lane", "stable")
            self.releases.observe(tenant_id, "llm-review", True, lane)
            self.alerts.evaluate(tenant_id)
            raise

    # 通过异步入口持久化待执行任务，再交给队列处理。
    def enqueue_review(
        self, repository: str, diff: str, pull_request: Optional[int] = None,
        source: str = "api", github_issue_url: str = "", installation_id: Optional[int] = None,
        tenant_id: str = "default", mode: str = "", repository_root: str = "",
        enabled_agents: Optional[list] = None,
        enabled_skills: Optional[list] = None,
    ) -> Dict[str, Any]:
        self._validate_review(repository, diff)
        RunMode.parse(mode) if mode else None
        self._require_agentic_model()
        self._validate_repository_root(repository_root)
        self._validate_enabled_agents(enabled_agents)
        self._validate_enabled_skills(enabled_skills, tenant_id)
        self._authorize_repository(tenant_id, repository)
        task_id = self._create_task(
            repository, diff, pull_request, source, tenant_id,
            repository_root, enabled_agents, enabled_skills,
        )
        self.queue.submit({
            "task_id": task_id, "repository": repository, "pull_request": pull_request,
            "github_issue_url": github_issue_url, "installation_id": installation_id,
            "tenant_id": tenant_id,
        }, message_id=task_id)
        metrics.inc("reviews_enqueued_total")
        return {"task_id": task_id, "state": "PENDING", "queue": self.queue.backend}

    # 消费任务时按需获取 GitHub diff，完成审查后按配置回写 PR 评论。
    def _process_queued(self, payload: Dict[str, Any]) -> None:
        task_id = payload["task_id"]
        task = self.store.get(task_id)
        # 任务已被删除时标记永久失败，避免重复投递无效任务。
        if not task:
            raise PermanentTaskError("task record no longer exists")
        tenant_id = payload.get("tenant_id") or task.get("tenant_id") or "default"
        diff = self.store.get_task_payload(task_id)
        # GitHub 事件尚未持久化 diff 时，先校验仓库访问再拉取变更。
        if diff is None and payload.get("diff_url"):
            client = (
                self.github_client_for_installation(payload.get("installation_id"))
                if payload.get("installation_id") else self.github
            )
            client.ensure_repository_access(payload["repository"])
            diff = client.fetch_diff(payload["diff_url"])
            self._validate_review(payload["repository"], diff)
            encoded = diff.encode("utf-8")
            self.store.save_task_payload(task_id, diff)
            self.store.update_task_input(task_id, {
                "diff_pending": False, "diff_bytes": len(encoded),
                "diff_sha256": hashlib.sha256(encoded).hexdigest(),
            })
        # 拉取或读取后仍没有任务 diff 时终止重试。
        if diff is None:
            raise PermanentTaskError("task payload no longer exists")
        # 执行队列任务，写入成功统计，并按配置回写 GitHub 评论。
        try:
            with self.observability.span(
                "review.async", task_id, task_id=task_id, tenant_id=tenant_id,
            ), metrics.timer("review_duration"):
                report = self._run_review(
                    task_id, payload["repository"], payload.get("pull_request"), diff,
                    tenant_id, fail_task=False,
                )
            metrics.inc("reviews_total")
            lane = (task.get("input") or {}).get("release_lane", "stable")
            self.releases.observe(tenant_id, "llm-review", False, lane)
            # 只有启用了自动回写且存在目标 issue 时才同步报告评论。
            if payload.get("github_issue_url") and self.settings.auto_post_review:
                client = self.github_client_for_installation(payload.get("installation_id"))
                client.upsert_comment(
                    payload["github_issue_url"], to_markdown(report.to_dict()),
                    "<!-- evoagent-review:%s -->" % task_id,
                )
        # 主动取消结束当前投递，后续只由用户明确发起续跑。
        except TaskCancelled:
            return
        # 记录队列执行失败与灰度结果，将异常交给投递层决定重试。
        except Exception:
            metrics.inc("reviews_failed_total")
            lane = (task.get("input") or {}).get("release_lane", "stable")
            self.releases.observe(tenant_id, "llm-review", True, lane)
            self.alerts.evaluate(tenant_id)
            raise

    # 将队列终止失败映射为任务失败，保护已进入终态的任务。
    def _on_dead_letter(self, payload: Dict[str, Any], error: str) -> None:
        task_id = payload.get("task_id", "")
        tenant_id = payload.get("tenant_id", "default")
        task = self.store.get(task_id, tenant_id) if task_id else None
        # 死信只把仍未结束的任务改为失败，保留已有终态。
        if task and task.get("state") not in {
            TaskState.SUCCESS.value, TaskState.FAILED.value, TaskState.CANCELLED.value,
        }:
            step = max(
                [int(item.get("step", 0)) for item in task.get("trace", [])] or [0]
            ) + 1
            self.store.fail(
                task_id, error,
                TraceEvent(
                    step, TaskState.FAILED,
                    "Task entered the dead-letter queue: %s" % error, utc_now(),
                ),
            )
        self.store.create_alert(
            tenant_id, "dlq:%s" % (task_id or "unknown"), "critical",
            "Task %s entered the dead-letter queue: %s" % (task_id, error),
        )
        metrics.inc("dead_letters_total")

    # 先声明 delivery ID，再筛选 PR 事件并提交异步任务。
    def handle_github_pull_request(
        self, payload: Dict[str, Any], delivery_id: str,
        payload_sha256: str, tenant_id: str = "",
    ) -> Dict[str, Any]:
        installation_id = (payload.get("installation") or {}).get("id")
        tenant_id = tenant_id or (
            self.store.installation_tenant(installation_id) if installation_id else None
        ) or self.settings.default_tenant_id
        # 投递已处理时复用其任务 ID，避免重复排队。
        if not self.store.claim_webhook(
            delivery_id, tenant_id, "pull_request", payload_sha256
        ):
            existing = self.store.get_webhook(delivery_id) or {}
            return {
                "duplicate": True, "task_id": existing.get("task_id"),
                "state": "PENDING" if existing.get("task_id") else "ACCEPTED",
            }
        action = payload.get("action")
        # 非创建、重开或同步事件记录为已处理，然后返回忽略。
        if action not in {"opened", "reopened", "synchronize"}:
            self.store.complete_webhook(delivery_id, None)
            return {"ignored": True, "reason": "unsupported pull_request action: %s" % action}
        self._require_agentic_model()
        pull = payload.get("pull_request") or {}
        repository = (payload.get("repository") or {}).get("full_name", "")
        number = payload.get("number")
        diff_url = pull.get("diff_url")
        # PR 载荷缺少仓库、整数编号或 diff 地址时拒绝建立任务。
        if not repository or not isinstance(number, int) or not diff_url:
            raise ValueError("invalid GitHub pull_request payload")
        self._authorize_repository(tenant_id, repository)
        task_id = self._create_deferred_task(
            repository, number, "github-webhook", tenant_id,
            {"diff_url": diff_url},
        )
        self.queue.submit({
            "task_id": task_id, "repository": repository, "pull_request": number,
            "github_issue_url": pull.get("issue_url", ""),
            "installation_id": installation_id, "tenant_id": tenant_id,
            "diff_url": diff_url,
        }, message_id=task_id)
        metrics.inc("reviews_enqueued_total")
        result = {"task_id": task_id, "state": "PENDING", "queue": self.queue.backend}
        self.store.complete_webhook(delivery_id, result["task_id"])
        result["will_post_to_github"] = self.settings.auto_post_review
        return result

    # 在共享 GitHub 客户端和安装级客户端之间按配置选择。
    def github_client_for_installation(self, installation_id: Optional[int] = None) -> GitHubClient:
        # 没有安装标识时使用共享 GitHub 客户端。
        if installation_id is None:
            return self.github
        # 安装级访问需要 App ID 和签名密钥路径。
        if not self.settings.github_app_id or not self.settings.github_private_key_path:
            raise ValueError("GitHub App credentials are not configured")
        token = GitHubAppAuthenticator(
            self.settings.github_app_id, self.settings.github_private_key_path
        ).installation_token(installation_id)
        return GitHubClient(token)

    # 从已保存的 PR 报告生成修复，执行前核验目标仓库的写权限。
    def create_fix(
        self, task_id: str, installation_id: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> dict:
        task = self.store.get(task_id, tenant_id)
        # 找不到已完成的报告时无法生成可验证修复。
        if not task or not task.get("report"):
            raise ValueError("completed task not found")
        # 自动提交只能针对绑定了 PR 的任务执行。
        if task.get("pull_request") is None:
            raise ValueError("fix commits require a GitHub pull request task")
        actual_tenant = task.get("tenant_id") or tenant_id or "default"
        # 缺少目标仓库的自动修复许可时拒绝远程写入。
        if not self.store.repository_allowed(actual_tenant, task["repository"], True):
            raise PermissionError("automatic repair is not enabled for this repository")
        result = self.fixer.create_fix_commits(
            self.github_client_for_installation(installation_id),
            task["repository"], task["pull_request"], task["report"],
        )
        metrics.inc("fix_runs_total")
        return result

    # 反馈只关联已成功生成报告的任务，同时写入失败案例表和审查记忆。
    def record_feedback(
        self, task_id: str, category: str, finding: Optional[dict], note: str,
        tenant_id: Optional[str] = None,
    ) -> dict:
        task = self.store.get(task_id, tenant_id)
        # 反馈必须关联当前租户可访问的任务。
        if not task:
            raise ValueError("task not found")
        # 只接收已经成功生成报告的任务反馈。
        if task.get("state") != "SUCCESS" or not task.get("report"):
            raise ValueError("feedback requires a completed review task")
        # 未知反馈类别无法参与后续统计与演进，拒绝保存。
        if category not in {"false_positive", "missed_issue", "bad_fix", "accepted"}:
            raise ValueError("unsupported feedback category")
        self.store.record_failure_case(task_id, category, {"finding": finding, "note": note[:2000]})
        self.memory.remember_feedback(
            task.get("tenant_id") or tenant_id or "default", task["repository"],
            task_id, category, finding, note[:2000],
        )
        metrics.inc("feedback_total")
        return {"recorded": True, "category": category}

    # 从已保存的输入重新入队，由审查流程恢复已有检查点。
    def resume_task(
        self, task_id: str, tenant_id: Optional[str] = None, *,
        expected_state: Optional[str] = None,
    ) -> dict:
        if expected_state is not None and expected_state not in RETRYABLE_TASK_STATES:
            raise ValueError("expected_state must be FAILED or CANCELLED")
        task = self.store.get(task_id, tenant_id)
        # 找不到当前租户的任务时拒绝恢复。
        if not task:
            raise ValueError("task not found")
        tenant_id = task["tenant_id"]
        state = task["state"]
        self._authorize_repository(tenant_id, task["repository"])
        # 页面状态过期时，用最新状态刷新界面，避免再次投递已恢复的任务。
        if expected_state is not None and expected_state != state:
            return {"task_id": task_id, "state": state, "resumed": False}
        # 成功任务可以直接返回报告，避免重新入队和调用模型。
        if state == TaskState.SUCCESS.value:
            return {"task_id": task_id, "state": state, "report": task["report"]}
        # 原始 diff 已不可用时无法恢复节点运行。
        if self.store.get_task_payload(task_id) is None:
            raise ValueError("task payload is no longer available")
        pending = TaskState.PENDING.value
        restarting = state in RETRYABLE_TASK_STATES
        # 重新入队前清除旧错误和取消标志，同时原子地占用已停止的任务。
        if restarting and not self.store.update_resume_state(task_id, tenant_id, state, pending):
            current = self.store.get(task_id, tenant_id)
            if not current:
                raise ValueError("task not found")
            return {"task_id": task_id, "state": current["state"], "resumed": False}
        try:
            self.queue.submit({
                "task_id": task_id, "repository": task["repository"],
                "pull_request": task.get("pull_request"), "tenant_id": tenant_id,
            }, message_id=task_id)
        except Exception:
            # 投递失败时恢复原终态，保留原错误和再次重试的入口。
            if restarting:
                self.store.update_resume_state(
                    task_id, tenant_id, pending, state,
                    cancel_requested=bool(task["cancel_requested"]), error=task["error"],
                )
            raise
        return {"task_id": task_id, "state": pending, "resumed": True}

    # 将当前租户的取消请求持久化，供运行时检测。
    def cancel_task(self, task_id: str, tenant_id: Optional[str] = None) -> bool:
        return self.store.request_cancel(task_id, tenant_id)

    # 为已按租户鉴权的任务提取协作进度；检查点中的内部上下文不对外返回。
    def task_review_progress(self, task: dict) -> Optional[dict]:
        if task.get("report") or task["state"] in {TaskState.PENDING.value, TaskState.PLANNING.value}:
            return None
        node = "agentic-lead-session"
        checkpoint = self.store.load_checkpoints(task["id"], node=node).get(node) or {}
        state = checkpoint.get("state") or {}
        if state.get("protocol") != "lead-workers-v3" or not state.get("session"):
            return None
        session = state["session"]
        return {
            "active_node": session.get("active_node"),
            "updated_at": checkpoint["updated_at"],
            "scanner_complete": bool(session.get("scanner_complete")),
            "scanner_results": session["scanner_findings"],
            "risk_level": session["risk_level"],
            "lead": {
                "delegation": session.get("lead_delegation"),
                "assessments": session["lead_assessments"],
                "final": session["lead_final"],
            },
            "assignments": session["delegations"],
            "worker_results": list(session["worker_results"].values()),
            "initial_worker_results": list((session.get("initial_worker_results") or {}).values()),
            "revision_requests": session.get("revision_requests") or [],
            "revision_results": list(session["revision_results"].values()),
            "critic_enabled": session.get("critic_enabled"),
            "critic_complete": bool(session.get("critic_complete")),
            "critic_decisions": session["critic_decisions"],
        }

    # 根据租户与仓库绑定校验审查访问权限。
    def _authorize_repository(self, tenant_id: str, repository: str) -> None:
        # 未获租户仓库授权时拒绝启动审查。
        if not self.store.repository_allowed(tenant_id, repository):
            raise PermissionError("repository is not authorized for this tenant")

    # 将可选检出路径规范化为存在的绝对目录。
    @staticmethod
    def _validate_repository_root(repository_root: str) -> None:
        # 只提供 diff 的调用可省略仓库检出路径。
        if not repository_root:
            return
        import os
        # 本地检出必须是实际存在的绝对目录。
        if not os.path.isabs(repository_root) or not os.path.isdir(repository_root):
            raise ValueError("repository_root must be an existing absolute directory")

    # 校验请求中的角色列表，拒绝运行时不支持的名称。
    @staticmethod
    def _validate_enabled_agents(enabled_agents: Optional[list]) -> None:
        # 省略角色参数时使用配置中的默认角色集合。
        if enabled_agents is None:
            return
        allowed = {"lead", "security", "correctness-reliability", "critic"}
        unknown = set(enabled_agents).difference(allowed)
        # 对不受支持的角色名称返回明确错误。
        if unknown:
            raise ValueError("unsupported enabled Agent role(s): %s" % ", ".join(sorted(unknown)))

    # 校验请求中的 Skill 列表，拒绝当前租户没有启用的名称。
    def _validate_enabled_skills(
        self, enabled_skills: Optional[list], tenant_id: str,
    ) -> None:
        # 未显式指定 Skill 时沿用默认选择。
        if enabled_skills is None:
            return
        # Skill 参数中的每项都必须是名称字符串。
        if not all(isinstance(item, str) for item in enabled_skills):
            raise ValueError("enabled_skills must contain Agent Skill names")
        available = {skill.name for skill in self._active_agent_skills(tenant_id)}
        unknown = set(enabled_skills).difference(available)
        # 拒绝当前租户无法使用的 Skill 名称。
        if unknown:
            raise ValueError(
                "unknown enabled Agent Skill(s): %s" % ", ".join(sorted(unknown))
            )
