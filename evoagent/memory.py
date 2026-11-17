# 管理按租户和仓库隔离的审查记忆，区分工作观察、历史事件和已确认经验。
"""Tenant-aware working, episodic and semantic memory for review agents."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .store import utc_now


TOKEN = re.compile(r"[A-Za-z0-9_./:-]{2,}")
VALID_SCOPES = {"working", "episodic", "semantic", "procedural"}


# 将文本拆成可比较的关键词集合，用于记忆索引和召回。
def _tokens(value: str) -> set:
    return {item.lower() for item in TOKEN.findall(value)}


class MemoryManager:
    """Persist and retrieve bounded memories without hiding store side effects."""

    # 配置记忆的开关、检索上限以及各类记录的保留时长。
    def __init__(
        self, store, enabled: bool = True, recall_limit: int = 6,
        working_ttl_seconds: int = 86400,
    ):
        self.store = store
        self.enabled = enabled
        self.recall_limit = max(1, recall_limit)
        self.working_ttl_seconds = max(60, working_ttl_seconds)

    # 限制单条记忆的内容规模，并按类别计算过期时间后持久化。
    def remember(
        self, tenant_id: str, repository: str, scope: str, kind: str,
        content: str, metadata: Optional[Dict[str, Any]] = None,
        task_id: str = "", agent: str = "", importance: float = 0.5,
        ttl_seconds: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        # 关闭记忆或内容为空时无需写入记录。
        if not self.enabled or not content.strip():
            return None
        # 只接受存储和检索协议定义的记忆类别。
        if scope not in VALID_SCOPES:
            raise ValueError("unsupported memory scope: %s" % scope)
        importance = max(0.0, min(1.0, float(importance)))
        metadata = dict(metadata or {})
        normalized = content.strip()[:8000]
        fingerprint = json.dumps({
            "tenant": tenant_id, "repository": repository, "scope": scope,
            "kind": kind, "content": normalized, "metadata": metadata,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        memory_id = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
        ttl = self.working_ttl_seconds if scope == "working" and ttl_seconds is None else ttl_seconds
        expires_at = None
        # 有保留期的记忆需计算 UTC 过期时间。
        if ttl:
            expires_at = (
                datetime.now(timezone.utc) + timedelta(seconds=max(1, int(ttl)))
            ).isoformat()
        record = {
            "id": memory_id, "tenant_id": tenant_id or "default",
            "repository": repository, "task_id": task_id, "agent": agent,
            "scope": scope, "kind": kind, "content": normalized,
            "keywords": sorted(_tokens(normalized) | _tokens(kind)),
            "metadata": metadata, "importance": importance,
            "created_at": utc_now(), "expires_at": expires_at,
        }
        return self.store.save_agent_memory(record)

    # 从当前租户和仓库读取有限候选，再按关键词重叠、重要性和候选顺序综合排名。
    def recall(
        self, tenant_id: str, repository: str, query: str,
        scopes: Sequence[str] = ("semantic", "episodic"),
        limit: Optional[int] = None, task_id: str = "",
    ) -> List[Dict[str, Any]]:
        # 关闭记忆时返回空召回结果。
        if not self.enabled:
            return []
        purge = getattr(self.store, "purge_expired_agent_memories", None)
        # 存储提供过期清理能力时先剔除历史失效记录。
        if purge:
            purge()
        # 过滤掉无效的记忆类别
        selected_scopes = tuple(scope for scope in scopes if scope in VALID_SCOPES)
        # 没有可查询的有效记忆类别时跳过存储读取。
        if not selected_scopes:
            return []
        # 从存储中读取有限数量的候选记忆
        candidates = self.store.list_agent_memories(
            tenant_id or "default", repository, selected_scopes, 200
        )
        # 指定任务时只保留绑定到该任务的候选。
        if task_id:
            candidates = [
                item for item in candidates if str(item.get("task_id", "")) == str(task_id)
            ]
        query_tokens = _tokens(query)
        ranked = []
        # 对每个候选综合查询覆盖率、词项相关性和记录重要性。
        for index, item in enumerate(candidates):
            memory_tokens = set(item.get("keywords") or []) | _tokens(item.get("content", ""))
            overlap = len(query_tokens.intersection(memory_tokens))
            coverage = overlap / max(1, len(query_tokens))
            specificity = overlap / max(1, len(memory_tokens))
            score = (
                coverage * 0.55 + specificity * 0.15
                + float(item.get("importance", 0.5)) * 0.25
                + (0.05 / (index + 1))
            )
            # 存在检索词但没有匹配时跳过普通记录，语义记忆仍可提供通用经验。
            if query_tokens and overlap == 0 and item.get("scope") != "semantic":
                continue
            value = dict(item)
            value["recall_score"] = round(score, 4)
            ranked.append(value)
        size = max(1, limit or self.recall_limit)
        return sorted(
            ranked,
            key=lambda item: (-item["recall_score"], item.get("created_at", "")),
        )[:size]

    # 读取同一任务的临时观察，并按指定角色过滤。
    def recall_working(
        self, tenant_id: str, repository: str, task_id: str, query: str = "",
        limit: Optional[int] = None, agent: str = "",
    ) -> List[Dict[str, Any]]:
        """Recall only the transient observations belonging to one review task."""
        # 工作记忆必须具备明确的任务 ID 才能召回。
        if not task_id:
            return []
        values = self.recall(
            tenant_id, repository, query, scopes=("working",),
            # Filter by agent after the store query; request the bounded
            # candidate set first so another role's higher-importance entries
            # cannot hide this role's own observations.
            limit=200 if agent else limit,
            task_id=task_id,
        )
        selected = [
            item for item in values
            if not agent or str(item.get("agent", "")) == str(agent)
        ]
        return selected[:max(1, limit or self.recall_limit)]

    # 写入本次角色工具调用产生的短期观察，供同角色后续步骤复用。
    def remember_observation(
        self, tenant_id: str, repository: str, task_id: str, agent: str,
        observation: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Store a bounded, factual tool observation for later roles in this task."""
        result = observation.get("result")
        evidence_id = result.get("evidence_id", "") if isinstance(result, dict) else ""
        output = result.get("output") if isinstance(result, dict) else result
        # 将工具输出编码为紧凑 JSON，便于保存和检索。
        try:
            rendered = json.dumps(output, ensure_ascii=False, default=str, separators=(",", ":"))
        # 无法序列化的工具结果降级为文本，再按同样的长度上限保存。
        except (TypeError, ValueError):
            rendered = str(output)
        content = "Agent %s tool %s at step %s: %s. Evidence: %s. Output: %s" % (
            agent, observation.get("tool", "unknown"), observation.get("step", 0),
            "ok" if observation.get("ok") else "failed", evidence_id,
            rendered[:4000] if observation.get("ok") else str(observation.get("error", ""))[:1000],
        )
        return self.remember(
            tenant_id, repository, "working", "tool_observation", content,
            {
                "tool": str(observation.get("tool", "")),
                "step": observation.get("step", 0), "ok": bool(observation.get("ok")),
                "evidence_id": evidence_id,
            }, task_id=task_id, agent=agent,
            importance=0.5 if observation.get("ok") else 0.3,
        )

    # 将已处理的问题与门禁决定写入可追溯的审查记忆。
    def remember_finding(
        self, tenant_id: str, repository: str, task_id: str,
        finding: Dict[str, Any], approved: bool, reasons: Iterable[str] = (),
    ) -> Optional[Dict[str, Any]]:
        decision = "approved" if approved else "rejected"
        # 构造门禁决定内容
        content = (
            "%s finding %s at %s:%s. Evidence: %s. Explanation: %s. "
            "Fix: %s. Decision reasons: %s"
        ) % (
            decision, finding.get("rule_id", "unknown"), finding.get("path", ""),
            finding.get("line", 0), finding.get("evidence", ""),
            finding.get("explanation", ""), finding.get("fix", ""),
            "; ".join(str(item) for item in reasons),
        )
        return self.remember(
            tenant_id, repository, "episodic", "finding_%s" % decision,
            content, {"finding": finding, "approved": approved}, task_id=task_id,
            importance=0.8 if approved else 0.45,
        )

    # 把确认反馈写成可召回经验，供后续相关审查参考。
    def remember_feedback(
        self, tenant_id: str, repository: str, task_id: str, category: str,
        finding: Optional[Dict[str, Any]], note: str,
    ) -> Optional[Dict[str, Any]]:
        finding = dict(finding or {})
        content = "Feedback %s for %s at %s:%s. Note: %s" % (
            category, finding.get("rule_id", "task"), finding.get("path", ""),
            finding.get("line", 0), note,
        )
        return self.remember(
            tenant_id, repository, "semantic", "review_feedback", content,
            {"category": category, "finding": finding}, task_id=task_id,
            importance=0.95 if category in {"false_positive", "missed_issue", "bad_fix"} else 0.7,
        )

    # 删除指定任务范围内的工作记忆，释放临时观察。
    def forget_working(self, task_id: str) -> int:
        # 关闭记忆时不执行临时记录删除。
        if not self.enabled:
            return 0
        return self.store.delete_agent_memories(task_id=task_id, scope="working")

    # 将任务结果归档为事件记忆，再清理同一任务的临时工作记忆。
    def consolidate_task(
        self, tenant_id: str, repository: str, task_id: str,
        summary: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Archive a compact task episode, then release transient working memory."""
        # 仅对已启用记忆且有任务标识的审查执行归档。
        if not self.enabled or not task_id:
            return None
        content = "Review task %s completed: %s" % (
            task_id,
            json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        )
        archived = self.remember(
            tenant_id, repository, "episodic", "task_summary", content,
            metadata={"summary": dict(summary)}, task_id=task_id,
            agent="agent-runtime", importance=0.65,
        )
        self.forget_working(task_id)
        return archived
