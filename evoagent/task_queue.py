# 为异步审查提供内存执行和 Redis Streams 投递，并记录终止失败。
"""Durable task delivery with ACK, leases, retry backoff and a dead-letter queue."""
import json
import queue
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional


class PermanentTaskError(RuntimeError):
    """An error that must not be retried."""


class TaskQueue:
    STREAM = "evoagent:review:stream"
    DLQ = "evoagent:review:dlq"
    GROUP = "evoagent-workers"

    # 初始化线程池、投递策略和死信回调，按配置连接 Redis。
    def __init__(
        self, handler: Callable[[Dict[str, Any]], None], workers: int = 2,
        redis_url: str = "", max_attempts: int = 3, lease_seconds: int = 60,
        on_dead_letter: Optional[Callable[[Dict[str, Any], str], None]] = None,
    ):
        self.handler = handler
        self.redis_url = redis_url
        self.max_attempts = max_attempts
        self.lease_seconds = lease_seconds
        self.on_dead_letter = on_dead_letter
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="evoagent-worker")
        self._redis = None
        self._memory: queue.Queue = queue.Queue()
        self._memory_dlq = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.consumer = "%s-%s" % (socket.gethostname(), uuid.uuid4().hex[:8])
        # 配置 Redis URL 时建立持久投递后端并启动消费循环。
        if redis_url:
            # 仅在使用 Redis 队列时加载对应客户端依赖。
            try:
                import redis
            # 缺少 Redis 客户端时给出当前模式的依赖提示。
            except ImportError as exc:
                raise RuntimeError("Redis mode requires: pip install redis") from exc
            self._redis = redis.Redis.from_url(redis_url, decode_responses=True)
            self._redis.ping()
            # 创建消费组，允许多个 Worker 从同一 Stream 分担投递。
            try:
                self._redis.xgroup_create(self.STREAM, self.GROUP, id="0", mkstream=True)
            # 消费组已存在时沿用，其他 Redis 错误仍向上抛出。
            except redis.ResponseError as exc:
                # 只有消费组已存在属于可恢复情况，其他响应错误继续传播。
                if "BUSYGROUP" not in str(exc):
                    raise
            # 按配置的并发数启动 Redis Worker。
            for _ in range(workers):
                self._executor.submit(self._redis_worker)

    # 返回用于管理台展示的当前投递后端。
    @property
    def backend(self) -> str:
        return "redis-streams" if self._redis else "memory-acked"

    # 逻辑消息 ID 跨重投保持稳定，Redis Stream 的条目 ID 由每次入队单独生成。
    def submit(self, payload: Dict[str, Any], message_id: str = "") -> str:
        envelope = {
            "message_id": message_id or str(payload.get("task_id") or uuid.uuid4()),
            "attempt": 0,
            "payload": payload,
            "submitted_at": time.time(),
        }
        # 有 Redis 后端时把任务信封序列化到 Stream。
        if self._redis:
            self._redis.xadd(self.STREAM, {"envelope": json.dumps(envelope, ensure_ascii=False)})
        # 无 Redis 时直接提交内存线程池。
        else:
            self._executor.submit(self._deliver, envelope)
        return envelope["message_id"]

    # 不可重试或达到上限的消息进死信队列。Redis 重新入队，内存路径用定时器退避。
    def _deliver(self, envelope: Dict[str, Any]) -> bool:
        envelope["attempt"] = int(envelope.get("attempt", 0)) + 1
        # 执行消息对应的业务处理器，成功后允许消费端确认。
        try:
            self.handler(envelope["payload"])
            return True
        # 永久错误直接进入死信，不再占用重试次数。
        except PermanentTaskError as exc:
            self._dead_letter(envelope, str(exc))
            return False
        # 可重试错误按剩余次数进入重投或死信路径。
        except Exception as exc:
            # 重试次数已耗尽时将失败消息写入死信队列。
            if envelope["attempt"] >= self.max_attempts:
                self._dead_letter(envelope, str(exc))
            # Redis 后端以同一逻辑消息 ID 写入新条目供重投。
            elif self._redis:
                self._redis.xadd(self.STREAM, {
                    "envelope": json.dumps(envelope, ensure_ascii=False)
                })
            # 内存后端用有界指数退避调度重试，避免阻塞当前线程。
            else:
                delay = min(2 ** (envelope["attempt"] - 1), 10)
                timer = threading.Timer(delay, self._submit_memory, args=(envelope,))
                timer.daemon = True
                timer.start()
            return False

    # 在队列仍运行时，把退避到期的内存任务重新交给线程池。
    def _submit_memory(self, envelope: Dict[str, Any]) -> None:
        # 队列关闭后不再提交已到期的定时重试任务。
        if not self._stop.is_set():
            self._executor.submit(self._deliver, envelope)

    # 消费新消息前回收过期租约。原消息须在完成、重新投递或写入死信后确认。
    def _redis_worker(self) -> None:
        # 在收到停止信号前循环回收旧条目和拉取新消息。
        while not self._stop.is_set():
            self._reclaim_stale()
            messages = self._redis.xreadgroup(
                self.GROUP, self.consumer, {self.STREAM: ">"}, count=1, block=1000
            )
            # 逐个处理本轮读取到的 Stream 批次。
            for _stream, entries in messages:
                # 对每条新消息解析信封，完成或可靠重投后确认。
                for redis_id, fields in entries:
                    # 读取 Stream 条目中的业务信封。
                    try:
                        envelope = json.loads(fields["envelope"])
                    # 无法解析的条目进入死信后确认，避免反复处理损坏消息。
                    except Exception as exc:
                        envelope = {
                            "message_id": redis_id, "attempt": self.max_attempts,
                            "payload": {}, "submitted_at": time.time(),
                        }
                        self._dead_letter(envelope, "invalid queue envelope: %s" % exc)
                        self._redis.xack(self.STREAM, self.GROUP, redis_id)
                        continue
                    # 投递业务消息，并在处理或可靠重投完成后确认原条目。
                    try:
                        self._deliver(envelope)
                        # 任务完成、重投成功或写入死信后再确认。
                        self._redis.xack(self.STREAM, self.GROUP, redis_id)
                    # 投递或确认失败时保留待确认条目，交给租约恢复路径。
                    except Exception:
                        # 基础设施失败时保留待确认状态，由租约回收路径重试。
                        continue

    # 将秒级租约换算为 Redis 的毫秒空闲阈值，分批接管未确认的消息。
    def _reclaim_stale(self) -> None:
        # 接管超过空闲阈值的未确认条目，逐条处理并确认。
        try:
            result = self._redis.xautoclaim(
                self.STREAM, self.GROUP, self.consumer,
                min_idle_time=self.lease_seconds * 1000, start_id="0-0", count=10,
            )
            entries = result[1] if len(result) > 1 else []
            # 逐条重新投递接管的过期消息，成功处理后确认原条目。
            for redis_id, fields in entries:
                envelope = json.loads(fields["envelope"])
                self._deliver(envelope)
                self._redis.xack(self.STREAM, self.GROUP, redis_id)
        # 无法回收旧消息时继续主消费循环处理新消息。
        except Exception:
            # 回收失败时继续处理新消息，兼容不支持 XAUTOCLAIM 的 Redis。
            return

    # 保存终止失败的任务载荷和原因，再通知业务层。
    def _dead_letter(self, envelope: Dict[str, Any], error: str) -> None:
        item = {**envelope, "error": error[:2000], "failed_at": time.time()}
        # Redis 后端把终止记录写入持久死信 Stream。
        if self._redis:
            self._redis.xadd(self.DLQ, {"envelope": json.dumps(item, ensure_ascii=False)})
        # 内存后端在锁内保存死信，避免并发写冲突。
        else:
            with self._lock:
                self._memory_dlq.append(item)
        # 已注册死信回调时通知业务层更新任务状态。
        if self.on_dead_letter:
            self.on_dead_letter(envelope.get("payload") or {}, item["error"])

    # 从当前后端读取数量受限的死信记录。
    def dead_letters(self, limit: int = 100) -> list:
        # 使用 Redis 时按最近顺序读取有界的死信记录。
        if self._redis:
            rows = self._redis.xrevrange(self.DLQ, count=max(1, min(limit, 500)))
            return [json.loads(fields["envelope"]) for _id, fields in rows]
        with self._lock:
            return list(reversed(self._memory_dlq[-limit:]))

    # 查找原死信载荷，作为一次新的投递重新进入处理流程。
    def replay_dead_letter(self, message_id: str) -> bool:
        # 查找与请求消息 ID 匹配的死信。
        for item in self.dead_letters(500):
            # 找到匹配记录后重投原业务载荷，并返回成功。
            if item.get("message_id") == message_id:
                payload = item.get("payload") or {}
                self.submit(payload, message_id=message_id)
                return True
        return False

    # 通知消费循环结束，并关闭后台执行器。
    def close(self) -> None:
        self._stop.set()
        self._executor.shutdown(wait=False)
