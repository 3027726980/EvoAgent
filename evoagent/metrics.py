# 汇总服务计数与计时，并输出 Prometheus 文本。
import threading
import time
from collections import defaultdict
from contextlib import contextmanager


class Metrics:
    # 准备计数和耗时聚合容器，并用锁协调并发读取和写入。
    def __init__(self):
        self._lock = threading.Lock()
        self.counters = defaultdict(float)
        self.duration_sum = defaultdict(float)
        self.duration_count = defaultdict(int)

    # 在线程锁内递增指定指标的累计值。
    def inc(self, name: str, value: float = 1.0) -> None:
        with self._lock:
            self.counters[name] += value

    # 将操作耗时记录到聚合指标，供管理台之外的监控采集。
    @contextmanager
    def timer(self, name: str):
        started = time.monotonic()
        # 把调用者的业务操作放在计时区间内。
        try:
            yield
        # 无论操作成功或抛异常，都累加一次耗时和调用次数。
        finally:
            elapsed = time.monotonic() - started
            with self._lock:
                self.duration_sum[name] += elapsed
                self.duration_count[name] += 1

    # 输出按名称排序的 Prometheus 样本，耗时统一以秒表示。
    def prometheus(self) -> str:
        with self._lock:
            lines = []
            # 按名称输出累积计数和对应的 Prometheus 类型声明。
            for name, value in sorted(self.counters.items()):
                lines.extend(["# TYPE evoagent_%s counter" % name, "evoagent_%s %s" % (name, value)])
            # 按名称输出耗时总和与样本数，供监控计算平均耗时。
            for name, value in sorted(self.duration_sum.items()):
                lines.extend([
                    "# TYPE evoagent_%s_seconds summary" % name,
                    "evoagent_%s_seconds_sum %s" % (name, value),
                    "evoagent_%s_seconds_count %s" % (name, self.duration_count[name]),
                ])
        return "\n".join(lines) + "\n"


metrics = Metrics()

