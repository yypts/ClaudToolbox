"""令牌桶速率限制与全局请求预算。

所有内置网络请求在发起前都必须获取令牌并消耗预算。外部工具（dirsearch/ffuf）
在调用前按字典行数预扣预算，执行后按实际请求数结算，并将速率参数转换为工具参数。
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass

from .errors import BudgetExceeded, StageCancelled
from .model import RateConfig


class BudgetReservation:
    """预扣预算凭证。结算时多退少补；仅可结算一次。"""

    def __init__(self, budget: "RequestBudget", reserved: int):
        self.budget = budget
        self.reserved = reserved
        self.settled = False
        self._lock = threading.Lock()

    def settle(self, actual: int) -> None:
        with self._lock:
            if self.settled:
                return
            self.settled = True
        self.budget._settle(self.reserved, max(0, int(actual)))

    def cancel(self) -> None:
        self.settle(0)


class RequestBudget:
    """请求预算；limit <= 0 表示不限制请求总数（0 = 无限制）。"""

    UNLIMITED = 0
    _UNLIMITED_REMAINING = 10**18

    def __init__(self, max_total: int = 0):
        self._limit = max(0, int(max_total))
        self._used = 0
        self._lock = threading.RLock()
        self._high_water_warned = False

    @property
    def unlimited(self) -> bool:
        with self._lock:
            return self._limit <= 0

    @property
    def limit(self) -> int:
        with self._lock:
            return self._limit

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            if self._limit <= 0:
                return self._UNLIMITED_REMAINING
            return max(0, self._limit - self._used)

    def snapshot(self) -> tuple[int, int]:
        with self._lock:
            return self._used, self._limit

    def set_limit(self, max_total: int) -> None:
        with self._lock:
            self._limit = max(0, int(max_total))

    def increase(self, additional: int) -> int:
        with self._lock:
            if self._limit > 0:
                self._limit += max(0, int(additional))
            return self._limit

    def reserve(self, count: int) -> BudgetReservation:
        count = max(0, int(count))
        with self._lock:
            if self._limit > 0 and self._used + count > self._limit:
                raise BudgetExceeded(self._limit, self._used, count)
            self._used += count
        return BudgetReservation(self, count)

    def consume(self, count: int = 1) -> None:
        count = max(0, int(count))
        with self._lock:
            if self._limit > 0 and self._used + count > self._limit:
                raise BudgetExceeded(self._limit, self._used, count)
            self._used += count

    def _settle(self, reserved: int, actual: int) -> None:
        with self._lock:
            delta = actual - reserved
            if self._limit > 0 and delta > 0 and self._used + delta > self._limit:
                # 实际请求数超出预扣且预算不足：仍记录实际用量，交由 UI 提示。
                self._used = max(self._used, self._limit)
                return
            self._used = max(0, self._used + delta)

    def reset(self) -> None:
        with self._lock:
            self._used = 0

    def restore_used(self, used: int) -> None:
        with self._lock:
            if self._limit <= 0:
                self._used = max(0, int(used))
            else:
                self._used = max(0, min(int(used), self._limit))

    def near_limit(self, threshold: float = 0.95) -> bool:
        with self._lock:
            if self._limit <= 0:
                return False
            return self._used >= self._limit * threshold


@dataclass
class LimitStats:
    used: int
    limit: int
    recent_rps: float
    max_rps: int
    per_host_rps: int
    max_concurrency: int


class RateLimiter:
    """全局 + 按主机令牌桶；同时限制并发数。"""

    def __init__(self, cfg: RateConfig, budget: RequestBudget):
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._cfg = cfg.validate()
        self.budget = budget
        self._global_tokens = float(self._cfg.max_rps)
        self._global_ts = time.monotonic()
        self._host_tokens: dict[str, tuple[float, float]] = {}
        self._sem = threading.BoundedSemaphore(self._cfg.max_concurrency)
        self._dns_sem = threading.BoundedSemaphore(max(1, min(20, self._cfg.max_concurrency)))
        self._times: deque[float] = deque(maxlen=200)
        self._external_times: deque[float] = deque(maxlen=200)
        self._total_requests = 0
        self._cancelled = threading.Event()
        self._active = 0

    # ------------------------------------------------------------------ config
    def update_config(self, cfg: RateConfig) -> None:
        cfg = cfg.validate()
        with self._cond:
            self._cfg = cfg
            self._global_tokens = min(self._global_tokens, float(cfg.max_rps))
            self._global_ts = time.monotonic()
            self._host_tokens.clear()
            # 并发上限改变时无法安全调整已有 BoundedSemaphore，因此仅在下次运行前重建。
            self._sem = threading.BoundedSemaphore(cfg.max_concurrency)
            self._dns_sem = threading.BoundedSemaphore(max(1, min(20, cfg.max_concurrency)))
            self._cond.notify_all()

    @property
    def config(self) -> RateConfig:
        with self._lock:
            return self._cfg

    def cancel_event(self) -> threading.Event:
        return self._cancelled

    def request_cancel(self) -> None:
        self._cancelled.set()
        with self._cond:
            self._cond.notify_all()

    def clear_cancel(self) -> None:
        self._cancelled.clear()

    # ----------------------------------------------------------------- helpers
    def _refill_locked(self, now: float, host: str) -> tuple[float, float]:
        cfg = self._cfg
        elapsed = max(0.0, now - self._global_ts)
        self._global_tokens = min(float(cfg.max_rps), self._global_tokens + elapsed * cfg.max_rps)
        self._global_ts = now
        if host not in self._host_tokens:
            htok, hts = float(cfg.per_host_rps), now
        else:
            htok, hts = self._host_tokens[host]
        h_elapsed = max(0.0, now - hts)
        htok = min(float(cfg.per_host_rps), htok + h_elapsed * cfg.per_host_rps)
        self._host_tokens[host] = (htok, now)
        # 避免主机桶无限增长。
        if len(self._host_tokens) > 512:
            for key in list(self._host_tokens.keys())[:128]:
                if key != host:
                    self._host_tokens.pop(key, None)
        return self._global_tokens, htok

    def _acquire_sem(self, sem: threading.BoundedSemaphore, cancel_event: threading.Event | None) -> None:
        while True:
            cancel = cancel_event or self._cancelled
            if cancel.is_set():
                raise StageCancelled("用户已中止")
            if sem.acquire(timeout=0.1):
                return

    def _acquire(self, host: str, *, kind: str, cancel_event: threading.Event | None) -> None:
        cancel = cancel_event or self._cancelled
        sem = self._dns_sem if kind == "dns" else self._sem
        self._acquire_sem(sem, cancel)
        try:
            with self._cond:
                while True:
                    if cancel.is_set():
                        raise StageCancelled("用户已中止")
                    now = time.monotonic()
                    gtok, htok = self._refill_locked(now, host)
                    # 预算不足时提前失败，避免无意义等待令牌。
                    if self.budget.remaining < 1:
                        used, limit = self.budget.snapshot()
                        raise BudgetExceeded(limit, used, 1)
                    if gtok >= 1.0 and htok >= 1.0:
                        # 先扣预算；预算异常会抛出，令牌不被扣减。
                        self.budget.consume(1)
                        self._global_tokens = gtok - 1.0
                        self._host_tokens[host] = (htok - 1.0, now)
                        self._total_requests += 1
                        self._times.append(time.monotonic())
                        return
                    # 计算最早可用的时间，限时等待并处理取消/配置更新。
                    wait_g = (1.0 - gtok) / max(0.001, self._cfg.max_rps)
                    wait_h = (1.0 - htok) / max(0.001, self._cfg.per_host_rps)
                    wait = min(max(wait_g, wait_h, 0.01), 0.2)
                    self._cond.wait(timeout=wait)
        except BaseException:
            sem.release()
            raise

    def _release_slot(self, sem: threading.BoundedSemaphore) -> None:
        sem.release()

    # ------------------------------------------------------------- public API
    def acquire(self, host: str, cancel_event: threading.Event | None = None) -> None:
        """获取一个普通 HTTP 请求令牌（含并发槽位）。"""
        self._acquire(host, kind="http", cancel_event=cancel_event)

    def release(self) -> None:
        self._sem.release()

    def acquire_dns(self, cancel_event: threading.Event | None = None) -> None:
        self._acquire("dns", kind="dns", cancel_event=cancel_event)

    def release_dns(self) -> None:
        self._dns_sem.release()

    def record_external(self, count: int) -> None:
        """标记外部工具已完成若干请求（仅用于统计展示，预算已由 Reservation 处理）。"""
        count = max(0, int(count))
        now = time.monotonic()
        for _ in range(min(count, 200)):
            self._external_times.append(now)
        with self._lock:
            self._total_requests += count

    @property
    def total_requests(self) -> int:
        with self._lock:
            return self._total_requests

    def recent_rps(self) -> float:
        now = time.monotonic()
        with self._lock:
            window = now - 2.0
            while self._times and self._times[0] < window:
                self._times.popleft()
            while self._external_times and self._external_times[0] < window:
                self._external_times.popleft()
            total = len(self._times) + len(self._external_times)
        return total / 2.0

    def stats(self) -> LimitStats:
        used, limit = self.budget.snapshot()
        cfg = self.config
        return LimitStats(
            used=used,
            limit=limit,
            recent_rps=self.recent_rps(),
            max_rps=cfg.max_rps,
            per_host_rps=cfg.per_host_rps,
            max_concurrency=cfg.max_concurrency,
        )

    def snapshot(self) -> tuple[int, int, float]:
        used, limit = self.budget.snapshot()
        return used, limit, self.recent_rps()
