"""Fixed-window rate limit on D1 (SPEC section 4)."""

import enum
import time
from dataclasses import dataclass, field
from typing import Any

from . import _d1

WINDOW_SECONDS = 60

HIT_SQL = (
    "INSERT INTO rate_limit_counters (bucket_key, window_start, count) VALUES (?, ?, 1) "
    "ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1 RETURNING count"
)
PEEK_SQL = "SELECT count FROM rate_limit_counters WHERE bucket_key = ?"
# D1 has no DELETE ... LIMIT, so chunk through a subselect.
SWEEP_SQL = (
    "DELETE FROM rate_limit_counters WHERE bucket_key IN "
    "(SELECT bucket_key FROM rate_limit_counters WHERE window_start < ? LIMIT ?)"
)


class FailMode(enum.Enum):
    OPEN = "open"  # availability wins (paid reads)
    CLOSED = "closed"  # signup, login, bad-key buckets


def window(now: float, window_s: int = WINDOW_SECONDS) -> tuple[int, int]:
    """(window_start, retry_after)."""
    ts = int(now)
    start = ts - (ts % window_s)
    return start, max(start + window_s - ts, 1)


def bucket_key(bucket: str, window_start: int) -> str:
    return f"{bucket}:{window_start}"


def decide(count: int, limit: int) -> tuple[bool, int]:
    """(allowed, remaining)."""
    return count <= limit, max(0, limit - count)


def headers(limit: int, remaining: int, retry_after: int, window_s: int, allowed: bool) -> dict[str, str]:
    out = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "RateLimit-Policy": f'"default";q={limit};w={window_s}',
        "RateLimit": f'"default";r={remaining};t={retry_after}',
    }
    if not allowed:
        out["Retry-After"] = str(retry_after)
    return out


@dataclass
class RateResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    window_s: int
    degraded: bool = False  # the store failed and the fail mode decided
    headers: dict[str, str] = field(default_factory=dict)


async def hit(db: Any, bucket: str, *, window_s: int = WINDOW_SECONDS, now: float | None = None) -> tuple[int, int]:
    """Count one hit atomically. Returns (count including this one, retry_after)."""
    start, retry_after = window(time.time() if now is None else now, window_s)
    row = await _d1.first(db, HIT_SQL, bucket_key(bucket, start), start)
    return int((row or {}).get("count") or 1), retry_after


async def peek(db: Any, bucket: str, *, window_s: int = WINDOW_SECONDS, now: float | None = None) -> tuple[int, int]:
    """Current count without counting a hit. Returns (count, retry_after)."""
    start, retry_after = window(time.time() if now is None else now, window_s)
    row = await _d1.first(db, PEEK_SQL, bucket_key(bucket, start))
    return int((row or {}).get("count") or 0), retry_after


async def check(
    db: Any,
    bucket: str,
    limit: int,
    *,
    window_s: int = WINDOW_SECONDS,
    now: float | None = None,
    fail_mode: FailMode = FailMode.OPEN,
) -> RateResult:
    ts = time.time() if now is None else now
    try:
        count, retry_after = await hit(db, bucket, window_s=window_s, now=ts)
    except Exception:  # noqa: BLE001 - the fail mode decides
        _, retry_after = window(ts, window_s)
        ok = fail_mode is FailMode.OPEN
        res = RateResult(ok, limit, limit if ok else 0, retry_after, window_s, degraded=True)
    else:
        ok, remaining = decide(count, limit)
        res = RateResult(ok, limit, remaining, retry_after, window_s)
    res.headers = headers(limit, res.remaining, retry_after, window_s, res.allowed)
    return res


async def sweep(db: Any, *, now: float | None = None, keep_s: int = 3600, chunk: int = 500, max_chunks: int = 20) -> int:
    """Delete windows older than `keep_s` in bounded chunks. Returns rows deleted."""
    cutoff = int(time.time() if now is None else now) - keep_s
    total = 0
    for _ in range(max_chunks):
        n = _d1.changes(await _d1.run(db, SWEEP_SQL, cutoff, chunk))
        total += n
        if n < chunk:
            break
    return total
