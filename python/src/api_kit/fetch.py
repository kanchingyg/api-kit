"""Upstream fetch with per-attempt timeout and retries (SPEC section 7). Ingest only."""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

DEFAULT_ATTEMPTS = 4
DEFAULT_DELAYS_S: tuple[float, ...] = (0.25, 0.75, 1.5)
OFFICIAL_TIMEOUT_S = 8.0
MARKET_TIMEOUT_S = 5.0


class FetchError(RuntimeError):
    pass


def user_agent(product: str, version: str, url: str) -> str:
    return f"{product}-bot/{version} (+{url})"


def delay_after_attempt(delays_s: Sequence[float], attempt: int) -> float:
    """Delay after the 0-based failed `attempt`. The last delay repeats; no delays means none."""
    return delays_s[min(attempt, len(delays_s) - 1)] if delays_s else 0.0


async def text_or_raise(resp: Any) -> str:
    """Body of a Response-like object; status >= 400 is a failure."""
    status = getattr(resp, "status", None) or getattr(resp, "status_code", None)
    if status is not None and int(status) >= 400:
        raise FetchError(f"upstream status {status}")
    return await resp.text()


async def fetch_with_retries(
    fetch_once: Callable[[str], Awaitable[str]],
    url: str,
    *,
    attempts: int = DEFAULT_ATTEMPTS,
    delays_s: Sequence[float] = DEFAULT_DELAYS_S,
    timeout_s: float | None = OFFICIAL_TIMEOUT_S,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> str:
    """Network errors, timeouts and empty or whitespace-only bodies are retried, then raised."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    last: Exception | None = None
    for i in range(attempts):
        try:
            text = await asyncio.wait_for(fetch_once(url), timeout_s) if timeout_s else await fetch_once(url)
            if not (text or "").strip():
                raise FetchError("empty body")
            return text
        except Exception as exc:  # noqa: BLE001
            last = exc
            if i + 1 < attempts:
                delay = delay_after_attempt(delays_s, i)
                if delay > 0:
                    await sleep(delay)
    assert last is not None
    raise last
