"""Job isolation for cron ticks (SPEC section 8)."""

import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any


@dataclass
class JobResult:
    name: str
    ok: bool
    value: Any = None
    error: str | None = None
    duration_s: float = 0.0


async def run_jobs(jobs: Mapping[str, Callable[[], Awaitable[Any]]]) -> list[JobResult]:
    """Run every job in order even if an earlier one raises. The tick itself never fails."""
    results = []
    for name, job in jobs.items():
        t0 = time.monotonic()
        try:
            value = await job()
            results.append(JobResult(name, True, value, None, time.monotonic() - t0))
        except Exception as exc:  # noqa: BLE001
            results.append(JobResult(name, False, None, f"{type(exc).__name__}: {exc}", time.monotonic() - t0))
    return results
