"""Monthly quota per account (SPEC section 5)."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import _d1

CACHE_TTL_SECONDS = 60

CUSTOMER_USAGE_SQL = (
    "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily "
    "WHERE key_id IN (SELECT id FROM api_keys WHERE customer_id = ?) AND day >= ? AND day < ?"
)
KEY_USAGE_SQL = (
    "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily WHERE key_id = ? AND day >= ? AND day < ?"
)
# Metering: one row per key and UTC day. Only responses with a body count.
RECORD_USAGE_SQL = (
    "INSERT INTO usage_daily (key_id, day, request_count) VALUES (?, ?, 1) "
    "ON CONFLICT(key_id, day) DO UPDATE SET request_count = request_count + 1"
)


def month_window(now: datetime) -> tuple[str, str, str]:
    """(first_day, next_first_day, reset_iso) for the UTC calendar month of `now`."""
    now = now.astimezone(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    nxt = start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)
    return start.strftime("%Y-%m-%d"), nxt.strftime("%Y-%m-%d"), nxt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class QuotaStatus:
    limit: int
    used: int
    reset_iso: str
    plan: str = "unknown"
    scope: str = "account"  # "account" | "key"

    @property
    def exceeded(self) -> bool:
        return self.used >= self.limit

    @property
    def remaining(self) -> int:
        return 0 if self.exceeded else max(0, self.limit - self.used - 1)

    def headers(self) -> dict[str, str]:
        return {
            "X-Quota-Limit": str(self.limit),
            "X-Quota-Remaining": str(self.remaining),
            "X-Quota-Reset": self.reset_iso,
            "X-Quota-Scope": self.scope,
        }

    def message(self) -> str:
        what_en, what_es = ("key", "de la clave") if self.scope == "key" else ("account", "de la cuenta")
        en = (
            f"Monthly {what_en} quota exceeded: {self.used} of {self.limit} requests used "
            f"this UTC month on plan '{self.plan}'. Resets {self.reset_iso}."
        )
        es = (
            f"Cuota mensual {what_es} excedida: {self.used} de {self.limit} solicitudes "
            f"usadas este mes (UTC) en el plan '{self.plan}'. Se reinicia {self.reset_iso}."
        )
        return f"{en} | {es}"


async def check(
    db: Any,
    kv: Any | None,
    *,
    key_id: str,
    customer_id: str | None,
    limit: int,
    plan: str = "unknown",
    now: datetime | None = None,
) -> QuotaStatus | None:
    """Usage so far this month, or None when it cannot be read (fails open).

    The monthly sum is cached in KV for 60 s, so a cap can overshoot by a minute of traffic.
    """
    now = now or datetime.now(timezone.utc)
    first, nxt, reset_iso = month_window(now)
    scope = "account" if customer_id else "key"
    cache_key = f"quota:month:{scope}:{customer_id or key_id}:{first}"
    used: int | None = None
    if kv is not None:
        try:
            raw = await kv.get(cache_key)
            used = None if raw is None else int(raw)
        except Exception:  # noqa: BLE001
            used = None
    if used is None:
        try:
            if customer_id:
                row = await _d1.first(db, CUSTOMER_USAGE_SQL, customer_id, first, nxt)
            else:
                row = await _d1.first(db, KEY_USAGE_SQL, key_id, first, nxt)
        except Exception:  # noqa: BLE001
            return None
        used = int((row or {}).get("n") or 0)
        if kv is not None:
            try:
                await kv.put(cache_key, str(used), expiration_ttl=CACHE_TTL_SECONDS)
            except Exception:  # noqa: BLE001
                pass
    return QuotaStatus(limit, used, reset_iso, plan, scope)


async def record(db: Any, key_id: str, *, now: datetime | None = None) -> None:
    """Count one metered response (best effort)."""
    day = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%d")
    try:
        await _d1.run(db, RECORD_USAGE_SQL, key_id, day)
    except Exception:  # noqa: BLE001
        pass
