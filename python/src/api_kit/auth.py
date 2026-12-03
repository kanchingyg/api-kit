"""The request pipeline (SPEC section 3): key -> caches -> D1 -> allowlist, then scopes, rate limit, quota."""

import json
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import _d1, envelope, keys, quota, ratelimit
from .ratelimit import FailMode
from .scopes import Registry, has_all

POSITIVE_PREFIX = "auth:v1:"
NEGATIVE_PREFIX = "auth:neg:v1:"
NEGATIVE_TTL_S = 60
KV_MIN_TTL_S = 60
DEFAULT_CACHE_TTL_S = 120
BAD_KEY_LIMIT = 30

KEY_SELECT_SQL = (
    "SELECT k.id, k.customer_id, k.name, k.plan, k.scopes FROM api_keys k "
    "LEFT JOIN customers c ON c.id = k.customer_id "
    "WHERE k.key_hash = ? AND k.status = 'active' AND k.revoked_at IS NULL "
    "AND (k.customer_id IS NULL OR c.status = 'active')"
)
TOUCH_SQL = "UPDATE api_keys SET last_used_at = ? WHERE id = ?"
INSERT_KEY_SQL = (
    "INSERT INTO api_keys (id, customer_id, prefix, key_hash, name, plan, scopes, status, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)"
)


@dataclass
class AuthContext:
    source: str  # "d1" | "allowlist"
    key_id: str | None
    customer_id: str | None
    plan: str
    name: str | None
    scopes: list[str]
    rate_bucket: str


@dataclass
class AuthResult:
    context: AuthContext | None = None
    code: str | None = None  # "unauthorized" | "rate_limited"
    retry_after: int | None = None

    @property
    def ok(self) -> bool:
        return self.context is not None

    @property
    def status(self) -> int:
        return 200 if self.ok else envelope.status_for(self.code or "internal")


def cache_ttl(raw: Any) -> int:
    """Parse a TTL setting: unset -> default, 0 -> disabled, otherwise at least KV's 60 s minimum."""
    if raw is None or str(raw).strip() == "":
        return DEFAULT_CACHE_TTL_S
    try:
        ttl = int(str(raw).strip())
    except ValueError:
        return DEFAULT_CACHE_TTL_S
    return 0 if ttl <= 0 else max(ttl, KV_MIN_TTL_S)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Authenticator:
    def __init__(
        self,
        *,
        db: Any,
        kv: Any | None,
        registry: Registry,
        allowlist: Iterable[str] = (),
        cache_ttl_s: int = DEFAULT_CACHE_TTL_S,
        bad_key_limit: int = BAD_KEY_LIMIT,
        window_s: int = ratelimit.WINDOW_SECONDS,
        bad_key_fail_mode: FailMode = FailMode.CLOSED,
        now: Callable[[], float] = time.time,
    ):
        self.db, self.kv, self.registry = db, kv, registry
        self.allowlist = [k for k in allowlist if k]
        self.cache_ttl_s = cache_ttl(cache_ttl_s)
        self.bad_key_limit, self.window_s = bad_key_limit, window_s
        self.bad_key_fail_mode, self.now = bad_key_fail_mode, now

    # -- KV helpers: the cache is best effort and never blocks a request
    async def _kv_get(self, key: str) -> str | None:
        if self.kv is None:
            return None
        try:
            return await self.kv.get(key)
        except Exception:  # noqa: BLE001
            return None

    async def _kv_put(self, key: str, value: str, ttl: int) -> None:
        if self.kv is None:
            return
        try:
            await self.kv.put(key, value, expiration_ttl=ttl)
        except Exception:  # noqa: BLE001
            pass

    def _blocked(self, retry_after: int) -> AuthResult:
        return AuthResult(code="rate_limited", retry_after=retry_after)

    async def _count_bad(self, bucket: str, now: float) -> AuthResult:
        """Count a bad key against the client IP. 401 until the limit, then 429."""
        res = await ratelimit.check(
            self.db, bucket, self.bad_key_limit, window_s=self.window_s, now=now, fail_mode=self.bad_key_fail_mode
        )
        if not res.allowed:
            return self._blocked(res.retry_after)
        return AuthResult(code="unauthorized")

    async def authenticate(
        self, *, authorization: str | None = None, x_api_key: str | None = None, client_ip: str | None = None
    ) -> AuthResult:
        raw = keys.extract(authorization, x_api_key)
        if raw is None:
            return AuthResult(code="unauthorized")
        now = self.now()
        key_hash = keys.hash_key(raw)
        bad_bucket = f"badkey:{client_ip or 'unknown'}"

        if await self._kv_get(NEGATIVE_PREFIX + key_hash) is not None:
            return await self._count_bad(bad_bucket, now)

        # Over the bad-key limit already: stop before touching the key tables.
        try:
            count, retry_after = await ratelimit.peek(self.db, bad_bucket, window_s=self.window_s, now=now)
            if count > self.bad_key_limit:
                return self._blocked(retry_after)
        except Exception:  # noqa: BLE001
            if self.bad_key_fail_mode is FailMode.CLOSED:
                return self._blocked(ratelimit.window(now, self.window_s)[1])

        if self.cache_ttl_s:
            cached = await self._kv_get(POSITIVE_PREFIX + key_hash)
            if cached is not None:
                try:
                    data = cached if isinstance(cached, dict) else json.loads(cached)
                    return AuthResult(context=AuthContext(**data))
                except (TypeError, ValueError):
                    pass

        row = await _d1.first(self.db, KEY_SELECT_SQL, key_hash)
        if row:
            ctx = AuthContext(
                source="d1",
                key_id=row["id"],
                customer_id=row.get("customer_id"),
                plan=row.get("plan") or "starter",
                name=row.get("name"),
                scopes=self.registry.granted(row.get("scopes")),
                rate_bucket=f"apikey:{row['id']}",
            )
            if self.cache_ttl_s:
                await self._kv_put(POSITIVE_PREFIX + key_hash, json.dumps(asdict(ctx)), self.cache_ttl_s)
            try:  # accurate to within the cache TTL
                await _d1.run(self.db, TOUCH_SQL, _iso(now), row["id"])
            except Exception:  # noqa: BLE001
                pass
            return AuthResult(context=ctx)

        matched = None
        for candidate in self.allowlist:  # no early exit: compare every entry
            if keys.constant_time_eq(raw, candidate):
                matched = candidate
        if matched is not None:
            return AuthResult(
                context=AuthContext(
                    "allowlist", None, None, "allowlist", None, list(self.registry.allowed), keys.allowlist_bucket(matched)
                )
            )

        await self._kv_put(NEGATIVE_PREFIX + key_hash, "1", NEGATIVE_TTL_S)
        return await self._count_bad(bad_bucket, now)

    async def invalidate(self, key_id: str) -> None:
        """Drop the cached context of a key (call on revoke or scope change). Never raises."""
        if self.kv is None:
            return
        try:
            row = await _d1.first(self.db, "SELECT key_hash FROM api_keys WHERE id = ?", key_id)
            if row:
                await self.kv.delete(POSITIVE_PREFIX + row["key_hash"])
        except Exception:  # noqa: BLE001
            pass

    async def invalidate_customer(self, customer_id: str) -> None:
        """Drop cached contexts of every key of a customer (call on suspend)."""
        try:
            rows = await _d1.all_rows(self.db, "SELECT id FROM api_keys WHERE customer_id = ?", customer_id)
        except Exception:  # noqa: BLE001
            return
        for r in rows:
            await self.invalidate(r["id"])

    async def revoke(self, key_id: str) -> None:
        await _d1.run(self.db, "UPDATE api_keys SET revoked_at = ? WHERE id = ?", _iso(self.now()), key_id)
        await self.invalidate(key_id)

    async def create_key(
        self,
        *,
        prefix: str,
        customer_id: str | None = None,
        name: str | None = None,
        plan: str = "starter",
        scopes: Iterable[str] | None = None,
    ) -> tuple[str, str]:
        """Insert a key. Returns (raw key, id); the raw key is shown once and never stored."""
        raw = keys.generate(prefix)
        key_id = keys.hash_key(raw)[:16]
        granted = self.registry.normalize(scopes)
        await _d1.run(
            self.db, INSERT_KEY_SQL, key_id, customer_id, keys.display_prefix(raw, prefix), keys.hash_key(raw),
            name, plan, json.dumps(granted), _iso(self.now()),
        )
        return raw, key_id


@dataclass
class Limits:
    """Per-plan limits. `monthly_cap` None (or a missing plan) means unlimited."""

    rate_per_minute: Mapping[str, int] = field(default_factory=dict)
    default_rate: int = 60
    monthly_cap: Mapping[str, int | None] = field(default_factory=dict)
    rate_fail_mode: FailMode = FailMode.OPEN
    window_s: int = ratelimit.WINDOW_SECONDS


@dataclass
class GateResult:
    context: AuthContext | None
    code: str | None = None
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)  # rate limit and quota headers, plus Retry-After/WWW-Authenticate

    @property
    def ok(self) -> bool:
        return self.code is None


class Gate:
    """Authenticate, then check scopes, rate limit and monthly quota, in that order."""

    def __init__(self, auth: Authenticator, limits: Limits = Limits(), *, now_dt: Callable[[], datetime] | None = None):
        self.auth, self.limits = auth, limits
        self.now_dt = now_dt or (lambda: datetime.fromtimestamp(auth.now(), timezone.utc))

    def _fail(self, code: str, ctx: AuthContext | None, headers: dict[str, str]) -> GateResult:
        return GateResult(ctx, code, envelope.status_for(code), {**headers, **envelope.error_headers(code)})

    async def check(
        self,
        required_scopes: Iterable[str],
        *,
        authorization: str | None = None,
        x_api_key: str | None = None,
        client_ip: str | None = None,
    ) -> GateResult:
        res = await self.auth.authenticate(authorization=authorization, x_api_key=x_api_key, client_ip=client_ip)
        if not res.ok:
            extra = {"Retry-After": str(res.retry_after)} if res.retry_after else {}
            return self._fail(res.code or "unauthorized", None, extra)
        ctx = res.context
        assert ctx is not None
        if not has_all(ctx.scopes, required_scopes):
            return self._fail("forbidden_scope", ctx, {})
        lim = self.limits
        rate = await ratelimit.check(
            self.auth.db, ctx.rate_bucket, lim.rate_per_minute.get(ctx.plan, lim.default_rate),
            window_s=lim.window_s, now=self.auth.now(), fail_mode=lim.rate_fail_mode,
        )
        headers = dict(rate.headers)
        if not rate.allowed:
            return self._fail("rate_limited", ctx, headers)
        cap = lim.monthly_cap.get(ctx.plan)
        if cap is not None and ctx.key_id:
            q = await quota.check(
                self.auth.db, self.auth.kv, key_id=ctx.key_id, customer_id=ctx.customer_id,
                limit=cap, plan=ctx.plan, now=self.now_dt(),
            )
            if q is not None:
                headers.update(q.headers())
                if q.exceeded:
                    return self._fail("quota_exceeded", ctx, headers)
        return GateResult(ctx, headers=headers)
