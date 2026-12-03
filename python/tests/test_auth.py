import json

import pytest

from api_kit import keys, ratelimit
from api_kit.auth import POSITIVE_PREFIX, NEGATIVE_PREFIX, Authenticator, Gate, Limits, cache_ttl
from api_kit.scopes import Registry

from conftest import MemoryKV, SqliteD1

REG = Registry(["rates:official:read"], ["rates:official:read", "rates:market:read"])
IP = "203.0.113.9"
NOW = 1_796_299_230.0  # 2026-12-03T12:00:30Z, mid-window


def make(db, kv, **kw):
    kw.setdefault("now", lambda: NOW)
    return Authenticator(db=db, kv=kv, registry=REG, **kw)


async def seed_customer(db, status="active"):
    db.conn.execute("INSERT INTO customers (id, email, status, created_at) VALUES ('c1','a@b.c',?, 'x')", (status,))
    db.conn.commit()


async def test_missing_key_is_401_without_db(db, kv):
    r = await make(db, kv).authenticate(client_ip=IP)
    assert (r.code, r.status) == ("unauthorized", 401) and not db.statements


async def test_valid_key_then_positive_cache(db, kv):
    a = make(db, kv)
    raw, key_id = await a.create_key(prefix="fx_live", scopes=["rates:market:read"])
    r = await a.authenticate(x_api_key=raw, client_ip=IP)
    assert r.ok and r.context.key_id == key_id and r.context.scopes == ["rates:market:read"]
    assert r.context.rate_bucket == f"apikey:{key_id}"
    assert kv.ttls[POSITIVE_PREFIX + keys.hash_key(raw)] == 120
    db.statements.clear()
    r2 = await a.authenticate(authorization=f"Bearer {raw}", client_ip=IP)
    assert r2.ok and r2.context == r.context
    assert not [s for s in db.statements if "FROM api_keys" in s]  # served from KV


async def test_cache_disabled(db, kv):
    a = make(db, kv, cache_ttl_s=0)
    raw, _ = await a.create_key(prefix="fx_live")
    await a.authenticate(x_api_key=raw, client_ip=IP)
    assert POSITIVE_PREFIX + keys.hash_key(raw) not in kv.data


def test_cache_ttl_parse():
    assert [cache_ttl(x) for x in (None, "", "abc", "0", "-5", "30", "300")] == [120, 120, 120, 0, 0, 60, 300]


async def test_null_scopes_get_defaults(db, kv):
    a = make(db, kv)
    db.conn.execute(
        "INSERT INTO api_keys (id, prefix, key_hash, created_at, scopes) VALUES ('old','p',?, 'x', NULL)",
        (keys.hash_key("legacy"),),
    )
    r = await a.authenticate(x_api_key="legacy", client_ip=IP)
    assert r.context.scopes == ["rates:official:read"]


async def test_revoked_suspended_and_customer_suspended(db, kv):
    a = make(db, kv, cache_ttl_s=0)
    await seed_customer(db)
    raw, key_id = await a.create_key(prefix="fx_live", customer_id="c1")
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).ok
    db.conn.execute("UPDATE customers SET status='suspended'")
    assert (await a.authenticate(x_api_key=raw, client_ip="1.1.1.1")).code == "unauthorized"
    db.conn.execute("UPDATE customers SET status='active'")
    kv.data.clear()
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).ok
    await a.revoke(key_id)
    assert (await a.authenticate(x_api_key=raw, client_ip="2.2.2.2")).code == "unauthorized"


async def test_revoke_invalidates_positive_cache(db, kv):
    a = make(db, kv)
    raw, key_id = await a.create_key(prefix="fx_live")
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).ok
    assert POSITIVE_PREFIX + keys.hash_key(raw) in kv.data
    await a.revoke(key_id)
    assert POSITIVE_PREFIX + keys.hash_key(raw) not in kv.data


async def test_invalidate_customer(db, kv):
    a = make(db, kv)
    await seed_customer(db)
    r1, _ = await a.create_key(prefix="fx_live", customer_id="c1")
    r2, _ = await a.create_key(prefix="fx_live", customer_id="c1")
    for r in (r1, r2):
        await a.authenticate(x_api_key=r, client_ip=IP)
    await a.invalidate_customer("c1")
    assert not [k for k in kv.data if k.startswith(POSITIVE_PREFIX)]


async def test_allowlist_has_own_bucket_and_all_scopes(db, kv):
    a = make(db, kv, allowlist=["first-party-1", "first-party-2"])
    r = await a.authenticate(x_api_key="first-party-2", client_ip=IP)
    assert r.ok and r.context.source == "allowlist" and r.context.scopes == list(REG.allowed)
    assert r.context.rate_bucket == keys.allowlist_bucket("first-party-2")
    other = await a.authenticate(x_api_key="first-party-1", client_ip=IP)
    assert other.context.rate_bucket != r.context.rate_bucket


async def test_wrong_key_writes_negative_cache_and_skips_db_next_time(db, kv):
    a = make(db, kv)
    r = await a.authenticate(x_api_key="nope", client_ip=IP)
    assert (r.code, r.status) == ("unauthorized", 401)
    assert kv.ttls[NEGATIVE_PREFIX + keys.hash_key("nope")] == 60
    db.statements.clear()
    r = await a.authenticate(x_api_key="nope", client_ip=IP)
    assert r.code == "unauthorized"
    assert not [s for s in db.statements if "FROM api_keys" in s]


async def test_bad_key_bucket_blocks_before_db_and_even_valid_keys(db, kv):
    a = make(db, kv, bad_key_limit=3)
    raw, _ = await a.create_key(prefix="fx_live")
    codes = [(await a.authenticate(x_api_key=f"bad{i}", client_ip=IP)).code for i in range(5)]
    assert codes == ["unauthorized"] * 3 + ["rate_limited"] * 2
    db.statements.clear()
    r = await a.authenticate(x_api_key="bad-new", client_ip=IP)
    assert r.code == "rate_limited" and r.retry_after == 30 and r.status == 429
    assert not [s for s in db.statements if "api_keys" in s]  # blocked before the key tables
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).code == "rate_limited"
    assert (await a.authenticate(x_api_key=raw, client_ip="198.51.100.1")).ok  # another IP is unaffected


async def test_negative_cache_hits_still_count(db, kv):
    a = make(db, kv, bad_key_limit=2)
    codes = [(await a.authenticate(x_api_key="same", client_ip=IP)).code for _ in range(4)]
    assert codes == ["unauthorized", "unauthorized", "rate_limited", "rate_limited"]


async def test_bad_key_bucket_fails_closed_when_d1_breaks(kv):
    class Broken:
        def prepare(self, sql):
            raise RuntimeError("d1 down")

    r = await make(Broken(), kv).authenticate(x_api_key="x", client_ip=IP)
    assert r.code == "rate_limited"
    # fail-open lets the request fall through to the (also broken) lookup
    with pytest.raises(RuntimeError):
        await make(Broken(), kv, bad_key_fail_mode=ratelimit.FailMode.OPEN).authenticate(x_api_key="x", client_ip=IP)


async def test_works_without_kv(db):
    a = Authenticator(db=db, kv=None, registry=REG, now=lambda: NOW)
    raw, _ = await a.create_key(prefix="fx_live")
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).ok
    assert (await a.authenticate(x_api_key="bad", client_ip=IP)).code == "unauthorized"


async def test_kv_errors_do_not_block(db):
    class BadKV:
        async def get(self, k):
            raise RuntimeError

        async def put(self, *a, **k):
            raise RuntimeError

        async def delete(self, k):
            raise RuntimeError

    a = make(db, BadKV())
    raw, key_id = await a.create_key(prefix="fx_live")
    assert (await a.authenticate(x_api_key=raw, client_ip=IP)).ok
    await a.revoke(key_id)


# ---- gate: scopes, rate limit, quota

async def test_gate_scope_check(db, kv):
    a = make(db, kv)
    gate = Gate(a, Limits())
    raw, _ = await a.create_key(prefix="fx_live")
    ok = await gate.check(["rates:official:read"], x_api_key=raw, client_ip=IP)
    assert ok.ok and ok.headers["X-RateLimit-Limit"] == "60"
    bad = await gate.check(["rates:market:read"], x_api_key=raw, client_ip=IP)
    assert (bad.code, bad.status) == ("forbidden_scope", 403)
    none = await gate.check([], client_ip=IP)
    assert none.status == 401 and none.headers["WWW-Authenticate"] == "Bearer"


async def test_gate_rate_limit_per_plan(db, kv):
    a = make(db, kv)
    gate = Gate(a, Limits(rate_per_minute={"pro": 2}))
    raw, _ = await a.create_key(prefix="fx_live", plan="pro")
    res = [await gate.check([], x_api_key=raw, client_ip=IP) for _ in range(3)]
    assert [r.status for r in res] == [200, 200, 429]
    assert res[2].code == "rate_limited" and res[2].headers["Retry-After"] == "30"
    assert res[0].headers["X-RateLimit-Remaining"] == "1"


async def test_gate_rate_limit_fail_modes(db, kv):
    a = make(db, kv)
    raw, _ = await a.create_key(prefix="fx_live")
    db.conn.execute("DROP TABLE rate_limit_counters")  # bad-key peek is fail-closed but valid keys pass first
    # after the drop the peek fails closed, so use an open peek to isolate the rate limiter
    a2 = make(db, kv, bad_key_fail_mode=ratelimit.FailMode.OPEN)
    opened = await Gate(a2, Limits()).check([], x_api_key=raw, client_ip=IP)
    assert opened.ok
    closed = await Gate(a2, Limits(rate_fail_mode=ratelimit.FailMode.CLOSED)).check([], x_api_key=raw, client_ip=IP)
    assert closed.code == "rate_limited"


async def test_gate_monthly_quota(db, kv):
    a = make(db, kv)
    await seed_customer(db)
    gate = Gate(a, Limits(monthly_cap={"starter": 3}))
    raw, key_id = await a.create_key(prefix="fx_live", customer_id="c1")
    db.conn.execute("INSERT INTO usage_daily VALUES (?, '2026-12-01', 2)", (key_id,))
    db.conn.execute("INSERT INTO usage_daily VALUES (?, '2026-11-30', 999)", (key_id,))  # last month: ignored
    r = await gate.check([], x_api_key=raw, client_ip=IP)
    assert r.ok and r.headers["X-Quota-Remaining"] == "0" and r.headers["X-Quota-Scope"] == "account"
    assert r.headers["X-Quota-Reset"] == "2027-01-01T00:00:00Z"
    kv.data.clear()
    db.conn.execute("UPDATE usage_daily SET request_count = 3 WHERE day = '2026-12-01'")
    r = await gate.check([], x_api_key=raw, client_ip=IP)
    assert (r.code, r.status) == ("quota_exceeded", 429) and r.headers["X-Quota-Remaining"] == "0"


async def test_quota_key_scope_cache_and_fail_open(db, kv):
    from api_kit import quota
    from datetime import datetime, timezone

    now = datetime(2026, 12, 3, tzinfo=timezone.utc)
    await quota.record(db, "k1", now=now)
    await quota.record(db, "k1", now=now)
    st = await quota.check(db, kv, key_id="k1", customer_id=None, limit=10, plan="starter", now=now)
    assert (st.used, st.scope) == (2, "key") and kv.ttls["quota:month:key:k1:2026-12-01"] == 60
    await quota.record(db, "k1", now=now)
    assert (await quota.check(db, kv, key_id="k1", customer_id=None, limit=10, now=now)).used == 2  # cached
    assert "Monthly key quota exceeded" in st.message() or "Monthly key" in st.message()
    assert " | " in st.message()
    db.conn.execute("DROP TABLE usage_daily")
    kv.data.clear()
    assert await quota.check(db, kv, key_id="k1", customer_id=None, limit=10, now=now) is None


async def test_ratelimit_check_and_sweep(db):
    for i in range(3):
        res = await ratelimit.check(db, "b", 2, now=NOW)
    assert not res.allowed and res.remaining == 0 and res.headers["Retry-After"] == "30"
    await ratelimit.check(db, "old", 2, now=NOW - 7200)
    assert await ratelimit.sweep(db, now=NOW, chunk=1) == 1
    assert db.conn.execute("SELECT COUNT(*) FROM rate_limit_counters").fetchone()[0] == 1


async def test_cached_context_roundtrip_is_plain_json(db, kv):
    a = make(db, kv)
    raw, _ = await a.create_key(prefix="fx_live")
    await a.authenticate(x_api_key=raw, client_ip=IP)
    data = json.loads(kv.data[POSITIVE_PREFIX + keys.hash_key(raw)])
    assert set(data) == {"source", "key_id", "customer_id", "plan", "name", "scopes", "rate_bucket"}
