from datetime import datetime

import pytest

from api_kit import botshield, canonical, envelope, etag, fetch, formats, guard, keys, passwords, quota, ratelimit, webhooks
from api_kit.scopes import Registry, has_all

from conftest import VECTORS as V


def test_keys():
    k = V["keys"]
    for c in k["hash"]:
        assert keys.hash_key(c["raw"]) == c["sha256"]
    for c in k["display_prefix"]:
        assert keys.display_prefix(c["raw"], c["prefix"]) == c["display"]
    for c in k["allowlist_bucket"]:
        assert keys.allowlist_bucket(c["raw"]) == c["bucket"]
    for c in k["valid_shape"]:
        assert keys.valid_shape(c["prefix"], c["raw"]) is c["ok"]
    for c in k["extract"]:
        assert keys.extract(c["authorization"], c["x_api_key"]) == c["out"]


def test_generated_key_shape():
    raw = keys.generate("fx_live")
    assert keys.valid_shape("fx_live", raw)
    assert raw != keys.generate("fx_live")


def test_scopes():
    s = V["scopes"]
    reg = Registry(s["registry"]["defaults"], s["registry"]["allowed"])
    for c in s["normalize"]:
        if c.get("error"):
            with pytest.raises(ValueError):
                reg.normalize(c["in"])
        else:
            assert reg.normalize(c["in"]) == c["out"]
    for c in s["granted"]:
        assert reg.granted(c["stored"]) == c["out"]
    for c in s["has_all"]:
        assert has_all(c["granted"], c["required"]) is c["out"]


def test_ratelimit():
    r = V["ratelimit"]
    for c in r["window"]:
        start, retry = ratelimit.window(c["now"], c["window"])
        assert (start, retry) == (c["window_start"], c["retry_after"])
        assert ratelimit.bucket_key("apikey:k1", start) == c["key"]
    for c in r["decide"]:
        assert ratelimit.decide(c["count"], c["limit"]) == (c["allowed"], c["remaining"])
    for c in r["headers"]:
        got = ratelimit.headers(c["limit"], c["remaining"], c["retry_after"], c["window"], c["allowed"])
        assert got == c["out"]


def test_quota():
    for c in V["quota"]["month"]:
        now = datetime.fromisoformat(c["now"])
        assert quota.month_window(now) == (c["first_day"], c["next_first_day"], c["reset_iso"])
    for c in V["quota"]["headers"]:
        st = quota.QuotaStatus(c["limit"], c["used"], c["reset_iso"], scope=c["scope"])
        assert st.exceeded is c["exceeded"]
        assert st.headers() == c["out"]


def test_canonical_and_etag():
    for c in V["canonical"]:
        assert canonical.dumps(c["value"]) == c["canonical"]
        assert etag.content_etag(c["value"]) == c["etag"]


def test_if_none_match():
    for c in V["if_none_match"]:
        assert etag.if_none_match_matches(c["header"], c["etag"]) is c["out"]


def test_retry():
    assert fetch.DEFAULT_ATTEMPTS == V["retry"]["defaults"]["attempts"]
    assert list(fetch.DEFAULT_DELAYS_S) == V["retry"]["defaults"]["delays_s"]
    for c in V["retry"]["delay_after_attempt"]:
        assert fetch.delay_after_attempt(c["delays_s"], c["attempt"]) == c["out"]


def test_guard():
    g = V["guard"]
    opts = guard.GuardOptions(**g["options"])
    for c in g["cases"]:
        r = guard.check(c["prev"], c["new"], prev_age_s=c["prev_age_s"], prior_sightings=c["prior_sightings"], options=opts)
        assert (r.action, r.reason) == (c["action"], c["reason"]), c["name"]
    for c in g["monotonic"]:
        assert guard.monotonic_ok(c["stored"], c["incoming"]) is c["ok"]
    for c in g["fingerprint"]:
        assert guard.fingerprint(c["value"]) == c["out"]


def test_envelope():
    for c in V["envelope"]["errors"]:
        assert envelope.status_for(c["code"]) == c["status"]
        assert envelope.error_body(c["code"]) == c["body"]
    assert envelope.error_headers("unauthorized") == {"WWW-Authenticate": "Bearer"}
    assert envelope.error_headers("not_found") == {}
    for c in V["envelope"]["success"]:
        assert envelope.success_body(c["data"], c["meta"]) == c["body"]


def test_formats():
    for c in V["formats"]["negotiate"]:
        assert formats.negotiate(c["format"], c["accept"], c["allow_ndjson"]) == c["out"]
    for c in V["formats"]["csv"]:
        assert formats.to_csv(c["columns"], c["rows"]) == c["out"]


def test_botshield():
    for c in V["botshield"]:
        assert botshield.evaluate(c["path"], c["method"], c["ua"], c["cf"]) == c["out"], c


def test_passwords():
    p = V["passwords"]
    assert passwords.DEFAULT_ROUNDS == p["default_rounds"]
    for c in p["verify"]:
        assert passwords.verify_password(c["password"], c["stored"]) is c["ok"]
        assert passwords.needs_rehash(c["stored"]) is c["needs_rehash"]
    for c in p["token_hash"]:
        assert passwords.token_hash(c["token"]) == c["sha256"]


def test_password_roundtrip():
    stored = passwords.hash_password("s3cret")
    assert stored.startswith("pbkdf2_sha256$100000$")
    assert passwords.verify_password("s3cret", stored) and not passwords.verify_password("nope", stored)
    assert not passwords.needs_rehash(stored)


def test_webhooks():
    w = V["webhooks"]
    assert webhooks.TOLERANCE_S == w["tolerance_s"]
    for c in w["sign"]:
        assert webhooks.sign(c["secret"], c["id"], c["timestamp"], c["body"]) == c["signature"]
    for c in w["verify"]:
        got = webhooks.verify(c["secret"], c["id"], c["timestamp"], c["body"], c["signature"], now=c["now"])
        assert got is c["ok"], c["name"]
