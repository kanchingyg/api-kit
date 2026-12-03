from datetime import datetime, timezone

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from api_kit.auth import Authenticator, Gate, Limits
from api_kit.fastapi import install, require
from api_kit.scopes import Registry

from conftest import MemoryKV, SqliteD1


def test_adapter_end_to_end():
    import asyncio

    db, kv = SqliteD1(), MemoryKV()
    auth = Authenticator(db=db, kv=kv, registry=Registry(["r:read"], ["r:read", "r:write"]), now=lambda: 1_796_299_230.0)
    gate = Gate(auth, Limits(rate_per_minute={"starter": 1}))
    raw, _ = asyncio.run(auth.create_key(prefix="fx_live"))
    app = FastAPI()
    install(app)

    @app.get("/v1/x")
    async def x(ctx=Depends(require(lambda r: gate, "r:read"))):
        return {"data": ctx.key_id}

    @app.get("/v1/w")
    async def w(ctx=Depends(require(lambda r: gate, "r:write"))):
        return {}

    c = TestClient(app)
    r = c.get("/v1/x")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"]["code"] == "unauthorized" and r.headers["x-content-type-options"] == "nosniff"
    ok = c.get("/v1/x", headers={"X-API-Key": raw})
    assert ok.status_code == 200 and ok.headers["x-ratelimit-remaining"] == "0"
    assert c.get("/v1/w", headers={"X-API-Key": raw}).status_code == 403  # scope is checked before the rate limit
    limited = c.get("/v1/x", headers={"X-API-Key": raw})
    assert limited.status_code == 429 and limited.headers["retry-after"] == "30"
