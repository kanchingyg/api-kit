import json
import sqlite3
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "vectors" / "vectors.json").read_text(encoding="utf-8"))
SCHEMA = (ROOT / "sql" / "0001_api_kit.sql").read_text(encoding="utf-8")


class MemoryKV:
    """Cloudflare KV stand-in. TTLs are recorded, not enforced; tests expire entries by hand."""

    def __init__(self):
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int | None] = {}
        self.gets = 0

    async def get(self, key):
        self.gets += 1
        return self.data.get(key)

    async def put(self, key, value, expiration_ttl=None):
        self.data[key] = value
        self.ttls[key] = expiration_ttl

    async def delete(self, key):
        self.data.pop(key, None)


class _Stmt:
    def __init__(self, db, sql, binds=()):
        self.db, self.sql, self.binds = db, sql, binds

    def bind(self, *binds):
        return _Stmt(self.db, self.sql, binds)

    def _exec(self):
        self.db.statements.append(self.sql)
        cur = self.db.conn.execute(self.sql, self.binds)
        rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        self.db.conn.commit()
        return rows, cur.rowcount

    async def first(self):
        rows, _ = self._exec()
        return rows[0] if rows else None

    async def all(self):
        rows, _ = self._exec()
        return {"results": rows}

    async def run(self):
        _, n = self._exec()
        return {"meta": {"changes": n}}


class SqliteD1:
    """D1 stand-in on sqlite3 running the real schema."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.statements: list[str] = []

    def prepare(self, sql):
        return _Stmt(self, sql)


@pytest.fixture
def kv():
    return MemoryKV()


@pytest.fixture
def db():
    return SqliteD1()
