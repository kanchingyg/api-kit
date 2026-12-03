"""Duck-typed D1 helpers: `await db.prepare(sql).bind(...).first() / all() / run()`."""

from typing import Any


def _stmt(db: Any, sql: str, binds: tuple) -> Any:
    stmt = db.prepare(sql)
    return stmt.bind(*binds) if binds else stmt


def _get(obj: Any, key: str) -> Any:
    return obj.get(key) if isinstance(obj, dict) else getattr(obj, key, None)


def _row(row: Any) -> dict | None:
    if row is None:
        return None
    if isinstance(row, dict):
        return row
    if hasattr(row, "to_py"):  # Pyodide JsProxy
        return row.to_py()
    return dict(row)


async def first(db: Any, sql: str, *binds: Any) -> dict | None:
    return _row(await _stmt(db, sql, binds).first())


async def all_rows(db: Any, sql: str, *binds: Any) -> list[dict]:
    res = await _stmt(db, sql, binds).all()
    rows = _get(res, "results") or []
    return [_row(r) for r in rows]


async def run(db: Any, sql: str, *binds: Any) -> Any:
    return await _stmt(db, sql, binds).run()


def changes(result: Any) -> int:
    return int(_get(_get(result, "meta"), "changes") or 0)
