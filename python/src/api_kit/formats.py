"""Output formats: json, csv, ndjson (SPEC section 10)."""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .canonical import dumps

_NDJSON_TYPES = ("application/x-ndjson", "application/ndjson")


def negotiate(fmt: str | None, accept: str | None, allow_ndjson: bool) -> str | None:
    """`json`, `csv` or `ndjson`; None when the requested format is unsupported (answer 400)."""
    if fmt:
        fmt = fmt.strip().lower()
        if fmt in ("json", "csv") or (fmt == "ndjson" and allow_ndjson):
            return fmt
        return None
    if allow_ndjson and accept:
        types = {p.split(";")[0].strip().lower() for p in accept.split(",")}
        if types & set(_NDJSON_TYPES):
            return "ndjson"
    return "json"


def _cell(v: Any) -> str:
    if v is None:
        return ""
    s = v if isinstance(v, str) else dumps(v)
    return '"' + s.replace('"', '""') + '"' if any(c in s for c in ',"\r\n') else s


def to_csv(columns: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> str:
    """RFC 4180: CRLF after every row including the last."""
    lines = [",".join(_cell(c) for c in columns)]
    lines += [",".join(_cell(r.get(c)) for c in columns) for r in rows]
    return "".join(line + "\r\n" for line in lines)


def to_ndjson(rows: Iterable[Any]) -> str:
    return "".join(dumps(r) + "\n" for r in rows)
