"""Weak content ETags and conditional GET (SPEC section 6)."""

import hashlib
from typing import Any

from .canonical import dumps

NOT_MODIFIED_CACHE_CONTROL = "private, max-age=0, must-revalidate"


def content_etag(value: Any) -> str:
    """Hash only the fields a client cares about; leave out fetched_at and generated_at."""
    digest = hashlib.sha256(dumps(value).encode("utf-8")).hexdigest()
    return f'W/"{digest[:16]}"'


def _opaque(tag: str) -> str:
    tag = tag.strip()
    if tag.startswith("W/"):
        tag = tag[2:]
    return tag.strip().strip('"')


def if_none_match_matches(header: str | None, etag: str) -> bool:
    """RFC 9110 weak comparison over a comma-separated list. `*` matches anything."""
    if not header:
        return False
    target = _opaque(etag)
    for candidate in header.split(","):
        candidate = candidate.strip()
        if candidate and (candidate == "*" or _opaque(candidate) == target):
            return True
    return False


def not_modified_headers(etag: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    return {"ETag": etag, "Cache-Control": NOT_MODIFIED_CACHE_CONTROL, **(extra or {})}
