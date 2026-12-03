"""API keys: generation, hashing, presentation, comparison (SPEC section 1)."""

import hashlib
import hmac
import re
import secrets


def generate(prefix: str) -> str:
    """`<prefix>_<32 lowercase hex>` from the platform CSPRNG (128 bits)."""
    return f"{prefix}_{secrets.token_hex(16)}"


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def display_prefix(raw: str, prefix: str) -> str:
    """`<prefix>_` plus the first 8 hex characters. Never an identity."""
    start = len(prefix) + 1
    return raw[: start + 8]


def valid_shape(prefix: str, raw: str) -> bool:
    return re.fullmatch(re.escape(prefix) + r"_[0-9a-f]{32}", raw) is not None


def extract(authorization: str | None, x_api_key: str | None) -> str | None:
    """X-API-Key wins; otherwise `Authorization: Bearer <key>`. Anything else is no key."""
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization[:7].lower() == "bearer ":
        return authorization[7:].strip() or None
    return None


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def allowlist_bucket(raw: str) -> str:
    """Each first-party key gets its own rate-limit bucket."""
    return "allow:" + hash_key(raw)[:16]


def parse_allowlist(raw: str | None) -> list[str]:
    return [k.strip() for k in (raw or "").split(",") if k.strip()]
