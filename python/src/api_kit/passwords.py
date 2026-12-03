"""Customer passwords and session tokens (SPEC section 13)."""

import hashlib
import hmac
import secrets

DEFAULT_ROUNDS = 100_000  # Workers Web Crypto caps PBKDF2 at 100k


def _derive(password: str, salt: str, rounds: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), rounds, 32).hex()


def hash_password(password: str, rounds: int = DEFAULT_ROUNDS, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    return f"pbkdf2_sha256${rounds}${salt}${_derive(password, salt, rounds)}"


def _parse(stored: str) -> tuple[int, str, str] | None:
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return None
    try:
        rounds = int(parts[1])
    except ValueError:
        return None
    return (rounds, parts[2], parts[3]) if rounds > 0 else None


def verify_password(password: str, stored: str) -> bool:
    p = _parse(stored)
    return p is not None and hmac.compare_digest(_derive(password, p[1], p[0]), p[2])


def needs_rehash(stored: str, rounds: int = DEFAULT_ROUNDS) -> bool:
    p = _parse(stored)
    return p is None or p[0] < rounds


def new_token() -> str:
    """32 random bytes, hex. Store only `token_hash(token)`."""
    return secrets.token_hex(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
