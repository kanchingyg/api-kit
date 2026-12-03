"""Outbound webhook signing, Standard Webhooks with HMAC-SHA256 (SPEC section 14)."""

import base64
import binascii
import hashlib
import hmac
import secrets
import time

TOLERANCE_S = 300


def new_secret() -> str:
    return "whsec_" + base64.b64encode(secrets.token_bytes(24)).decode()


def new_id() -> str:
    return "msg_" + secrets.token_hex(16)


def _key(secret: str) -> bytes:
    if not secret.startswith("whsec_"):
        raise ValueError("secret must start with whsec_")
    return base64.b64decode(secret[6:], validate=True)


def _mac(secret: str, msg_id: str, timestamp: int | str, body: str | bytes) -> str:
    body_b = body.encode("utf-8") if isinstance(body, str) else body
    signed = f"{msg_id}.{timestamp}.".encode("utf-8") + body_b
    return base64.b64encode(hmac.new(_key(secret), signed, hashlib.sha256).digest()).decode()


def sign(secret: str, msg_id: str, timestamp: int | str, body: str | bytes) -> str:
    return "v1," + _mac(secret, msg_id, timestamp, body)


def headers(secret: str, msg_id: str, timestamp: int, body: str | bytes) -> dict[str, str]:
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": sign(secret, msg_id, timestamp, body),
    }


def verify(
    secret: str,
    msg_id: str,
    timestamp: str,
    body: str | bytes,
    signature_header: str,
    *,
    now: float | None = None,
    tolerance_s: int = TOLERANCE_S,
) -> bool:
    try:
        ts = int(timestamp)
        expected = _mac(secret, msg_id, timestamp.strip(), body)
    except (ValueError, TypeError, binascii.Error):
        return False
    if abs((time.time() if now is None else now) - ts) > tolerance_s:
        return False
    ok = False
    for part in signature_header.split():
        version, _, sig = part.partition(",")
        if version == "v1" and hmac.compare_digest(sig.encode(), expected.encode()):
            ok = True
    return ok
