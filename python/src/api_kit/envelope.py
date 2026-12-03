"""Response envelope (SPEC section 9)."""

from typing import Any

ERRORS: dict[str, tuple[int, str]] = {
    "bad_request": (400, "Bad request. | Solicitud inválida."),
    "unauthorized": (401, "Missing or invalid API key. | Falta la clave de API o no es válida."),
    "forbidden_scope": (403, "This API key lacks the required scope. | Esta clave de API no tiene el permiso requerido."),
    "not_found": (404, "Not found. | No encontrado."),
    "rate_limited": (429, "Rate limit exceeded. Retry later. | Límite de ritmo excedido. Reintentá más tarde."),
    "quota_exceeded": (429, "Monthly quota exceeded. | Cuota mensual excedida."),
    "upstream_unavailable": (503, "Upstream source unavailable; try again later. | La fuente no está disponible; probá más tarde."),
    "internal": (500, "Internal error. | Error interno."),
}


def status_for(code: str) -> int:
    return ERRORS[code][0]


def success_body(data: Any, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"data": data, "meta": meta or {}}


def error_body(code: str, message: str | None = None) -> dict[str, Any]:
    """Never pass upstream or internal text as `message`."""
    status, default = ERRORS[code]
    return {"error": {"code": code, "status": status, "message": message or default}}


def error_headers(code: str) -> dict[str, str]:
    return {"WWW-Authenticate": "Bearer"} if code == "unauthorized" else {}
