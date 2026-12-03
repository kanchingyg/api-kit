//! Response envelope (SPEC section 9).

use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    Unauthorized,
    ForbiddenScope,
    NotFound,
    RateLimited,
    QuotaExceeded,
    UpstreamUnavailable,
    Internal,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 8] = [
        Self::BadRequest,
        Self::Unauthorized,
        Self::ForbiddenScope,
        Self::NotFound,
        Self::RateLimited,
        Self::QuotaExceeded,
        Self::UpstreamUnavailable,
        Self::Internal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::ForbiddenScope => "forbidden_scope",
            Self::NotFound => "not_found",
            Self::RateLimited => "rate_limited",
            Self::QuotaExceeded => "quota_exceeded",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::Internal => "internal",
        }
    }

    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::ForbiddenScope => 403,
            Self::NotFound => 404,
            Self::RateLimited | Self::QuotaExceeded => 429,
            Self::UpstreamUnavailable => 503,
            Self::Internal => 500,
        }
    }

    /// Bilingual message: English | Spanish.
    pub fn message(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad request. | Solicitud inválida.",
            Self::Unauthorized => "Missing or invalid API key. | Falta la clave de API o no es válida.",
            Self::ForbiddenScope => "This API key lacks the required scope. | Esta clave de API no tiene el permiso requerido.",
            Self::NotFound => "Not found. | No encontrado.",
            Self::RateLimited => "Rate limit exceeded. Retry later. | Límite de ritmo excedido. Reintentá más tarde.",
            Self::QuotaExceeded => "Monthly quota exceeded. | Cuota mensual excedida.",
            Self::UpstreamUnavailable => "Upstream source unavailable; try again later. | La fuente no está disponible; probá más tarde.",
            Self::Internal => "Internal error. | Error interno.",
        }
    }
}

pub fn success_body(data: Value, meta: Value) -> Value {
    json!({ "data": data, "meta": meta })
}

/// Never pass upstream or internal text as `message`.
pub fn error_body(code: ErrorCode, message: Option<&str>) -> Value {
    json!({ "error": { "code": code.as_str(), "status": code.status(), "message": message.unwrap_or(code.message()) } })
}

pub fn error_headers(code: ErrorCode) -> BTreeMap<String, String> {
    match code {
        ErrorCode::Unauthorized => BTreeMap::from([("WWW-Authenticate".to_owned(), "Bearer".to_owned())]),
        _ => BTreeMap::new(),
    }
}
