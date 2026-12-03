//! Response headers (SPEC section 11).

use std::collections::BTreeMap;

pub type Headers = BTreeMap<String, String>;

const SECURITY: [(&str, &str); 4] = [
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
];

const CORS: [(&str, &str); 5] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, OPTIONS"),
    ("Access-Control-Allow-Headers", "X-API-Key, Authorization, Content-Type, If-None-Match"),
    (
        "Access-Control-Expose-Headers",
        "ETag, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Quota-Limit, X-Quota-Remaining, X-Quota-Reset, RateLimit, RateLimit-Policy",
    ),
    ("Access-Control-Max-Age", "600"),
];

const HTML_EXTRAS: [(&str, &str); 2] =
    [("X-Frame-Options", "DENY"), ("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet, noimageindex")];

fn collect(parts: &[&[(&str, &str)]]) -> Headers {
    parts.iter().flat_map(|p| p.iter()).map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}

pub fn api_headers(cache_control: &str, content_type: &str) -> Headers {
    let mut h = collect(&[&SECURITY, &CORS]);
    h.insert("Content-Type".into(), content_type.into());
    h.insert("Cache-Control".into(), cache_control.into());
    h
}

/// `no-store` JSON, the default for an API response.
pub fn json_headers() -> Headers {
    api_headers("no-store", "application/json; charset=utf-8")
}

pub fn html_extra_headers() -> Headers {
    collect(&[&HTML_EXTRAS])
}

/// For an OPTIONS request: 204 with these.
pub fn preflight_headers() -> Headers {
    collect(&[&SECURITY, &CORS])
}
