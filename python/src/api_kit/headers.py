"""Response headers (SPEC section 11)."""

SECURITY = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "X-API-Key, Authorization, Content-Type, If-None-Match",
    "Access-Control-Expose-Headers": (
        "ETag, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Quota-Limit, "
        "X-Quota-Remaining, X-Quota-Reset, RateLimit, RateLimit-Policy"
    ),
    "Access-Control-Max-Age": "600",
}
HTML_EXTRAS = {
    "X-Frame-Options": "DENY",
    "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex",
}


def api_headers(cache_control: str = "no-store", content_type: str = "application/json; charset=utf-8") -> dict[str, str]:
    return {"Content-Type": content_type, "Cache-Control": cache_control, **SECURITY, **CORS}


def html_extra_headers() -> dict[str, str]:
    return dict(HTML_EXTRAS)


def preflight_headers() -> dict[str, str]:
    """For an OPTIONS request: 204 with these."""
    return {**SECURITY, **CORS}
