// Response headers (SPEC section 11).
export const SECURITY: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
};

export const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "X-API-Key, Authorization, Content-Type, If-None-Match",
  "Access-Control-Expose-Headers":
    "ETag, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Quota-Limit, X-Quota-Remaining, X-Quota-Reset, RateLimit, RateLimit-Policy",
  "Access-Control-Max-Age": "600",
};

export const HTML_EXTRAS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex",
};

export const apiHeaders = (cacheControl = "no-store", contentType = "application/json; charset=utf-8"): Record<string, string> => ({
  "Content-Type": contentType,
  "Cache-Control": cacheControl,
  ...SECURITY,
  ...CORS,
});

export const htmlExtraHeaders = (): Record<string, string> => ({ ...HTML_EXTRAS });

/** For an OPTIONS request: 204 with these. */
export const preflightHeaders = (): Record<string, string> => ({ ...SECURITY, ...CORS });
