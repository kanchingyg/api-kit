# api-kit protocol spec (v1)

The networking and security protocols every value API (FX rates, prices, indexes, any "a number with a source and a date") shares.
Extracted from fxapy, with its audit findings fixed by design.
Python, TypeScript and Rust implement the same rules, and `vectors/vectors.json` checks that they produce the same results.

Each section says what the rule is, why it exists, and which fxapy bug it prevents.

---

## 1. API keys

**Format.** `<prefix>_<32 lowercase hex>`, where `<prefix>` names the product and environment, for example `fx_live`.
The random part is 16 bytes (128 bits) from the platform CSPRNG.

**Storage.** Only `sha256(raw_key)` (lowercase hex) is stored, plus a *display prefix* for humans.
- The display prefix is `<prefix>_` plus the first **8** hex characters.
  fxapy stored 16 of the 32, which left only 64 unknown bits if the database leaked. 8 leaves 96.
- Lookups go by `key_hash` (a unique index). The display prefix is never used as identity.

**Presenting a key.** The `X-API-Key` header wins. Otherwise `Authorization: Bearer <key>` (the scheme is case-insensitive). Surrounding whitespace is trimmed. Anything else counts as no key.

**Comparison.** Hashes and allowlisted keys are compared in constant time.

**Allowlist keys** (first-party apps configured in a secret, comma-separated) are allowed.
Each entry gets **its own** rate-limit bucket, `allow:<first 16 hex of sha256(key)>`. In fxapy they all shared one bucket.

**Post-quantum note.** SHA-256 and HMAC are symmetric. Grover's algorithm only halves their strength, so 128-bit random keys behind SHA-256 stay safe. The kit uses no RSA, ECDSA, ECDH or Ed25519. TLS (including the post-quantum hybrid `X25519MLKEM768`) is terminated by Cloudflare.

## 2. Scopes

- A scope is `resource:action` or `resource:sub:action`, for example `rates:official:read`.
- Each API declares a **registry**: `defaults` (granted when a key is created without scopes) and `allowed` (a superset of `defaults`).
- `normalize(scopes | null)`: `null` becomes `defaults`. Entries are trimmed, empties dropped, duplicates removed, and order kept. An unknown scope is an error.
- `granted(stored)`: a NULL or empty-string column, or JSON that does not parse to a list, becomes `defaults`. Keys created before scopes existed get the defaults; they neither fail nor get everything.
- **Every keyed route declares its required scopes**, and `has_all(granted, required)` is checked on every keyed route. fxapy skipped this on half its routes.
- Allowlist keys get `allowed` (all scopes), because they are first-party.

## 3. Request pipeline (order matters)

```
extract key ── none ──────────────────────────────▶ 401
   │
sha256(key)
   │
negative cache hit (KV "auth:neg:v1:<hash>")? ── yes ─▶ count bad-key bucket ─▶ 401/429
   │
bad-key bucket for client IP already over limit? ──────────────▶ 429   (checked BEFORE the DB)
   │
positive cache (KV "auth:v1:<hash>", TTL ≥ 60 s)? ── hit ─▶ context
   │ miss
D1 lookup by key_hash (active, not revoked, customer active) ── hit ─▶ cache it ─▶ context
   │ miss
allowlist match? ── yes ─▶ context (source = allowlist)
   │
write negative cache (60 s), count bad-key bucket ─────────────▶ 401 (429 once over the limit)

context ─▶ scopes check ─▶ 403 forbidden_scope
        ─▶ rate limit (per key, per minute) ─▶ 429 rate_limited
        ─▶ monthly quota (per account) ─▶ 429 quota_exceeded
        ─▶ handler
```

- Bad-key limit default: 30 per minute per client IP (`CF-Connecting-IP`).
- Cache TTLs: positive 120 s by default (0 disables it, otherwise at least 60 s, which is KV's minimum). Negative 60 s.
- Revoking a key, changing its scopes or suspending its customer **deletes** `auth:v1:<hash>`.

## 4. Rate limit (fixed window, D1)

- `window_start = now - (now mod window)`, with `window = 60` s by default.
- `retry_after = max(window_start + window - now, 1)`.
- Storage key: `<bucket>:<window_start>`. One atomic statement:

```sql
INSERT INTO rate_limit_counters (bucket_key, window_start, count) VALUES (?, ?, 1)
ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1
RETURNING count;
```

- The request is allowed when `count <= limit`, and `remaining = max(0, limit - count)`.
- **Failure mode is explicit:** `fail_open` (the default for paid reads, so availability wins) or `fail_closed` (the default for signup, login and bad-key buckets).
- Old windows are swept with `DELETE FROM rate_limit_counters WHERE window_start < ?`, in bounded chunks, by cron.
- Response headers: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `Retry-After` on 429. They also carry the IETF draft `RateLimit-Policy: "default";q=<limit>;w=<window>` and `RateLimit: "default";r=<remaining>;t=<retry_after>`.

## 5. Monthly quota

- The window is the UTC calendar month. `reset_at` is the first day of the next month at 00:00:00Z.
- Usage comes from `usage_daily(key_id, day, request_count)`: summed per customer, or per key when the key has no customer.
- The monthly sum is cached in KV for 60 s, so a cap can overshoot by up to one minute of traffic.
- `exceeded = used >= limit`.
- Headers: `X-Quota-Limit`, `X-Quota-Remaining` (`max(0, limit - used - 1)`, or `0` when exceeded), `X-Quota-Reset` (ISO, Z) and `X-Quota-Scope` (`account` | `key`).
- Only responses that carry a body are metered. 304, 401 and 429 are not.

## 6. Canonical JSON and ETags

**Canonical JSON** (used for ETags and content hashes) follows RFC 8785 (JCS):
- Object keys are sorted by UTF-16 code units, with no whitespace.
- Numbers are written as ECMAScript `Number.prototype.toString` writes them: `7300` not `7300.0`, `0.00001` not `1e-05`, `1e+21` not `1e21`. Integers that fit exactly stay integers.
- Strings escape `"`, `\` and characters below U+0020. The short forms `\b \f \n \r \t` are used where they exist, otherwise lowercase `\u00xx`. Non-ASCII stays literal UTF-8.
- NaN and Infinity are an error.

**ETag** = `W/"` + the first 16 hex characters of `sha256(canonical_json(value))` + `"`.
- Always **weak**: a 304 means "semantically the same".
- Hash only the fields a client cares about. Leave out `fetched_at` and `generated_at`, so pollers get 304 when nothing changed.
- `If-None-Match` matching is RFC 9110 weak comparison over a comma-separated list. `*` matches anything.
- A 304 carries `ETag` and `Cache-Control: private, max-age=0, must-revalidate`, and no body.

## 7. Upstream fetch (ingest only, never on a paid read)

- Every attempt has a **timeout**: 8 s by default for official sources and 5 s for market sources. fxapy had none, so one slow site could stall the whole cron.
- Retries: 4 attempts, with delays `0.25 s, 0.75 s, 1.5 s` (the last delay repeats).
- These count as failures and are retried: network errors, timeouts, HTTP status ≥ 400, and an empty or whitespace-only body.
- The User-Agent says who is fetching: `<product>-bot/<ver> (+<url>)`. A browser UA is used only where an upstream demands it, and that choice is recorded in code.
- Upstream error text **never** reaches API clients (see §9).

## 8. Ingest guards

Every source refresh goes `fetch → parse (fixture-tested) → guard → write`.

**Monotonic date guard.** A snapshot whose `as_of` date is *older* than the stored one is rejected (`older_than_stored`).
fxapy let a monthly fallback page overwrite a newer daily snapshot.

**Plausibility guard** (`prev`, `new` as `code → [numbers…]`):
1. No `prev`: accept.
2. `len(new) < len(prev) * min_keep_ratio` (0.7 by default): reject `too_few:<n>/<m>`.
3. Any value moved more than `max_move` (0.20 by default) against its `prev` value: reject `moved:<code>`.
4. **Escape hatch.** fxapy had none, so a real devaluation froze the data forever. A `moved:<code>` rejection is still **forced through** when either:
   - the same rejected candidate has been seen on `confirmations_needed` consecutive ticks (2 by default, counting the current one), so the caller stores a pending fingerprint (its canonical-JSON hash) and a count; or
   - `prev` is older than `max_prev_age_s` (6 h by default).
   The result says `force:<reason>` (for example `force:moved:ARS`) so it gets logged.
   `too_few` rejections are **never** forced: a source that lost most of its rows is broken, not devalued.
   `<code>` is the first offending code in sorted code order.

**Job isolation.** Cron runs every job (official, secondary, market, …) even if an earlier one throws. Errors are collected and logged per job, and the tick still succeeds.

**Follow-up jobs** (such as reconciliation) run on every tick where their input exists and their output is missing. They do not run only on the tick where the input changed. That trigger caused fxapy's "reconciliation skipped forever" bug.

## 9. Response envelope

Success:

```json
{ "data": <payload>, "meta": { "source": "bcp", "as_of": "2026-12-03", "fetched_at": "2026-12-03T12:00:00Z", "stale": false, "disclaimer": "…" } }
```

Error (the same shape everywhere, bilingual message, no upstream or internal text):

```json
{ "error": { "code": "rate_limited", "status": 429, "message": "Rate limit exceeded… | Límite de ritmo excedido…" } }
```

| code | status |
|---|---|
| `bad_request` | 400 |
| `unauthorized` | 401 |
| `forbidden_scope` | 403 |
| `not_found` | 404 |
| `rate_limited` | 429 |
| `quota_exceeded` | 429 |
| `upstream_unavailable` | 503 |
| `internal` | 500 |

`401` adds `WWW-Authenticate: Bearer`. A stale payload sets `meta.stale = true`. The upstream error **message** is logged and never returned.

## 10. Output formats

- `?format=json|csv|ndjson`. With no parameter, `Accept: application/x-ndjson` (or `application/ndjson`) picks ndjson when the route allows it. JSON is the default.
- CSV: a header row, then one row per record. `null` is written as an empty cell, booleans as `true` or `false`, and numbers as in canonical JSON. Quoting follows RFC 4180.
- An unsupported value returns 400 `bad_request`.

## 11. Response headers

API (`/v1/*`, JSON):

```
Content-Type: application/json; charset=utf-8
Cache-Control: no-store        (unless the route sets its own conditional-GET cache)
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, OPTIONS
Access-Control-Allow-Headers: X-API-Key, Authorization, Content-Type, If-None-Match
Access-Control-Expose-Headers: ETag, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Quota-Limit, X-Quota-Remaining, X-Quota-Reset, RateLimit, RateLimit-Policy
Access-Control-Max-Age: 600
```

HTML pages, as with fxapy's site, also send `X-Frame-Options: DENY` and `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex`. Their CSP is the app's own business.

## 12. Bot shield (HTML only)

- It never applies to API, auth, health, `/.well-known/`, `/cdn-cgi/` or static-asset paths, or to OPTIONS requests.
- With Cloudflare Bot Management data (`request.cf.botManagement`):
  - Static resources and corporate proxies are allowed.
  - Verified bots in the categories AI Crawler, AI Assistant, AI Search, Archiver, SEO and Academic Research are blocked, as are all other verified bots.
  - Score 1 is blocked as definite, and scores 2–29 as likely automated.
- Without it (workers.dev, local), a user-agent pattern list applies and an empty UA is blocked.
- **This is a speed bump, not security**: anyone sending a browser UA gets through. Real blocking belongs in WAF rules.

## 13. Passwords (customer accounts)

- Format: `pbkdf2_sha256$<rounds>$<salt hex>$<digest hex>`, with a 16-byte salt and a 32-byte digest.
- Default 100,000 rounds, because Cloudflare Workers Web Crypto caps PBKDF2 at 100k iterations. Verify accepts any round count, and `needs_rehash` reports when the stored rounds are below the current default.
- Session tokens are 32 random bytes. Only `sha256` of a token is stored.

## 14. Outbound webhooks (Standard Webhooks)

- Headers: `webhook-id`, `webhook-timestamp` (Unix seconds), `webhook-signature`.
- Secret: `whsec_<base64>`; the HMAC key is the base64-decoded part.
- Signature: `v1,` + base64(HMAC-SHA256(key, `<id>.<timestamp>.<body>`)). The header may hold several space-separated signatures (key rotation); one match is enough. Versions other than `v1` are ignored.
- Verify rejects timestamps more than 300 s from now (either direction) and compares signatures in constant time.

## 15. D1 schema

See `sql/0001_api_kit.sql`: `customers`, `api_keys`, `rate_limit_counters`, `usage_daily`.
