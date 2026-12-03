// Reference generator for vectors.json. JavaScript is the reference for canonical
// JSON number formatting (RFC 8785 uses ECMAScript Number.toString).
// Run: bun vectors/generate.mjs   (or node)
import { createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { writeFileSync } from "node:fs";

const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");

function canonical(v) {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("non-finite");
    return JSON.stringify(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const etag = (v) => `W/"${sha256(canonical(v)).slice(0, 16)}"`;

// ---- keys
const rawKeys = [
  "fx_live_0123456789abcdef0123456789abcdef",
  "gold_test_ffffffffffffffffffffffffffffffff",
];
const keys = {
  hash: rawKeys.map((raw) => ({ raw, sha256: sha256(raw) })),
  display_prefix: [
    { raw: "fx_live_0123456789abcdef0123456789abcdef", prefix: "fx_live", display: "fx_live_01234567" },
    { raw: "gold_test_ffffffffffffffffffffffffffffffff", prefix: "gold_test", display: "gold_test_ffffffff" },
  ],
  allowlist_bucket: rawKeys.map((raw) => ({ raw, bucket: "allow:" + sha256(raw).slice(0, 16) })),
  valid_shape: [
    { prefix: "fx_live", raw: "fx_live_0123456789abcdef0123456789abcdef", ok: true },
    { prefix: "fx_live", raw: "fx_live_0123456789ABCDEF0123456789abcdef", ok: false },
    { prefix: "fx_live", raw: "fx_live_0123", ok: false },
    { prefix: "fx_live", raw: "fx_test_0123456789abcdef0123456789abcdef", ok: false },
  ],
  extract: [
    { authorization: null, x_api_key: "  k1  ", out: "k1" },
    { authorization: "Bearer k2", x_api_key: "k1", out: "k1" },
    { authorization: "bearer   k2 ", x_api_key: null, out: "k2" },
    { authorization: "Bearer k2", x_api_key: "   ", out: "k2" },
    { authorization: "Basic abc", x_api_key: null, out: null },
    { authorization: "Bearer ", x_api_key: null, out: null },
    { authorization: null, x_api_key: null, out: null },
  ],
};

// ---- scopes
const registry = {
  defaults: ["rates:official:read", "rates:history:read"],
  allowed: ["rates:official:read", "rates:history:read", "rates:market:read", "rates:snapshot:write"],
};
const scopes = {
  registry,
  normalize: [
    { in: null, out: registry.defaults },
    { in: [" rates:market:read", "rates:market:read", "", "rates:official:read"], out: ["rates:market:read", "rates:official:read"] },
    { in: [], out: [] },
    { in: ["rates:nope"], error: true },
  ],
  granted: [
    { stored: null, out: registry.defaults },
    { stored: "", out: registry.defaults },
    { stored: "not json", out: registry.defaults },
    { stored: "{\"a\":1}", out: registry.defaults },
    { stored: "[\"rates:market:read\"]", out: ["rates:market:read"] },
    { stored: "[]", out: [] },
  ],
  has_all: [
    { granted: ["a", "b"], required: ["a"], out: true },
    { granted: ["a"], required: ["a", "b"], out: false },
    { granted: [], required: [], out: true },
  ],
};

// ---- rate limit
const window = (now, w) => {
  const start = now - (now % w);
  return { window_start: start, retry_after: Math.max(start + w - now, 1) };
};
const ratelimit = {
  window: [
    [1764763200, 60], [1764763259, 60], [1764763230, 60], [1764763200, 3600], [7, 60],
  ].map(([now, w]) => ({ now, window: w, ...window(now, w), key: `apikey:k1:${window(now, w).window_start}` })),
  decide: [
    { count: 1, limit: 60, allowed: true, remaining: 59 },
    { count: 60, limit: 60, allowed: true, remaining: 0 },
    { count: 61, limit: 60, allowed: false, remaining: 0 },
  ],
  headers: [
    { limit: 60, remaining: 0, retry_after: 17, window: 60, allowed: false, out: {
      "X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0",
      "RateLimit-Policy": "\"default\";q=60;w=60", "RateLimit": "\"default\";r=0;t=17", "Retry-After": "17" } },
    { limit: 300, remaining: 299, retry_after: 59, window: 60, allowed: true, out: {
      "X-RateLimit-Limit": "300", "X-RateLimit-Remaining": "299",
      "RateLimit-Policy": "\"default\";q=300;w=60", "RateLimit": "\"default\";r=299;t=59" } },
  ],
};

// ---- quota
const month = (iso) => {
  const d = new Date(iso);
  const first = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1));
  const next = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1));
  const day = (x) => x.toISOString().slice(0, 10);
  return { first_day: day(first), next_first_day: day(next), reset_iso: next.toISOString().replace(".000Z", "Z") };
};
const quota = {
  month: ["2026-12-03T16:00:00Z", "2026-01-31T23:59:59Z", "2028-02-29T00:00:00Z"].map((now) => ({ now, ...month(now) })),
  headers: [
    { limit: 10000, used: 42, scope: "account", reset_iso: "2027-01-01T00:00:00Z", exceeded: false, out: {
      "X-Quota-Limit": "10000", "X-Quota-Remaining": "9957", "X-Quota-Reset": "2027-01-01T00:00:00Z", "X-Quota-Scope": "account" } },
    { limit: 10, used: 10, scope: "key", reset_iso: "2027-01-01T00:00:00Z", exceeded: true, out: {
      "X-Quota-Limit": "10", "X-Quota-Remaining": "0", "X-Quota-Reset": "2027-01-01T00:00:00Z", "X-Quota-Scope": "key" } },
  ],
};

// ---- canonical JSON + etag
const values = [
  { b: 2, a: 1 },
  { rate: 7300.0, small: 0.00001, tiny: 1e-7, big: 1e21, neg: -0.5, int: 123456789012, f: 7012.35 },
  { s: "Guaraní \"PYG\" \\ \n\t\u0001 €", nested: [{ z: null, y: true, x: false }, []] },
  [3, "a", { "é": 1, e: 2, E: 3 }],
  { code: "USD", pyg_me: 7012.35, rate_date: "2026-12-03", stale: false },
  0.1 + 0.2,
  1.5e300,
  -0,
];
const canonicalVectors = values.map((value) => ({ value, canonical: canonical(value), etag: etag(value) }));

const ifNoneMatch = [
  { header: null, etag: 'W/"abc"', out: false },
  { header: 'W/"abc"', etag: 'W/"abc"', out: true },
  { header: '"abc"', etag: 'W/"abc"', out: true },
  { header: 'W/"x", W/"abc"', etag: 'W/"abc"', out: true },
  { header: "*", etag: 'W/"abc"', out: true },
  { header: 'W/"abd"', etag: 'W/"abc"', out: false },
  { header: " , ", etag: 'W/"abc"', out: false },
];

// ---- retry schedule
const retry = {
  defaults: { attempts: 4, delays_s: [0.25, 0.75, 1.5] },
  delay_after_attempt: [
    { delays_s: [0.25, 0.75, 1.5], attempt: 0, out: 0.25 },
    { delays_s: [0.25, 0.75, 1.5], attempt: 2, out: 1.5 },
    { delays_s: [0.25, 0.75, 1.5], attempt: 7, out: 1.5 },
    { delays_s: [], attempt: 1, out: 0 },
  ],
};

// ---- ingest guards
const opts = { max_move: 0.2, min_keep_ratio: 0.7, confirmations_needed: 2, max_prev_age_s: 21600 };
const prev = { USD: [7000, 7100], ARS: [5.5, 6.0], BRL: [1300, 1350] };
const guard = {
  options: opts,
  cases: [
    { name: "first run", prev: null, new: { USD: [1, 2] }, prev_age_s: 0, prior_sightings: 0, action: "accept", reason: null },
    { name: "small move", prev, new: { USD: [7050, 7150], ARS: [5.6, 6.1], BRL: [1310, 1360] }, prev_age_s: 900, prior_sightings: 0, action: "accept", reason: null },
    { name: "too few", prev, new: { USD: [7050, 7150] }, prev_age_s: 900, prior_sightings: 0, action: "reject", reason: "too_few:1/3" },
    { name: "devaluation first sighting", prev, new: { USD: [7050, 7150], ARS: [8.0, 9.0], BRL: [1310, 1360] }, prev_age_s: 900, prior_sightings: 0, action: "reject", reason: "moved:ARS" },
    { name: "devaluation confirmed", prev, new: { USD: [7050, 7150], ARS: [8.0, 9.0], BRL: [1310, 1360] }, prev_age_s: 1800, prior_sightings: 1, action: "force", reason: "force:moved:ARS" },
    { name: "prev too old", prev, new: { USD: [9000, 9100], ARS: [5.5, 6.0], BRL: [1300, 1350] }, prev_age_s: 30000, prior_sightings: 0, action: "force", reason: "force:moved:USD" },
    { name: "zero prev value ignored", prev: { USD: [0, 7100] }, new: { USD: [5000, 7100] }, prev_age_s: 60, prior_sightings: 0, action: "accept", reason: null },
    { name: "new code only", prev: { USD: [7000] }, new: { USD: [7000], EUR: [8000] }, prev_age_s: 60, prior_sightings: 0, action: "accept", reason: null },
  ],
  monotonic: [
    { stored: null, incoming: "2026-12-03", ok: true },
    { stored: "2026-12-02", incoming: "2026-12-03", ok: true },
    { stored: "2026-12-03", incoming: "2026-12-03", ok: true },
    { stored: "2026-12-03", incoming: "2026-11-30", ok: false },
  ],
  fingerprint: [{ value: { USD: [7050, 7150], ARS: [8, 9] }, out: sha256(canonical({ USD: [7050, 7150], ARS: [8, 9] })) }],
};

// ---- envelope
const MESSAGES = {
  bad_request: [400, "Bad request. | Solicitud inválida."],
  unauthorized: [401, "Missing or invalid API key. | Falta la clave de API o no es válida."],
  forbidden_scope: [403, "This API key lacks the required scope. | Esta clave de API no tiene el permiso requerido."],
  not_found: [404, "Not found. | No encontrado."],
  rate_limited: [429, "Rate limit exceeded. Retry later. | Límite de ritmo excedido. Reintentá más tarde."],
  quota_exceeded: [429, "Monthly quota exceeded. | Cuota mensual excedida."],
  upstream_unavailable: [503, "Upstream source unavailable; try again later. | La fuente no está disponible; probá más tarde."],
  internal: [500, "Internal error. | Error interno."],
};
const envelope = {
  errors: Object.entries(MESSAGES).map(([code, [status, message]]) => ({ code, status, body: { error: { code, status, message } } })),
  success: [{
    data: { USD: 7012.35 },
    meta: { source: "bcp", as_of: "2026-12-03", fetched_at: "2026-12-03T12:00:00Z", stale: false },
    body: { data: { USD: 7012.35 }, meta: { source: "bcp", as_of: "2026-12-03", fetched_at: "2026-12-03T12:00:00Z", stale: false } },
  }],
};

// ---- formats
const formats = {
  negotiate: [
    { format: null, accept: null, allow_ndjson: false, out: "json" },
    { format: "CSV", accept: null, allow_ndjson: false, out: "csv" },
    { format: "ndjson", accept: null, allow_ndjson: false, out: null },
    { format: "ndjson", accept: null, allow_ndjson: true, out: "ndjson" },
    { format: null, accept: "text/html, application/x-ndjson;q=0.9", allow_ndjson: true, out: "ndjson" },
    { format: null, accept: "application/ndjson", allow_ndjson: false, out: "json" },
    { format: "xml", accept: null, allow_ndjson: true, out: null },
  ],
  csv: [{
    columns: ["code", "rate", "derived", "note"],
    rows: [
      { code: "USD", rate: 7012.35, derived: false, note: null },
      { code: "EUR", rate: 8000, derived: true, note: "a, \"quoted\" note" },
    ],
    out: "code,rate,derived,note\r\nUSD,7012.35,false,\r\nEUR,8000,true,\"a, \"\"quoted\"\" note\"\r\n",
  }],
};

// ---- bot shield
const bm = (o) => ({ botManagement: o });
const botshield = [
  { path: "/v1/rates", method: "GET", ua: "curl/8.0", cf: null, out: null },
  { path: "/", method: "OPTIONS", ua: "", cf: null, out: null },
  { path: "/logo.png", method: "GET", ua: "curl/8.0", cf: null, out: null },
  { path: "/.well-known/security.txt", method: "GET", ua: "", cf: null, out: null },
  { path: "/docs/agent-setup/prompt.md", method: "GET", ua: "curl/8", cf: null, out: null },
  { path: "/", method: "GET", ua: "", cf: null, out: "empty_user_agent" },
  { path: "/", method: "GET", ua: "Mozilla/5.0 (compatible; GPTBot/1.2)", cf: null, out: "scraper_user_agent" },
  { path: "/pricing", method: "GET", ua: "Mozilla/5.0 HeadlessChrome/120", cf: null, out: "scraper_user_agent" },
  { path: "/pricing", method: "GET", ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/128", cf: null, out: null },
  { path: "/", method: "GET", ua: "Mozilla/5.0", cf: { verifiedBotCategory: "AI Crawler", ...bm({ verifiedBot: true }) }, out: "verified_bot_category:AI Crawler" },
  { path: "/", method: "GET", ua: "Mozilla/5.0", cf: bm({ verifiedBot: true }), out: "verified_bot" },
  { path: "/", method: "GET", ua: "Mozilla/5.0", cf: bm({ score: 1 }), out: "bot_score_definite" },
  { path: "/", method: "GET", ua: "Mozilla/5.0", cf: bm({ score: 29 }), out: "bot_score_likely_automated" },
  { path: "/", method: "GET", ua: "Mozilla/5.0", cf: bm({ score: 30 }), out: null },
  { path: "/", method: "GET", ua: "curl/8", cf: bm({ score: 90, corporateProxy: true }), out: null },
  { path: "/", method: "GET", ua: "curl/8", cf: bm({ staticResource: true }), out: null },
];

// ---- passwords (low rounds so tests stay fast; format is what matters)
const pw = (password, salt, rounds) =>
  `pbkdf2_sha256$${rounds}$${salt}$${pbkdf2Sync(password, salt, rounds, 32, "sha256").toString("hex")}`;
const passwords = {
  default_rounds: 100000,
  verify: [
    { password: "correct horse", stored: pw("correct horse", "00112233445566778899aabbccddeeff", 1000), ok: true, needs_rehash: true },
    { password: "wrong", stored: pw("correct horse", "00112233445566778899aabbccddeeff", 1000), ok: false, needs_rehash: true },
    { password: "ñandú 🐦", stored: pw("ñandú 🐦", "ffeeddccbbaa99887766554433221100", 100000), ok: true, needs_rehash: false },
    { password: "x", stored: "bcrypt$10$abc$def", ok: false, needs_rehash: true },
    { password: "x", stored: "garbage", ok: false, needs_rehash: true },
  ],
  token_hash: [{ token: "session-token-123", sha256: sha256("session-token-123") }],
};

// ---- outbound webhooks (Standard Webhooks, HMAC-SHA256)
const whSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const whSign = (secret, id, ts, body) =>
  "v1," + createHmac("sha256", Buffer.from(secret.slice(6), "base64")).update(`${id}.${ts}.${body}`, "utf8").digest("base64");
const whId = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
const whTs = 1614265330;
const whBody = '{"test": 2432232314, "note": "Guaraní €"}';
const goodSig = whSign(whSecret, whId, whTs, whBody);
const whVerify = (name, o) => ({ name, secret: whSecret, id: whId, timestamp: String(whTs), body: whBody, signature: goodSig, now: whTs, ...o });
const webhooks = {
  tolerance_s: 300,
  sign: [
    { secret: whSecret, id: whId, timestamp: whTs, body: whBody, signature: goodSig },
    { secret: whSecret, id: whId, timestamp: whTs, body: "", signature: whSign(whSecret, whId, whTs, "") },
  ],
  verify: [
    whVerify("valid", { ok: true }),
    whVerify("valid at edge of tolerance", { now: whTs + 300, ok: true }),
    whVerify("too old", { now: whTs + 301, ok: false }),
    whVerify("too new", { now: whTs - 301, ok: false }),
    whVerify("tampered body", { body: whBody + " ", ok: false }),
    whVerify("wrong id", { id: "msg_other", ok: false }),
    whVerify("wrong secret", { secret: "whsec_" + Buffer.from("another secret").toString("base64"), ok: false }),
    whVerify("rotated: second signature matches", { signature: "v1,AAAA " + goodSig, ok: true }),
    whVerify("unknown version ignored", { signature: "v2," + goodSig.slice(3), ok: false }),
    whVerify("non-numeric timestamp", { timestamp: "abc", ok: false }),
    whVerify("empty signature header", { signature: "", ok: false }),
  ],
};

const out = {
  spec_version: 1,
  keys, scopes, ratelimit, quota,
  canonical: canonicalVectors,
  if_none_match: ifNoneMatch,
  retry, guard, envelope, formats, botshield, passwords, webhooks,
};
writeFileSync(new URL("./vectors.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log("wrote vectors.json");
