import { expect, test } from "bun:test";
import * as botshield from "../src/botshield.ts";
import { canonical } from "../src/canonical.ts";
import * as envelope from "../src/envelope.ts";
import * as etag from "../src/etag.ts";
import * as fetchMod from "../src/fetch.ts";
import * as formats from "../src/formats.ts";
import * as guard from "../src/guard.ts";
import * as keys from "../src/keys.ts";
import * as passwords from "../src/passwords.ts";
import * as quota from "../src/quota.ts";
import * as ratelimit from "../src/ratelimit.ts";
import { Registry, hasAll } from "../src/scopes.ts";
import * as webhooks from "../src/webhooks.ts";
import { VECTORS as V } from "./fakes.ts";

test("keys", async () => {
  const k = V.keys;
  for (const c of k.hash) expect(await keys.hashKey(c.raw)).toBe(c.sha256);
  for (const c of k.display_prefix) expect(keys.displayPrefix(c.raw, c.prefix)).toBe(c.display);
  for (const c of k.allowlist_bucket) expect(await keys.allowlistBucket(c.raw)).toBe(c.bucket);
  for (const c of k.valid_shape) expect(keys.validShape(c.prefix, c.raw)).toBe(c.ok);
  for (const c of k.extract) expect(keys.extract(c.authorization, c.x_api_key)).toBe(c.out);
  const raw = keys.generate("fx_live");
  expect(keys.validShape("fx_live", raw)).toBe(true);
  expect(keys.constantTimeEq("abc", "abc")).toBe(true);
  expect(keys.constantTimeEq("abc", "abcd")).toBe(false);
});

test("scopes", () => {
  const s = V.scopes;
  const reg = new Registry(s.registry.defaults, s.registry.allowed);
  for (const c of s.normalize) {
    if (c.error) expect(() => reg.normalize(c.in)).toThrow();
    else expect(reg.normalize(c.in)).toEqual(c.out);
  }
  for (const c of s.granted) expect(reg.granted(c.stored)).toEqual(c.out);
  for (const c of s.has_all) expect(hasAll(c.granted, c.required)).toBe(c.out);
});

test("ratelimit", () => {
  const r = V.ratelimit;
  for (const c of r.window) {
    const w = ratelimit.window(c.now, c.window);
    expect([w.windowStart, w.retryAfter]).toEqual([c.window_start, c.retry_after]);
    expect(ratelimit.bucketKey("apikey:k1", w.windowStart)).toBe(c.key);
  }
  for (const c of r.decide) expect(ratelimit.decide(c.count, c.limit)).toEqual({ allowed: c.allowed, remaining: c.remaining });
  for (const c of r.headers) expect(ratelimit.rateHeaders(c.limit, c.remaining, c.retry_after, c.window, c.allowed)).toEqual(c.out);
});

test("quota", () => {
  for (const c of V.quota.month) {
    expect(quota.monthWindow(new Date(c.now))).toEqual({ firstDay: c.first_day, nextFirstDay: c.next_first_day, resetIso: c.reset_iso });
  }
  for (const c of V.quota.headers) {
    const q = { limit: c.limit, used: c.used, resetIso: c.reset_iso, plan: "x", scope: c.scope } as quota.QuotaStatus;
    expect(quota.exceeded(q)).toBe(c.exceeded);
    expect(quota.quotaHeaders(q)).toEqual(c.out);
  }
});

test("canonical and etag", async () => {
  for (const c of V.canonical) {
    expect(canonical(c.value)).toBe(c.canonical);
    expect(await etag.contentEtag(c.value)).toBe(c.etag);
  }
  for (const c of V.if_none_match) expect(etag.ifNoneMatchMatches(c.header, c.etag)).toBe(c.out);
});

test("retry", () => {
  expect(fetchMod.DEFAULT_ATTEMPTS).toBe(V.retry.defaults.attempts);
  expect(fetchMod.DEFAULT_DELAYS_S).toEqual(V.retry.defaults.delays_s);
  for (const c of V.retry.delay_after_attempt) expect(fetchMod.delayAfterAttempt(c.delays_s, c.attempt)).toBe(c.out);
});

test("guard", async () => {
  const o = V.guard.options;
  const options = { maxMove: o.max_move, minKeepRatio: o.min_keep_ratio, confirmationsNeeded: o.confirmations_needed, maxPrevAgeS: o.max_prev_age_s };
  for (const c of V.guard.cases) {
    const r = guard.check(c.prev, c.new, { prevAgeS: c.prev_age_s, priorSightings: c.prior_sightings, options });
    expect([r.action, r.reason], c.name).toEqual([c.action, c.reason]);
  }
  for (const c of V.guard.monotonic) expect(guard.monotonicOk(c.stored, c.incoming)).toBe(c.ok);
  for (const c of V.guard.fingerprint) expect(await guard.fingerprint(c.value)).toBe(c.out);
});

test("envelope", () => {
  for (const c of V.envelope.errors) {
    expect(envelope.statusFor(c.code)).toBe(c.status);
    expect(envelope.errorBody(c.code)).toEqual(c.body);
  }
  expect(envelope.errorHeaders("unauthorized")).toEqual({ "WWW-Authenticate": "Bearer" });
  expect(envelope.errorHeaders("not_found")).toEqual({});
  for (const c of V.envelope.success) expect(envelope.successBody(c.data, c.meta)).toEqual(c.body);
});

test("formats", () => {
  for (const c of V.formats.negotiate) expect(formats.negotiate(c.format, c.accept, c.allow_ndjson)).toBe(c.out);
  for (const c of V.formats.csv) expect(formats.toCsv(c.columns, c.rows)).toBe(c.out);
});

test("botshield", () => {
  for (const c of V.botshield) {
    expect(botshield.evaluate({ path: c.path, method: c.method, userAgent: c.ua, cf: c.cf }), JSON.stringify(c)).toBe(c.out);
  }
});

test("passwords", async () => {
  expect(passwords.DEFAULT_ROUNDS).toBe(V.passwords.default_rounds);
  for (const c of V.passwords.verify) {
    expect(await passwords.verifyPassword(c.password, c.stored)).toBe(c.ok);
    expect(passwords.needsRehash(c.stored)).toBe(c.needs_rehash);
  }
  for (const c of V.passwords.token_hash) expect(await passwords.tokenHash(c.token)).toBe(c.sha256);
  const stored = await passwords.hashPassword("s3cret");
  expect(stored.startsWith("pbkdf2_sha256$100000$")).toBe(true);
  expect(await passwords.verifyPassword("s3cret", stored)).toBe(true);
  expect(await passwords.verifyPassword("nope", stored)).toBe(false);
});

test("webhooks", async () => {
  const w = V.webhooks;
  expect(webhooks.TOLERANCE_S).toBe(w.tolerance_s);
  for (const c of w.sign) expect(await webhooks.sign(c.secret, c.id, c.timestamp, c.body)).toBe(c.signature);
  for (const c of w.verify) {
    expect(await webhooks.verify(c.secret, c.id, c.timestamp, c.body, c.signature, { now: c.now }), c.name).toBe(c.ok);
  }
});
