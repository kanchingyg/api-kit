import { beforeEach, expect, test } from "bun:test";
import { Authenticator, Gate, NEGATIVE_PREFIX, POSITIVE_PREFIX, cacheTtl } from "../src/auth.ts";
import * as keys from "../src/keys.ts";
import * as quota from "../src/quota.ts";
import * as ratelimit from "../src/ratelimit.ts";
import { Registry } from "../src/scopes.ts";
import { MemoryKV, SqliteD1 } from "./fakes.ts";

const REG = new Registry(["rates:official:read"], ["rates:official:read", "rates:market:read"]);
const IP = "203.0.113.9";
const NOW = 1_796_299_230; // 2026-12-03T12:00:30Z, mid-window

let db: SqliteD1, kv: MemoryKV;
beforeEach(() => {
  db = new SqliteD1();
  kv = new MemoryKV();
});
const make = (o: Partial<ConstructorParameters<typeof Authenticator>[0]> = {}) =>
  new Authenticator({ db, kv, registry: REG, now: () => NOW, ...o });
const keyQueries = () => db.statements.filter((s) => s.includes("FROM api_keys"));
const seedCustomer = (status = "active") =>
  db.exec(`INSERT INTO customers (id, email, status, created_at) VALUES ('c1','a@b.c','${status}','x')`);

test("missing key is 401 without touching D1", async () => {
  const r = await make().authenticate({ clientIp: IP });
  expect(r.code).toBe("unauthorized");
  expect(db.statements).toHaveLength(0);
});

test("valid key, then served from the positive cache", async () => {
  const a = make();
  const { raw, id } = await a.createKey({ prefix: "fx_live", scopes: ["rates:market:read"] });
  const r = await a.authenticate({ xApiKey: raw, clientIp: IP });
  expect(r.context?.key_id).toBe(id);
  expect(r.context?.scopes).toEqual(["rates:market:read"]);
  expect(r.context?.rate_bucket).toBe(`apikey:${id}`);
  expect(kv.ttls.get(POSITIVE_PREFIX + (await keys.hashKey(raw)))).toBe(120);
  db.statements.length = 0;
  const r2 = await a.authenticate({ authorization: `Bearer ${raw}`, clientIp: IP });
  expect(r2.context).toEqual(r.context!);
  expect(keyQueries()).toHaveLength(0);
});

test("cache can be disabled", async () => {
  const a = make({ cacheTtlS: 0 });
  const { raw } = await a.createKey({ prefix: "fx_live" });
  await a.authenticate({ xApiKey: raw, clientIp: IP });
  expect(kv.data.has(POSITIVE_PREFIX + (await keys.hashKey(raw)))).toBe(false);
  expect([undefined, "", "abc", "0", "-5", "30", "300"].map(cacheTtl)).toEqual([120, 120, 120, 0, 0, 60, 300]);
});

test("NULL scopes get the defaults", async () => {
  db.exec(`INSERT INTO api_keys (id, prefix, key_hash, created_at, scopes) VALUES ('old','p','${await keys.hashKey("legacy")}','x',NULL)`);
  const r = await make().authenticate({ xApiKey: "legacy", clientIp: IP });
  expect(r.context?.scopes).toEqual(["rates:official:read"]);
});

test("revoked keys and suspended customers are refused", async () => {
  const a = make({ cacheTtlS: 0 });
  seedCustomer();
  const { raw, id } = await a.createKey({ prefix: "fx_live", customerId: "c1" });
  expect((await a.authenticate({ xApiKey: raw, clientIp: IP })).context).toBeDefined();
  db.exec("UPDATE customers SET status='suspended'");
  expect((await a.authenticate({ xApiKey: raw, clientIp: "1.1.1.1" })).code).toBe("unauthorized");
  db.exec("UPDATE customers SET status='active'");
  kv.data.clear();
  expect((await a.authenticate({ xApiKey: raw, clientIp: IP })).context).toBeDefined();
  await a.revoke(id);
  expect((await a.authenticate({ xApiKey: raw, clientIp: "2.2.2.2" })).code).toBe("unauthorized");
});

test("revoke and invalidateCustomer delete the positive cache", async () => {
  const a = make();
  seedCustomer();
  const k1 = await a.createKey({ prefix: "fx_live", customerId: "c1" });
  const k2 = await a.createKey({ prefix: "fx_live", customerId: "c1" });
  for (const k of [k1, k2]) await a.authenticate({ xApiKey: k.raw, clientIp: IP });
  const h1 = POSITIVE_PREFIX + (await keys.hashKey(k1.raw));
  expect(kv.data.has(h1)).toBe(true);
  await a.revoke(k1.id);
  expect(kv.data.has(h1)).toBe(false);
  await a.invalidateCustomer("c1");
  expect([...kv.data.keys()].filter((k) => k.startsWith(POSITIVE_PREFIX))).toHaveLength(0);
});

test("allowlist keys get their own bucket and every allowed scope", async () => {
  const a = make({ allowlist: ["fp-1", "fp-2"] });
  const r = await a.authenticate({ xApiKey: "fp-2", clientIp: IP });
  expect(r.context?.source).toBe("allowlist");
  expect(r.context?.scopes).toEqual([...REG.allowed]);
  expect(r.context?.rate_bucket).toBe(await keys.allowlistBucket("fp-2"));
  expect((await a.authenticate({ xApiKey: "fp-1", clientIp: IP })).context?.rate_bucket).not.toBe(r.context?.rate_bucket);
});

test("a wrong key writes the negative cache and skips D1 the next time", async () => {
  const a = make();
  expect((await a.authenticate({ xApiKey: "nope", clientIp: IP })).code).toBe("unauthorized");
  expect(kv.ttls.get(NEGATIVE_PREFIX + (await keys.hashKey("nope")))).toBe(60);
  db.statements.length = 0;
  expect((await a.authenticate({ xApiKey: "nope", clientIp: IP })).code).toBe("unauthorized");
  expect(keyQueries()).toHaveLength(0);
});

test("bad-key bucket blocks before D1, even for valid keys, per IP", async () => {
  const a = make({ badKeyLimit: 3 });
  const { raw } = await a.createKey({ prefix: "fx_live" });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await a.authenticate({ xApiKey: `bad${i}`, clientIp: IP })).code);
  expect(codes).toEqual(["unauthorized", "unauthorized", "unauthorized", "rate_limited", "rate_limited"]);
  db.statements.length = 0;
  const r = await a.authenticate({ xApiKey: "bad-new", clientIp: IP });
  expect([r.code, r.retryAfter]).toEqual(["rate_limited", 30]);
  expect(db.statements.filter((s) => s.includes("api_keys"))).toHaveLength(0);
  expect((await a.authenticate({ xApiKey: raw, clientIp: IP })).code).toBe("rate_limited");
  expect((await a.authenticate({ xApiKey: raw, clientIp: "198.51.100.1" })).context).toBeDefined();
});

test("negative-cache hits still count", async () => {
  const a = make({ badKeyLimit: 2 });
  const codes = [];
  for (let i = 0; i < 4; i++) codes.push((await a.authenticate({ xApiKey: "same", clientIp: IP })).code);
  expect(codes).toEqual(["unauthorized", "unauthorized", "rate_limited", "rate_limited"]);
});

test("bad-key bucket fails closed when D1 breaks", async () => {
  const broken = { prepare: () => { throw new Error("d1 down"); } } as any;
  expect((await make({ db: broken }).authenticate({ xApiKey: "x", clientIp: IP })).code).toBe("rate_limited");
  await expect(make({ db: broken, badKeyFailMode: "open" }).authenticate({ xApiKey: "x", clientIp: IP })).rejects.toThrow();
});

test("works without KV, and with a KV that throws", async () => {
  const a = make({ kv: null });
  const { raw } = await a.createKey({ prefix: "fx_live" });
  expect((await a.authenticate({ xApiKey: raw, clientIp: IP })).context).toBeDefined();
  const bad = { get: async () => { throw new Error(); }, put: async () => { throw new Error(); }, delete: async () => { throw new Error(); } };
  const b = make({ kv: bad });
  const k = await b.createKey({ prefix: "fx_live" });
  expect((await b.authenticate({ xApiKey: k.raw, clientIp: IP })).context).toBeDefined();
  await b.revoke(k.id);
});

test("gate: scopes, then rate limit per plan", async () => {
  const a = make();
  const gate = new Gate(a, { ratePerMinute: { pro: 2 } });
  const { raw } = await a.createKey({ prefix: "fx_live", plan: "pro" });
  const req = { xApiKey: raw, clientIp: IP };
  const forbidden = await gate.check(["rates:market:read"], req);
  expect([forbidden.code, forbidden.status]).toEqual(["forbidden_scope", 403]);
  const res = [];
  for (let i = 0; i < 3; i++) res.push(await gate.check([], req));
  expect(res.map((r) => r.status)).toEqual([200, 200, 429]);
  expect(res[0].headers["X-RateLimit-Remaining"]).toBe("1");
  expect([res[2].code, res[2].headers["Retry-After"]]).toEqual(["rate_limited", "30"]);
});

test("gate: 401 carries WWW-Authenticate", async () => {
  const r = await new Gate(make()).check([], { clientIp: IP });
  expect([r.status, r.headers["WWW-Authenticate"]]).toEqual([401, "Bearer"]);
});

test("gate: rate-limit fail modes", async () => {
  const a = make({ badKeyFailMode: "open" });
  const { raw } = await a.createKey({ prefix: "fx_live" });
  db.exec("DROP TABLE rate_limit_counters");
  expect((await new Gate(a).check([], { xApiKey: raw, clientIp: IP })).ok).toBe(true);
  expect((await new Gate(a, { rateFailMode: "closed" }).check([], { xApiKey: raw, clientIp: IP })).code).toBe("rate_limited");
});

test("gate: monthly quota counts the month, per account", async () => {
  const a = make();
  seedCustomer();
  const gate = new Gate(a, { monthlyCap: { starter: 3 } });
  const { raw, id } = await a.createKey({ prefix: "fx_live", customerId: "c1" });
  db.exec(`INSERT INTO usage_daily VALUES ('${id}','2026-12-01',2)`);
  db.exec(`INSERT INTO usage_daily VALUES ('${id}','2026-11-30',999)`);
  const ok = await gate.check([], { xApiKey: raw, clientIp: IP });
  expect([ok.ok, ok.headers["X-Quota-Remaining"], ok.headers["X-Quota-Scope"], ok.headers["X-Quota-Reset"]]).toEqual([true, "0", "account", "2027-01-01T00:00:00Z"]);
  kv.data.clear();
  db.exec("UPDATE usage_daily SET request_count = 3 WHERE day = '2026-12-01'");
  const over = await gate.check([], { xApiKey: raw, clientIp: IP });
  expect([over.code, over.status, over.headers["X-Quota-Remaining"]]).toEqual(["quota_exceeded", 429, "0"]);
});

test("quota: key scope, KV cache, record, fail open", async () => {
  const now = new Date("2026-12-03T00:00:00Z");
  await quota.record(db, "k1", now);
  await quota.record(db, "k1", now);
  const q = await quota.check(db, kv, { keyId: "k1", limit: 10, now });
  expect([q?.used, q?.scope, kv.ttls.get("quota:month:key:k1:2026-12-01")]).toEqual([2, "key", 60]);
  await quota.record(db, "k1", now);
  expect((await quota.check(db, kv, { keyId: "k1", limit: 10, now }))?.used).toBe(2);
  expect(quota.quotaMessage(q!)).toContain(" | ");
  db.exec("DROP TABLE usage_daily");
  kv.data.clear();
  expect(await quota.check(db, kv, { keyId: "k1", limit: 10, now })).toBeNull();
});

test("ratelimit: check and sweep", async () => {
  let res;
  for (let i = 0; i < 3; i++) res = await ratelimit.check(db, "b", 2, { now: NOW });
  expect([res!.allowed, res!.remaining, res!.headers["Retry-After"]]).toEqual([false, 0, "30"]);
  await ratelimit.check(db, "old", 2, { now: NOW - 7200 });
  expect(await ratelimit.sweep(db, { now: NOW, chunk: 1 })).toBe(1);
  expect(db.sqlite.query("SELECT COUNT(*) AS n FROM rate_limit_counters").get()).toEqual({ n: 1 });
});
