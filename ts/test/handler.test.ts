import { expect, test } from "bun:test";
import { ApiError, createHandler } from "../src/handler.ts";
import { Authenticator } from "../src/auth.ts";
import { Registry } from "../src/scopes.ts";
import { MemoryKV, SqliteD1 } from "./fakes.ts";

const REG = new Registry(["rates:read"], ["rates:read", "rates:write"]);
type Env = { DB: SqliteD1; KV: MemoryKV; API_KEYS: string };

const rows = [{ code: "USD", rate: 7012.35 }, { code: "EUR", rate: 8000 }];
const worker = createHandler<Env>({
  registry: REG,
  bindings: (e) => ({ db: e.DB, kv: e.KV, allowlist: e.API_KEYS }),
  limits: { ratePerMinute: { starter: 100 }, monthlyCap: { starter: 5 } },
  routes: {
    "/v1/rates": { scopes: ["rates:read"], allowNdjson: true, handle: async () => ({ data: rows, meta: { source: "bcp" } }) },
    "/v1/admin": { scopes: ["rates:write"], handle: async () => ({ data: {} }) },
    "/v1/boom": { scopes: [], handle: async () => { throw new Error("secret upstream text"); } },
    "/v1/missing": { scopes: [], handle: async () => { throw new ApiError("not_found"); } },
  },
});

async function setup() {
  const env: Env = { DB: new SqliteD1(), KV: new MemoryKV(), API_KEYS: "first-party" };
  const { raw } = await new Authenticator({ db: env.DB, kv: env.KV, registry: REG }).createKey({ prefix: "fx_live" });
  const get = (path: string, headers: Record<string, string> = {}) =>
    worker.fetch(new Request("https://x.test" + path, { headers: { "x-api-key": raw, ...headers } }), env);
  return { env, raw, get };
}

test("json success carries envelope, security headers, rate and quota headers, ETag", async () => {
  const { get } = await setup();
  const r = await get("/v1/rates");
  expect(r.status).toBe(200);
  expect(await r.json()).toEqual({ data: rows, meta: { source: "bcp" } });
  expect(r.headers.get("x-content-type-options")).toBe("nosniff");
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(r.headers.get("x-ratelimit-limit")).toBe("100");
  expect(r.headers.get("x-quota-remaining")).toBe("4");
  expect(r.headers.get("etag")).toMatch(/^W\/"[0-9a-f]{16}"$/);
});

test("If-None-Match gives a bodiless 304 and is not metered", async () => {
  const { get, env } = await setup();
  const etag = (await get("/v1/rates")).headers.get("etag")!;
  const r = await get("/v1/rates", { "if-none-match": etag });
  expect(r.status).toBe(304);
  expect(await r.text()).toBe("");
  expect(r.headers.get("cache-control")).toBe("private, max-age=0, must-revalidate");
  expect(env.DB.sqlite.query("SELECT SUM(request_count) AS n FROM usage_daily").get()).toEqual({ n: 1 });
});

test("csv and ndjson, and 400 for unsupported formats", async () => {
  const { get } = await setup();
  const csv = await get("/v1/rates?format=csv");
  expect(csv.headers.get("content-type")).toStartWith("text/csv");
  expect(await csv.text()).toBe("code,rate\r\nUSD,7012.35\r\nEUR,8000\r\n");
  expect(await (await get("/v1/rates", { accept: "application/x-ndjson" })).text()).toBe('{"code":"USD","rate":7012.35}\n{"code":"EUR","rate":8000}\n');
  const bad = await get("/v1/rates?format=xml");
  expect(bad.status).toBe(400);
  expect((await bad.json()).error.code).toBe("bad_request");
  expect((await get("/v1/admin?format=ndjson")).status).toBe(403); // scopes come before formats
});

test("auth failures use the standard envelope", async () => {
  const { env } = await setup();
  const r = await worker.fetch(new Request("https://x.test/v1/rates"), env);
  expect(r.status).toBe(401);
  expect(r.headers.get("www-authenticate")).toBe("Bearer");
  expect((await r.json()).error.code).toBe("unauthorized");
  const forbidden = await worker.fetch(new Request("https://x.test/v1/admin", { headers: { authorization: "Bearer first-party" } }), env);
  expect(forbidden.status).toBe(200); // allowlist keys get every allowed scope
});

test("scope check on a keyed route", async () => {
  const { get } = await setup();
  const r = await get("/v1/admin");
  expect([r.status, (await r.json()).error.code]).toEqual([403, "forbidden_scope"]);
});

test("monthly quota is enforced once the cached usage sum expires", async () => {
  const { get, env } = await setup();
  for (let i = 0; i < 5; i++) expect((await get("/v1/rates")).status).toBe(200);
  for (const k of [...env.KV.data.keys()]) if (k.startsWith("quota:")) env.KV.data.delete(k);
  const r = await get("/v1/rates");
  expect([r.status, (await r.json()).error.code]).toEqual([429, "quota_exceeded"]);
});

test("unexpected errors are logged and never leak", async () => {
  const { get } = await setup();
  const r = await get("/v1/boom");
  const text = await r.text();
  expect(r.status).toBe(500);
  expect(text).not.toContain("secret");
  expect(JSON.parse(text).error.code).toBe("internal");
  expect((await get("/v1/missing")).status).toBe(404);
});

test("preflight, unknown routes and methods", async () => {
  const { env } = await setup();
  const pre = await worker.fetch(new Request("https://x.test/v1/rates", { method: "OPTIONS" }), env);
  expect([pre.status, pre.headers.get("access-control-allow-origin")]).toEqual([204, "*"]);
  expect((await worker.fetch(new Request("https://x.test/nope"), env)).status).toBe(404);
  expect((await worker.fetch(new Request("https://x.test/v1/rates", { method: "POST" }), env)).status).toBe(404);
});
