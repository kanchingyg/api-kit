// The request pipeline (SPEC section 3): key -> caches -> D1 -> allowlist, then scopes, rate limit, quota.
import { statusFor, errorHeaders, type ErrorCode } from "./envelope.ts";
import * as keys from "./keys.ts";
import * as quota from "./quota.ts";
import * as ratelimit from "./ratelimit.ts";
import { hasAll, type Registry } from "./scopes.ts";
import type { D1, KV, Row } from "./types.ts";

export const POSITIVE_PREFIX = "auth:v1:";
export const NEGATIVE_PREFIX = "auth:neg:v1:";
export const NEGATIVE_TTL_S = 60;
export const KV_MIN_TTL_S = 60;
export const DEFAULT_CACHE_TTL_S = 120;
export const BAD_KEY_LIMIT = 30;

export const KEY_SELECT_SQL =
  "SELECT k.id, k.customer_id, k.name, k.plan, k.scopes FROM api_keys k " +
  "LEFT JOIN customers c ON c.id = k.customer_id " +
  "WHERE k.key_hash = ? AND k.status = 'active' AND k.revoked_at IS NULL " +
  "AND (k.customer_id IS NULL OR c.status = 'active')";
const TOUCH_SQL = "UPDATE api_keys SET last_used_at = ? WHERE id = ?";
const INSERT_KEY_SQL =
  "INSERT INTO api_keys (id, customer_id, prefix, key_hash, name, plan, scopes, status, created_at) " +
  "VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)";

export interface AuthContext {
  source: "d1" | "allowlist";
  key_id: string | null;
  customer_id: string | null;
  plan: string;
  name: string | null;
  scopes: string[];
  rate_bucket: string;
}

export interface AuthResult {
  context?: AuthContext;
  code?: "unauthorized" | "rate_limited";
  retryAfter?: number;
}

/** Parse a TTL setting: unset -> default, 0 -> disabled, otherwise at least KV's 60 s minimum. */
export function cacheTtl(raw: unknown): number {
  if (raw == null || String(raw).trim() === "") return DEFAULT_CACHE_TTL_S;
  const ttl = Number.parseInt(String(raw).trim(), 10);
  if (Number.isNaN(ttl)) return DEFAULT_CACHE_TTL_S;
  return ttl <= 0 ? 0 : Math.max(ttl, KV_MIN_TTL_S);
}

const iso = (s: number): string => new Date(s * 1000).toISOString().replace(".000Z", "Z");

export interface AuthOptions {
  db: D1;
  kv?: KV | null;
  registry: Registry;
  /** First-party keys; each gets its own rate-limit bucket and every allowed scope. */
  allowlist?: readonly string[];
  cacheTtlS?: number;
  badKeyLimit?: number;
  windowS?: number;
  badKeyFailMode?: ratelimit.FailMode;
  now?: () => number; // seconds
}

export class Authenticator {
  readonly db: D1;
  readonly kv: KV | null;
  readonly registry: Registry;
  readonly now: () => number;
  private allowlist: string[];
  private ttl: number;
  private badLimit: number;
  private windowS: number;
  private badMode: ratelimit.FailMode;

  constructor(o: AuthOptions) {
    this.db = o.db;
    this.kv = o.kv ?? null;
    this.registry = o.registry;
    this.allowlist = (o.allowlist ?? []).filter(Boolean);
    this.ttl = cacheTtl(o.cacheTtlS);
    this.badLimit = o.badKeyLimit ?? BAD_KEY_LIMIT;
    this.windowS = o.windowS ?? ratelimit.WINDOW_SECONDS;
    this.badMode = o.badKeyFailMode ?? "closed";
    this.now = o.now ?? ratelimit.nowS;
  }

  // The cache is best effort and never blocks a request.
  private async kvGet(key: string): Promise<string | null> {
    try {
      return (await this.kv?.get(key)) ?? null;
    } catch {
      return null;
    }
  }

  private async kvPut(key: string, value: string, ttl: number): Promise<void> {
    try {
      await this.kv?.put(key, value, { expirationTtl: ttl });
    } catch {
      /* best effort */
    }
  }

  /** Count a bad key against the client IP. 401 until the limit, then 429. */
  private async countBad(bucket: string, now: number): Promise<AuthResult> {
    const r = await ratelimit.check(this.db, bucket, this.badLimit, { windowS: this.windowS, now, failMode: this.badMode });
    return r.allowed ? { code: "unauthorized" } : { code: "rate_limited", retryAfter: r.retryAfter };
  }

  async authenticate(req: { authorization?: string | null; xApiKey?: string | null; clientIp?: string | null }): Promise<AuthResult> {
    const raw = keys.extract(req.authorization, req.xApiKey);
    if (raw === null) return { code: "unauthorized" };
    const now = this.now();
    const keyHash = await keys.hashKey(raw);
    const badBucket = `badkey:${req.clientIp || "unknown"}`;

    if ((await this.kvGet(NEGATIVE_PREFIX + keyHash)) !== null) return this.countBad(badBucket, now);

    // Over the bad-key limit already: stop before touching the key tables.
    try {
      const { count, retryAfter } = await ratelimit.peek(this.db, badBucket, { windowS: this.windowS, now });
      if (count > this.badLimit) return { code: "rate_limited", retryAfter };
    } catch {
      if (this.badMode === "closed") return { code: "rate_limited", retryAfter: ratelimit.window(now, this.windowS).retryAfter };
    }

    if (this.ttl) {
      const cached = await this.kvGet(POSITIVE_PREFIX + keyHash);
      if (cached !== null) {
        try {
          const ctx = JSON.parse(cached) as AuthContext;
          if (ctx && ctx.rate_bucket) return { context: ctx };
        } catch {
          /* fall through to D1 */
        }
      }
    }

    const row = await this.db.prepare(KEY_SELECT_SQL).bind(keyHash).first<Row>();
    if (row) {
      const ctx: AuthContext = {
        source: "d1",
        key_id: row.id,
        customer_id: row.customer_id ?? null,
        plan: row.plan || "starter",
        name: row.name ?? null,
        scopes: this.registry.granted(row.scopes),
        rate_bucket: `apikey:${row.id}`,
      };
      if (this.ttl) await this.kvPut(POSITIVE_PREFIX + keyHash, JSON.stringify(ctx), this.ttl);
      try {
        await this.db.prepare(TOUCH_SQL).bind(iso(now), row.id).run(); // accurate to within the cache TTL
      } catch {
        /* best effort */
      }
      return { context: ctx };
    }

    let matched: string | null = null;
    for (const candidate of this.allowlist) if (keys.constantTimeEq(raw, candidate)) matched = candidate; // no early exit
    if (matched !== null) {
      return {
        context: {
          source: "allowlist",
          key_id: null,
          customer_id: null,
          plan: "allowlist",
          name: null,
          scopes: [...this.registry.allowed],
          rate_bucket: await keys.allowlistBucket(matched),
        },
      };
    }

    await this.kvPut(NEGATIVE_PREFIX + keyHash, "1", NEGATIVE_TTL_S);
    return this.countBad(badBucket, now);
  }

  /** Drop the cached context of a key (call on revoke or scope change). Never throws. */
  async invalidate(keyId: string): Promise<void> {
    if (!this.kv) return;
    try {
      const row = await this.db.prepare("SELECT key_hash FROM api_keys WHERE id = ?").bind(keyId).first<Row>();
      if (row) await this.kv.delete(POSITIVE_PREFIX + row.key_hash);
    } catch {
      /* best effort */
    }
  }

  /** Drop cached contexts of every key of a customer (call on suspend). */
  async invalidateCustomer(customerId: string): Promise<void> {
    try {
      const { results } = await this.db.prepare("SELECT id FROM api_keys WHERE customer_id = ?").bind(customerId).all<Row>();
      for (const r of results) await this.invalidate(r.id);
    } catch {
      /* best effort */
    }
  }

  async revoke(keyId: string): Promise<void> {
    await this.db.prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ?").bind(iso(this.now()), keyId).run();
    await this.invalidate(keyId);
  }

  /** Insert a key. Returns the raw key (shown once, never stored) and its id. */
  async createKey(o: { prefix: string; customerId?: string | null; name?: string | null; plan?: string; scopes?: string[] | null }) {
    const raw = keys.generate(o.prefix);
    const hash = await keys.hashKey(raw);
    const id = hash.slice(0, 16);
    await this.db
      .prepare(INSERT_KEY_SQL)
      .bind(id, o.customerId ?? null, keys.displayPrefix(raw, o.prefix), hash, o.name ?? null, o.plan ?? "starter",
        JSON.stringify(this.registry.normalize(o.scopes)), iso(this.now()))
      .run();
    return { raw, id };
  }
}

export interface Limits {
  /** Requests per window by plan. */
  ratePerMinute?: Record<string, number>;
  defaultRate?: number;
  /** Monthly cap by plan; missing or null means unlimited. */
  monthlyCap?: Record<string, number | null>;
  rateFailMode?: ratelimit.FailMode;
  windowS?: number;
}

export interface GateResult {
  ok: boolean;
  context?: AuthContext;
  code?: ErrorCode;
  status: number;
  /** Rate limit and quota headers, plus Retry-After and WWW-Authenticate when they apply. */
  headers: Record<string, string>;
}

/** Authenticate, then check scopes, rate limit and monthly quota, in that order. */
export class Gate {
  constructor(readonly auth: Authenticator, readonly limits: Limits = {}) {}

  private fail(code: ErrorCode, context: AuthContext | undefined, headers: Record<string, string>): GateResult {
    return { ok: false, context, code, status: statusFor(code), headers: { ...headers, ...errorHeaders(code) } };
  }

  async check(
    requiredScopes: readonly string[],
    req: { authorization?: string | null; xApiKey?: string | null; clientIp?: string | null },
  ): Promise<GateResult> {
    const res = await this.auth.authenticate(req);
    if (!res.context) {
      return this.fail(res.code ?? "unauthorized", undefined, res.retryAfter ? { "Retry-After": String(res.retryAfter) } : {});
    }
    const ctx = res.context;
    if (!hasAll(ctx.scopes, requiredScopes)) return this.fail("forbidden_scope", ctx, {});
    const lim = this.limits;
    const now = this.auth.now();
    const rate = await ratelimit.check(this.auth.db, ctx.rate_bucket, lim.ratePerMinute?.[ctx.plan] ?? lim.defaultRate ?? 60, {
      windowS: lim.windowS,
      now,
      failMode: lim.rateFailMode ?? "open",
    });
    const headers = { ...rate.headers };
    if (!rate.allowed) return this.fail("rate_limited", ctx, headers);
    const cap = lim.monthlyCap?.[ctx.plan];
    if (cap != null && ctx.key_id) {
      const q = await quota.check(this.auth.db, this.auth.kv, {
        keyId: ctx.key_id, customerId: ctx.customer_id, limit: cap, plan: ctx.plan, now: new Date(now * 1000),
      });
      if (q) {
        Object.assign(headers, quota.quotaHeaders(q));
        if (quota.exceeded(q)) return this.fail("quota_exceeded", ctx, headers);
      }
    }
    return { ok: true, context: ctx, status: 200, headers };
  }
}
