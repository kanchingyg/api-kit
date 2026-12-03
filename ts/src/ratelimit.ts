// Fixed-window rate limit on D1 (SPEC section 4).
import type { D1 } from "./types.ts";

export const WINDOW_SECONDS = 60;

export const HIT_SQL =
  "INSERT INTO rate_limit_counters (bucket_key, window_start, count) VALUES (?, ?, 1) " +
  "ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1 RETURNING count";
export const PEEK_SQL = "SELECT count FROM rate_limit_counters WHERE bucket_key = ?";
// D1 has no DELETE ... LIMIT, so chunk through a subselect.
export const SWEEP_SQL =
  "DELETE FROM rate_limit_counters WHERE bucket_key IN " +
  "(SELECT bucket_key FROM rate_limit_counters WHERE window_start < ? LIMIT ?)";

/** `open`: availability wins (paid reads). `closed`: signup, login, bad-key buckets. */
export type FailMode = "open" | "closed";

export const nowS = (): number => Date.now() / 1000;

export function window(now: number, windowS = WINDOW_SECONDS): { windowStart: number; retryAfter: number } {
  const ts = Math.floor(now);
  const windowStart = ts - (ts % windowS);
  return { windowStart, retryAfter: Math.max(windowStart + windowS - ts, 1) };
}

export const bucketKey = (bucket: string, windowStart: number): string => `${bucket}:${windowStart}`;

export const decide = (count: number, limit: number): { allowed: boolean; remaining: number } => ({
  allowed: count <= limit,
  remaining: Math.max(0, limit - count),
});

export function rateHeaders(limit: number, remaining: number, retryAfter: number, windowS: number, allowed: boolean) {
  const out: Record<string, string> = {
    "X-RateLimit-Limit": String(limit),
    "X-RateLimit-Remaining": String(remaining),
    "RateLimit-Policy": `"default";q=${limit};w=${windowS}`,
    RateLimit: `"default";r=${remaining};t=${retryAfter}`,
  };
  if (!allowed) out["Retry-After"] = String(retryAfter);
  return out;
}

export interface RateResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfter: number;
  windowS: number;
  degraded: boolean; // the store failed and the fail mode decided
  headers: Record<string, string>;
}

interface Opts {
  windowS?: number;
  now?: number;
}

/** Count one hit atomically. Returns the count including this one. */
export async function hit(db: D1, bucket: string, { windowS = WINDOW_SECONDS, now = nowS() }: Opts = {}) {
  const { windowStart, retryAfter } = window(now, windowS);
  const row = await db.prepare(HIT_SQL).bind(bucketKey(bucket, windowStart), windowStart).first<{ count: number }>();
  return { count: Number(row?.count ?? 1), retryAfter };
}

/** Current count without counting a hit. */
export async function peek(db: D1, bucket: string, { windowS = WINDOW_SECONDS, now = nowS() }: Opts = {}) {
  const { windowStart, retryAfter } = window(now, windowS);
  const row = await db.prepare(PEEK_SQL).bind(bucketKey(bucket, windowStart)).first<{ count: number }>();
  return { count: Number(row?.count ?? 0), retryAfter };
}

export async function check(
  db: D1,
  bucket: string,
  limit: number,
  { windowS = WINDOW_SECONDS, now = nowS(), failMode = "open" }: Opts & { failMode?: FailMode } = {},
): Promise<RateResult> {
  let res: Omit<RateResult, "headers">;
  try {
    const { count, retryAfter } = await hit(db, bucket, { windowS, now });
    res = { ...decide(count, limit), limit, retryAfter, windowS, degraded: false };
  } catch {
    const allowed = failMode === "open";
    res = { allowed, limit, remaining: allowed ? limit : 0, retryAfter: window(now, windowS).retryAfter, windowS, degraded: true };
  }
  return { ...res, headers: rateHeaders(limit, res.remaining, res.retryAfter, windowS, res.allowed) };
}

/** Delete windows older than `keepS` in bounded chunks. Returns rows deleted. */
export async function sweep(db: D1, { now = nowS(), keepS = 3600, chunk = 500, maxChunks = 20 } = {}): Promise<number> {
  const cutoff = Math.floor(now) - keepS;
  let total = 0;
  for (let i = 0; i < maxChunks; i++) {
    const n = Number((await db.prepare(SWEEP_SQL).bind(cutoff, chunk).run()).meta?.changes ?? 0);
    total += n;
    if (n < chunk) break;
  }
  return total;
}
