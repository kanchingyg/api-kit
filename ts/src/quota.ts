// Monthly quota per account (SPEC section 5).
import type { D1, KV } from "./types.ts";

export const CACHE_TTL_SECONDS = 60;

export const CUSTOMER_USAGE_SQL =
  "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily " +
  "WHERE key_id IN (SELECT id FROM api_keys WHERE customer_id = ?) AND day >= ? AND day < ?";
export const KEY_USAGE_SQL =
  "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily WHERE key_id = ? AND day >= ? AND day < ?";
// Metering: one row per key and UTC day. Only responses with a body count.
export const RECORD_USAGE_SQL =
  "INSERT INTO usage_daily (key_id, day, request_count) VALUES (?, ?, 1) " +
  "ON CONFLICT(key_id, day) DO UPDATE SET request_count = request_count + 1";

const day = (d: Date): string => d.toISOString().slice(0, 10);

/** The UTC calendar month of `now`. */
export function monthWindow(now: Date): { firstDay: string; nextFirstDay: string; resetIso: string } {
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
  const first = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
  return { firstDay: day(first), nextFirstDay: day(next), resetIso: next.toISOString().replace(".000Z", "Z") };
}

export interface QuotaStatus {
  limit: number;
  used: number;
  resetIso: string;
  plan: string;
  scope: "account" | "key";
}

export const exceeded = (q: QuotaStatus): boolean => q.used >= q.limit;

export const quotaHeaders = (q: QuotaStatus): Record<string, string> => ({
  "X-Quota-Limit": String(q.limit),
  "X-Quota-Remaining": String(exceeded(q) ? 0 : Math.max(0, q.limit - q.used - 1)),
  "X-Quota-Reset": q.resetIso,
  "X-Quota-Scope": q.scope,
});

export function quotaMessage(q: QuotaStatus): string {
  const [en, es] = q.scope === "key" ? ["key", "de la clave"] : ["account", "de la cuenta"];
  return (
    `Monthly ${en} quota exceeded: ${q.used} of ${q.limit} requests used this UTC month on plan '${q.plan}'. Resets ${q.resetIso}.` +
    ` | Cuota mensual ${es} excedida: ${q.used} de ${q.limit} solicitudes usadas este mes (UTC) en el plan '${q.plan}'. Se reinicia ${q.resetIso}.`
  );
}

/** Usage so far this month, or null when it cannot be read (fails open). The sum is cached in KV for 60 s. */
export async function check(
  db: D1,
  kv: KV | null | undefined,
  o: { keyId: string; customerId?: string | null; limit: number; plan?: string; now?: Date },
): Promise<QuotaStatus | null> {
  const { firstDay, nextFirstDay, resetIso } = monthWindow(o.now ?? new Date());
  const scope = o.customerId ? "account" : "key";
  const cacheKey = `quota:month:${scope}:${o.customerId ?? o.keyId}:${firstDay}`;
  let used: number | null = null;
  try {
    const raw = await kv?.get(cacheKey);
    used = raw == null ? null : Number.parseInt(raw, 10);
    if (Number.isNaN(used)) used = null;
  } catch {
    used = null;
  }
  if (used === null) {
    try {
      const stmt = o.customerId
        ? db.prepare(CUSTOMER_USAGE_SQL).bind(o.customerId, firstDay, nextFirstDay)
        : db.prepare(KEY_USAGE_SQL).bind(o.keyId, firstDay, nextFirstDay);
      used = Number((await stmt.first<{ n: number }>())?.n ?? 0);
    } catch {
      return null;
    }
    try {
      await kv?.put(cacheKey, String(used), { expirationTtl: CACHE_TTL_SECONDS });
    } catch {
      /* best effort */
    }
  }
  return { limit: o.limit, used, resetIso, plan: o.plan ?? "unknown", scope };
}

/** Count one metered response (best effort). */
export async function record(db: D1, keyId: string, now = new Date()): Promise<void> {
  try {
    await db.prepare(RECORD_USAGE_SQL).bind(keyId, day(now)).run();
  } catch {
    /* best effort */
  }
}
