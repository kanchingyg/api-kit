// API keys: generation, hashing, presentation, comparison (SPEC section 1).
import { constantTimeEq, randomHex, sha256Hex } from "./util.ts";

export { constantTimeEq };

/** `<prefix>_<32 lowercase hex>` from the platform CSPRNG (128 bits). */
export const generate = (prefix: string): string => `${prefix}_${randomHex(16)}`;

export const hashKey = sha256Hex;

/** `<prefix>_` plus the first 8 hex characters. Never an identity. */
export const displayPrefix = (raw: string, prefix: string): string => raw.slice(0, prefix.length + 1 + 8);

export function validShape(prefix: string, raw: string): boolean {
  return raw.startsWith(prefix + "_") && /^[0-9a-f]{32}$/.test(raw.slice(prefix.length + 1));
}

/** X-API-Key wins; otherwise `Authorization: Bearer <key>`. Anything else is no key. */
export function extract(authorization?: string | null, xApiKey?: string | null): string | null {
  if (xApiKey && xApiKey.trim()) return xApiKey.trim();
  if (authorization && authorization.slice(0, 7).toLowerCase() === "bearer ") {
    return authorization.slice(7).trim() || null;
  }
  return null;
}

/** Each first-party key gets its own rate-limit bucket. */
export const allowlistBucket = async (raw: string): Promise<string> => "allow:" + (await sha256Hex(raw)).slice(0, 16);

export const parseAllowlist = (raw?: string | null): string[] =>
  (raw ?? "").split(",").map((k) => k.trim()).filter(Boolean);
