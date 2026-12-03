// Ingest guards (SPEC section 8).
import { canonical } from "./canonical.ts";
import { sha256Hex } from "./util.ts";

export interface GuardOptions {
  maxMove: number;
  minKeepRatio: number;
  confirmationsNeeded: number;
  maxPrevAgeS: number;
}

export const DEFAULT_GUARD: GuardOptions = { maxMove: 0.2, minKeepRatio: 0.7, confirmationsNeeded: 2, maxPrevAgeS: 6 * 3600 };

export interface GuardResult {
  action: "accept" | "reject" | "force";
  reason: string | null;
}

type Series = Record<string, readonly number[]>;

/**
 * Plausibility of `next` against `prev` (both `code -> numbers`). `priorSightings` counts earlier
 * consecutive ticks that produced this same rejected candidate (store `fingerprint(next)` and a count).
 * Too-few rejections are never forced.
 */
export function check(
  prev: Series | null | undefined,
  next: Series,
  { prevAgeS = 0, priorSightings = 0, options = DEFAULT_GUARD }: { prevAgeS?: number; priorSightings?: number; options?: GuardOptions } = {},
): GuardResult {
  const accept: GuardResult = { action: "accept", reason: null };
  if (!prev || Object.keys(prev).length === 0) return accept;
  const nPrev = Object.keys(prev).length;
  const nNext = Object.keys(next).length;
  if (nNext < nPrev * options.minKeepRatio) return { action: "reject", reason: `too_few:${nNext}/${nPrev}` };
  const offender = Object.keys(prev)
    .sort()
    .find((code) => {
      const now = next[code];
      return now && prev[code].some((p, i) => i < now.length && p !== 0 && Math.abs(now[i] - p) / Math.abs(p) > options.maxMove);
    });
  if (offender === undefined) return accept;
  const reason = `moved:${offender}`;
  if (priorSightings + 1 >= options.confirmationsNeeded || prevAgeS > options.maxPrevAgeS) {
    return { action: "force", reason: `force:${reason}` };
  }
  return { action: "reject", reason };
}

/** Reject a snapshot older than the stored one (ISO dates compare as strings). */
export const monotonicOk = (stored: string | null | undefined, incoming: string): boolean => stored == null || incoming >= stored;

export const fingerprint = (value: unknown): Promise<string> => sha256Hex(canonical(value));
