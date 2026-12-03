// Weak content ETags and conditional GET (SPEC section 6).
import { canonical } from "./canonical.ts";
import { sha256Hex } from "./util.ts";

export const NOT_MODIFIED_CACHE_CONTROL = "private, max-age=0, must-revalidate";

/** Hash only the fields a client cares about; leave out fetched_at and generated_at. */
export async function contentEtag(value: unknown): Promise<string> {
  return `W/"${(await sha256Hex(canonical(value))).slice(0, 16)}"`;
}

const opaque = (tag: string): string => tag.trim().replace(/^W\//, "").trim().replace(/^"|"$/g, "");

/** RFC 9110 weak comparison over a comma-separated list. `*` matches anything. */
export function ifNoneMatchMatches(header: string | null | undefined, etag: string): boolean {
  if (!header) return false;
  const target = opaque(etag);
  return header.split(",").some((c) => {
    c = c.trim();
    return c !== "" && (c === "*" || opaque(c) === target);
  });
}

export const notModifiedHeaders = (etag: string, extra: Record<string, string> = {}): Record<string, string> => ({
  ETag: etag,
  "Cache-Control": NOT_MODIFIED_CACHE_CONTROL,
  ...extra,
});
