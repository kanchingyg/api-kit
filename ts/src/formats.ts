// Output formats: json, csv, ndjson (SPEC section 10).
import { canonical } from "./canonical.ts";

export type Format = "json" | "csv" | "ndjson";

/** The format to use, or null when the requested one is unsupported (answer 400). */
export function negotiate(format: string | null | undefined, accept: string | null | undefined, allowNdjson: boolean): Format | null {
  const f = format?.trim().toLowerCase();
  if (f) return f === "json" || f === "csv" || (f === "ndjson" && allowNdjson) ? (f as Format) : null;
  if (allowNdjson && accept) {
    const types = accept.split(",").map((p) => p.split(";")[0].trim().toLowerCase());
    if (types.includes("application/x-ndjson") || types.includes("application/ndjson")) return "ndjson";
  }
  return "json";
}

function cell(v: unknown): string {
  if (v === null || v === undefined) return "";
  const s = typeof v === "string" ? v : canonical(v);
  return /[,"\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}

/** RFC 4180: CRLF after every row including the last. */
export function toCsv(columns: readonly string[], rows: Iterable<Record<string, unknown>>): string {
  const lines = [columns.map(cell).join(",")];
  for (const r of rows) lines.push(columns.map((c) => cell(r[c])).join(","));
  return lines.map((l) => l + "\r\n").join("");
}

export const toNdjson = (rows: Iterable<unknown>): string => [...rows].map((r) => canonical(r) + "\n").join("");
