// Scopes and registries (SPEC section 2).
export class Registry {
  readonly defaults: readonly string[];
  readonly allowed: readonly string[];

  constructor(defaults: Iterable<string>, allowed: Iterable<string>) {
    this.defaults = [...defaults];
    this.allowed = [...allowed];
    if (!this.defaults.every((s) => this.allowed.includes(s))) throw new Error("defaults must be a subset of allowed");
  }

  /** null means defaults. Trim, drop empties and duplicates, keep order. Unknown is an error. */
  normalize(scopes: Iterable<string> | null | undefined): string[] {
    if (scopes == null) return [...this.defaults];
    const out: string[] = [];
    for (const raw of scopes) {
      const s = String(raw).trim();
      if (!s || out.includes(s)) continue;
      if (!this.allowed.includes(s)) throw new Error(`unknown scope: ${s}`);
      out.push(s);
    }
    return out;
  }

  /** Scopes of a stored column. NULL, empty or unparseable means defaults, never everything. */
  granted(stored: string | string[] | null | undefined): string[] {
    if (stored == null || stored === "") return [...this.defaults];
    let data: unknown = stored;
    if (typeof stored === "string") {
      try {
        data = JSON.parse(stored);
      } catch {
        return [...this.defaults];
      }
    }
    if (!Array.isArray(data)) return [...this.defaults];
    return data.filter((s): s is string => typeof s === "string");
  }
}

export const hasAll = (granted: Iterable<string>, required: Iterable<string>): boolean => {
  const g = new Set(granted);
  return [...required].every((r) => g.has(r));
};
