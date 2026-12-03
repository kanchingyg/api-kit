import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import type { D1, D1Statement, KV } from "../src/types.ts";

const root = new URL("../../", import.meta.url);
export const VECTORS = JSON.parse(readFileSync(new URL("vectors/vectors.json", root), "utf8"));
const SCHEMA = readFileSync(new URL("sql/0001_api_kit.sql", root), "utf8");

/** Cloudflare KV stand-in. TTLs are recorded, not enforced. */
export class MemoryKV implements KV {
  data = new Map<string, string>();
  ttls = new Map<string, number | undefined>();
  async get(key: string) {
    return this.data.get(key) ?? null;
  }
  async put(key: string, value: string, o?: { expirationTtl?: number }) {
    this.data.set(key, value);
    this.ttls.set(key, o?.expirationTtl);
  }
  async delete(key: string) {
    this.data.delete(key);
  }
}

/** D1 stand-in on bun:sqlite running the real schema. */
export class SqliteD1 implements D1 {
  sqlite = new Database(":memory:");
  statements: string[] = [];
  constructor() {
    this.sqlite.exec(SCHEMA);
  }
  prepare(sql: string): D1Statement {
    const run = <T>(binds: unknown[], fn: (q: ReturnType<Database["query"]>) => T): T => {
      this.statements.push(sql);
      return fn(this.sqlite.query(sql));
    };
    const make = (binds: unknown[]): D1Statement => ({
      bind: (...v) => make(v),
      first: async <T>() => (run(binds, (q) => q.get(...(binds as any[]))) as T) ?? null,
      all: async <T>() => ({ results: run(binds, (q) => q.all(...(binds as any[]))) as T[] }),
      run: async () => ({ meta: { changes: run(binds, (q) => q.run(...(binds as any[]))).changes } }),
    });
    return make([]);
  }
  exec(sql: string) {
    this.sqlite.exec(sql);
  }
}
