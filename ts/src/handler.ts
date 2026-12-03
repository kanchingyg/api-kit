// A `fetch(request, env)` Worker wired to the whole pipeline. Routes are exact GET paths.
import { Authenticator, Gate, type AuthContext, type Limits } from "./auth.ts";
import { canonical } from "./canonical.ts";
import { errorBody, errorHeaders, statusFor, type ErrorCode } from "./envelope.ts";
import { contentEtag, ifNoneMatchMatches, notModifiedHeaders } from "./etag.ts";
import { negotiate, toCsv, toNdjson } from "./formats.ts";
import { apiHeaders, preflightHeaders } from "./headers.ts";
import { parseAllowlist } from "./keys.ts";
import { record } from "./quota.ts";
import type { Registry } from "./scopes.ts";
import type { D1, KV } from "./types.ts";

/** Throw from a route to answer with a standard error. */
export class ApiError extends Error {
  constructor(readonly code: ErrorCode, readonly headers: Record<string, string> = {}) {
    super(code);
  }
}

export interface RouteResult {
  data: unknown;
  meta?: Record<string, unknown>;
  /** Hash of the fields a client cares about. Defaults to `contentEtag(data)`; `false` disables ETags. */
  etag?: string | false;
  cacheControl?: string;
}

export interface RouteContext<E> {
  request: Request;
  env: E;
  url: URL;
  auth: AuthContext;
}

export interface Route<E> {
  scopes: readonly string[];
  allowNdjson?: boolean;
  handle(ctx: RouteContext<E>): Promise<RouteResult>;
}

export interface HandlerOptions<E> {
  registry: Registry;
  routes: Record<string, Route<E>>;
  /** Pick the bindings out of the Worker env. `allowlist` is the comma-separated secret. */
  bindings(env: E): { db: D1; kv?: KV | null; allowlist?: string | null };
  limits?: Limits;
  /** Log sink for unexpected errors. Their text never reaches the client. */
  onError?(err: unknown, request: Request): void;
}

const json = (body: unknown, status: number, headers: Record<string, string>): Response =>
  new Response(canonical(body), { status, headers });

export function errorResponse(code: ErrorCode, extra: Record<string, string> = {}): Response {
  return json(errorBody(code), statusFor(code), { ...apiHeaders(), ...errorHeaders(code), ...extra });
}

export function createHandler<E>(opts: HandlerOptions<E>): { fetch(request: Request, env: E): Promise<Response> } {
  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: preflightHeaders() });
      const route = Object.hasOwn(opts.routes, url.pathname) ? opts.routes[url.pathname] : undefined;
      if (!route || (request.method !== "GET" && request.method !== "HEAD")) return errorResponse("not_found");

      try {
        const b = opts.bindings(env);
        const gate = new Gate(
          new Authenticator({ db: b.db, kv: b.kv, registry: opts.registry, allowlist: parseAllowlist(b.allowlist) }),
          opts.limits,
        );
        const g = await gate.check(route.scopes, {
          authorization: request.headers.get("authorization"),
          xApiKey: request.headers.get("x-api-key"),
          clientIp: request.headers.get("cf-connecting-ip"),
        });
        if (!g.ok) return errorResponse(g.code!, g.headers);

        const format = negotiate(url.searchParams.get("format"), request.headers.get("accept"), route.allowNdjson ?? false);
        if (!format) return errorResponse("bad_request", g.headers);

        const result = await route.handle({ request, env, url, auth: g.context! });
        const etag = result.etag === false ? null : (result.etag ?? (await contentEtag(result.data)));
        const cache = result.cacheControl ?? "no-store";
        if (etag && ifNoneMatchMatches(request.headers.get("if-none-match"), etag)) {
          return new Response(null, { status: 304, headers: { ...preflightHeaders(), ...g.headers, ...notModifiedHeaders(etag) } });
        }
        const rows = Array.isArray(result.data) ? (result.data as Record<string, unknown>[]) : null;
        let body: string;
        let type = "application/json; charset=utf-8";
        if (format === "csv" && rows) {
          body = toCsv(Object.keys(rows[0] ?? {}), rows);
          type = "text/csv; charset=utf-8";
        } else if (format === "ndjson" && rows) {
          body = toNdjson(rows);
          type = "application/x-ndjson; charset=utf-8";
        } else if (format !== "json") {
          return errorResponse("bad_request", g.headers);
        } else {
          body = canonical({ data: result.data, meta: result.meta ?? {} });
        }
        if (g.context!.key_id && opts.limits?.monthlyCap?.[g.context!.plan] != null) await record(b.db, g.context!.key_id);
        const headers = { ...apiHeaders(cache, type), ...g.headers, ...(etag ? { ETag: etag } : {}) };
        return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
      } catch (e) {
        if (e instanceof ApiError) return errorResponse(e.code, e.headers);
        opts.onError?.(e, request);
        return errorResponse("internal");
      }
    },
  };
}
