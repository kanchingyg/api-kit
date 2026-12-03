# api-kit

The networking and security protocols every value API shares: a number with a source and a date, such as FX rates, prices or indexes.
Extracted from [fxapy](https://github.com/kanchingyg/fxapy), with its audit findings fixed by design.

One protocol, three libraries. Python, TypeScript and Rust implement [SPEC.md](SPEC.md), and each one passes the same [`vectors/vectors.json`](vectors/vectors.json) byte for byte.

| Library | Path | Package | Runtime |
|---|---|---|---|
| Python | [`python/`](python) | `api_kit` | Python 3.12+, zero runtime dependencies, optional FastAPI adapter |
| TypeScript | [`ts/`](ts) | `@kanchingyg/api-kit` | Web APIs only: Workers, Bun, Deno, Node 20+ |
| Rust | [`rust/`](rust) | `api-kit` | Pure core, optional `worker` feature for Cloudflare Workers |

## What is in it

Same module names in every language.

| Module | What it does |
|---|---|
| `keys` | Generate `<prefix>_<32 hex>` keys, store only `sha256`, 8-hex display prefix, constant-time compare, per-key allowlist buckets |
| `scopes` | Registry with defaults and allowed scopes, `normalize`, `granted`, `has_all` |
| `auth` | The request pipeline: negative cache, bad-key bucket before the DB, positive KV cache, D1 lookup, allowlist, then scopes, rate limit and quota (`Authenticator`, `Gate`) |
| `ratelimit` | Fixed window on D1 with one atomic `UPSERT ... RETURNING`, explicit `open` or `closed` failure mode, sweep, IETF `RateLimit` headers |
| `quota` | UTC month window, KV-cached usage sum, quota headers, bilingual message |
| `canonical`, `etag` | RFC 8785 canonical JSON with ECMAScript number formatting, weak ETags, `If-None-Match`, 304 headers |
| `fetch` | Per-attempt timeout, retry schedule `0.25 s, 0.75 s, 1.5 s`, empty body counts as failure |
| `guard` | Plausibility guard with a confirmation escape hatch, monotonic date guard, fingerprints |
| `jobs` | Run every cron job, isolate errors, return per-job results |
| `envelope`, `formats`, `headers` | Success and error bodies with 8 bilingual codes, json/csv/ndjson negotiation, security and CORS headers |
| `botshield` | A speed bump for HTML paths, not security |
| `passwords` | `pbkdf2_sha256$...` hashes (100k rounds, the Workers cap), `needs_rehash`, session token hashes |
| `webhooks` | Outbound [Standard Webhooks](https://www.standardwebhooks.com/) signing and verification, HMAC-SHA256 |

Storage is reached through small interfaces: a KV namespace (`get`, `put` with a TTL, `delete`) and a D1 database (`prepare(sql).bind(...).first() | all() | run()`).
Cloudflare bindings fit as they are, and so do in-memory fakes in tests.
The schema is [`sql/0001_api_kit.sql`](sql/0001_api_kit.sql).

## Install

**Python**

```sh
uv add "api-kit @ git+https://github.com/kanchingyg/api-kit#subdirectory=python"
uv add "api-kit[fastapi] @ git+https://github.com/kanchingyg/api-kit#subdirectory=python"   # with the FastAPI adapter
```

**TypeScript.** Bun cannot install this one straight from GitHub.
`bun add github:kanchingyg/api-kit` fails: the package lives in `ts/`, there is no `package.json` at the repo root, and Bun's GitHub tarball download also gets a 400 for a SHA-256 repository (checked with Bun 1.4).
Bun does install a package from a local path, so clone the repo (or add it as a submodule) and add `ts/`:

```sh
git clone https://github.com/kanchingyg/api-kit vendor/api-kit
bun add ./vendor/api-kit/ts
```

The package ships TypeScript source (`exports` point at `src/*.ts`), which Bun, Deno and Wrangler bundle directly.
You can also copy `ts/src/` into your project; it has no dependencies.

**Rust**

```toml
[dependencies]
api-kit = { git = "https://github.com/kanchingyg/api-kit" }
# on Workers:
# api-kit = { git = "https://github.com/kanchingyg/api-kit", features = ["worker"] }
```

This repository uses Git SHA-256 objects, which Cargo's built-in git library does not read.
Tell Cargo to use the `git` CLI, in `.cargo/config.toml` or `~/.cargo/config.toml`:

```toml
[net]
git-fetch-with-cli = true
```

## A minimal Worker

Each example guards `GET /v1/rates` behind the `rates:read` scope, and sets the plan limits (60 requests a minute for `starter`, a 10,000 request monthly cap).
Bind a D1 database as `DB` (run `sql/0001_api_kit.sql` once), a KV namespace as `KV`, and an optional `API_KEYS` secret holding comma-separated first-party keys.

**TypeScript**

```ts
import { createHandler, Registry } from "@kanchingyg/api-kit";

interface Env { DB: D1Database; KV: KVNamespace; API_KEYS?: string }

export default createHandler<Env>({
  registry: new Registry(["rates:read"], ["rates:read"]),
  bindings: (env) => ({ db: env.DB, kv: env.KV, allowlist: env.API_KEYS }),
  limits: { ratePerMinute: { starter: 60 }, monthlyCap: { starter: 10_000 } },
  routes: {
    "/v1/rates": {
      scopes: ["rates:read"],
      handle: async () => ({ data: { USD: 7012.35 }, meta: { source: "bcp", as_of: "2026-12-03", stale: false } }),
    },
  },
});
```

The handler sends the envelope, security and CORS headers, `ETag` and `304`, rate limit and quota headers, `?format=csv`, and turns any thrown error into `500 internal` without leaking its text.

**Python** (FastAPI on Python Workers)

```python
from fastapi import Depends, FastAPI
from workers import WorkerEntrypoint
import asgi

from api_kit import keys
from api_kit.auth import Authenticator, Gate, Limits
from api_kit.fastapi import install, require
from api_kit.scopes import Registry

REGISTRY = Registry(["rates:read"], ["rates:read"])
LIMITS = Limits(rate_per_minute={"starter": 60}, monthly_cap={"starter": 10_000})

def gate_for(request):
    env = request.scope["env"]
    auth = Authenticator(db=env.DB, kv=env.KV, registry=REGISTRY, allowlist=keys.parse_allowlist(env.API_KEYS))
    return Gate(auth, LIMITS)

app = FastAPI()
install(app)  # renders ApiError as the standard envelope

@app.get("/v1/rates")
async def rates(ctx=Depends(require(gate_for, "rates:read"))):
    return {"data": {"USD": 7012.35}, "meta": {"source": "bcp", "stale": False}}

class Default(WorkerEntrypoint):
    async def fetch(self, request):
        return await asgi.fetch(app, request.js_object, self.env)
```

The core never imports FastAPI. Without the adapter, call `Gate.check(required_scopes, authorization=..., x_api_key=..., client_ip=...)` and map the `GateResult` yourself.

**Rust** (`worker` crate)

```rust
use api_kit::auth::{AuthOptions, Authenticator, Gate, Limits};
use api_kit::{envelope, headers, keys, scopes::Registry, worker_adapter};
use worker::*;

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let registry = Registry::new(&["rates:read"], &["rates:read"]).unwrap();
    let allowlist = env.secret("API_KEYS").ok().map(|s| s.to_string());
    let opts = AuthOptions { allowlist: keys::parse_allowlist(allowlist.as_deref()), ..Default::default() };
    let limits = Limits {
        rate_per_minute: [("starter".to_owned(), 60)].into(),
        monthly_cap: [("starter".to_owned(), 10_000)].into(),
        ..Default::default()
    };
    let gate = Gate::new(Authenticator::new(env.d1("DB")?, env.kv("KV")?, registry, opts), limits);

    let g = worker_adapter::check_request(&gate, &req, &["rates:read"]).await;
    let mut h = headers::json_headers();
    h.extend(g.headers.clone());
    if let Some(code) = g.code {
        return worker_adapter::json_response(code.status(), &h, &envelope::error_body(code, None));
    }
    let body = envelope::success_body(serde_json::json!({ "USD": 7012.35 }), serde_json::json!({ "source": "bcp" }));
    worker_adapter::json_response(200, &h, &body)
}
```

The Rust core is plain `async fn`s over the `Kv` and `Db` traits, so it runs natively in tests with any executor.

## Tests

```sh
./scripts/test-all.sh     # or: just test
```

Each language has a vectors test plus auth pipeline tests against an in-memory KV and a SQLite-backed fake D1 that runs `sql/0001_api_kit.sql`.
To change a shared case, edit `vectors/generate.mjs` and run `bun vectors/generate.mjs`. Never edit `vectors.json` by hand.
JavaScript is the reference for canonical JSON number formatting.

## Post-quantum note

The kit uses symmetric primitives only: SHA-256, HMAC-SHA256 and PBKDF2-HMAC-SHA256.
Grover's algorithm only halves their strength, so 128-bit random keys behind SHA-256 stay safe.
There is no RSA, ECDSA, ECDH or Ed25519 anywhere in it.
Transport security is not the kit's job: Cloudflare terminates TLS, including the post-quantum hybrid key exchange `X25519MLKEM768`.
On 2026-12-03 Cloudflare announced that it will be fully post-quantum in 2027.

## Built with friends

Planned integrations from the same owner's MIT repositories. None of these are implemented here yet, except webhook signing.

- **veriflare**: verify inbound webhooks.
- **Outbound webhook signing**: Standard Webhooks with HMAC-SHA256 (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>` over `id.timestamp.body`, secret `whsec_<base64>`, 5 minute tolerance). Implemented as the `webhooks` module in all three languages.
- **flaredump**: capture failed requests for later inspection.
- **sql-hotroll**: schema evolution for D1, building on `sql/0001_api_kit.sql`.
- **repomcp**: turn an OpenAPI description into an MCP server.
- **agent-cassette**: record and replay upstream fetches in tests.

## License

MIT, see [LICENSE](LICENSE).
