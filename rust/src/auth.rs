//! The request pipeline (SPEC section 3): key -> caches -> D1 -> allowlist, then scopes, rate limit, quota.

use crate::clock::{iso_from_unix, now_s};
use crate::envelope::{error_headers, ErrorCode};
use crate::scopes::{has_all, Registry};
use crate::store::{text, Db, Kv, Result};
use crate::{keys, quota, ratelimit};
use ratelimit::FailMode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

pub const POSITIVE_PREFIX: &str = "auth:v1:";
pub const NEGATIVE_PREFIX: &str = "auth:neg:v1:";
pub const NEGATIVE_TTL_S: u64 = 60;
pub const KV_MIN_TTL_S: u64 = 60;
pub const DEFAULT_CACHE_TTL_S: u64 = 120;
pub const BAD_KEY_LIMIT: i64 = 30;

pub const KEY_SELECT_SQL: &str = "SELECT k.id, k.customer_id, k.name, k.plan, k.scopes FROM api_keys k \
LEFT JOIN customers c ON c.id = k.customer_id \
WHERE k.key_hash = ? AND k.status = 'active' AND k.revoked_at IS NULL \
AND (k.customer_id IS NULL OR c.status = 'active')";
const TOUCH_SQL: &str = "UPDATE api_keys SET last_used_at = ? WHERE id = ?";
const INSERT_KEY_SQL: &str = "INSERT INTO api_keys (id, customer_id, prefix, key_hash, name, plan, scopes, status, created_at) \
VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)";

/// What the pipeline knows about the caller. The JSON form is what the positive cache stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    /// `d1` or `allowlist`.
    pub source: String,
    pub key_id: Option<String>,
    pub customer_id: Option<String>,
    pub plan: String,
    pub name: Option<String>,
    pub scopes: Vec<String>,
    pub rate_bucket: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuthResult {
    pub context: Option<AuthContext>,
    /// `Unauthorized` or `RateLimited` when there is no context.
    pub code: Option<ErrorCode>,
    pub retry_after: Option<u64>,
}

impl AuthResult {
    fn deny(code: ErrorCode, retry_after: Option<u64>) -> Self {
        Self { context: None, code: Some(code), retry_after }
    }
}

/// Parse a TTL setting: unset -> default, 0 -> disabled, otherwise at least KV's 60 s minimum.
pub fn cache_ttl(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()).map(str::parse::<i64>) {
        None | Some(Err(_)) => DEFAULT_CACHE_TTL_S,
        Some(Ok(t)) if t <= 0 => 0,
        Some(Ok(t)) => (t as u64).max(KV_MIN_TTL_S),
    }
}

pub struct AuthOptions {
    /// First-party keys; each gets its own rate-limit bucket and every allowed scope.
    pub allowlist: Vec<String>,
    pub cache_ttl_s: u64,
    pub bad_key_limit: i64,
    pub window_s: u64,
    pub bad_key_fail_mode: FailMode,
    /// Unix seconds.
    pub now: Rc<dyn Fn() -> f64>,
}

impl Default for AuthOptions {
    fn default() -> Self {
        Self {
            allowlist: vec![],
            cache_ttl_s: DEFAULT_CACHE_TTL_S,
            bad_key_limit: BAD_KEY_LIMIT,
            window_s: ratelimit::WINDOW_SECONDS,
            bad_key_fail_mode: FailMode::Closed,
            now: Rc::new(now_s),
        }
    }
}

pub struct Authenticator<D: Db, K: Kv> {
    pub db: D,
    pub kv: K,
    pub registry: Registry,
    pub opts: AuthOptions,
}

impl<D: Db, K: Kv> Authenticator<D, K> {
    pub fn new(db: D, kv: K, registry: Registry, mut opts: AuthOptions) -> Self {
        opts.cache_ttl_s = cache_ttl(Some(&opts.cache_ttl_s.to_string()));
        opts.allowlist.retain(|k| !k.is_empty());
        Self { db, kv, registry, opts }
    }

    pub fn now(&self) -> f64 {
        (self.opts.now)()
    }

    /// Count a bad key against the client IP. 401 until the limit, then 429.
    async fn count_bad(&self, bucket: &str, now: f64) -> AuthResult {
        let o = &self.opts;
        let r = ratelimit::check(&self.db, bucket, o.bad_key_limit, o.window_s, now, o.bad_key_fail_mode).await;
        if r.allowed {
            AuthResult::deny(ErrorCode::Unauthorized, None)
        } else {
            AuthResult::deny(ErrorCode::RateLimited, Some(r.retry_after))
        }
    }

    pub async fn authenticate(&self, authorization: Option<&str>, x_api_key: Option<&str>, client_ip: Option<&str>) -> AuthResult {
        let Some(raw) = keys::extract(authorization, x_api_key) else { return AuthResult::deny(ErrorCode::Unauthorized, None) };
        let o = &self.opts;
        let now = self.now();
        let key_hash = keys::hash_key(&raw);
        let bad_bucket = format!("badkey:{}", client_ip.filter(|s| !s.is_empty()).unwrap_or("unknown"));

        // The cache is best effort and never blocks a request.
        if self.kv.get(&format!("{NEGATIVE_PREFIX}{key_hash}")).await.ok().flatten().is_some() {
            return self.count_bad(&bad_bucket, now).await;
        }

        // Over the bad-key limit already: stop before touching the key tables.
        match ratelimit::peek(&self.db, &bad_bucket, o.window_s, now).await {
            Ok((count, retry_after)) if count > o.bad_key_limit => return AuthResult::deny(ErrorCode::RateLimited, Some(retry_after)),
            Err(_) if o.bad_key_fail_mode == FailMode::Closed => {
                return AuthResult::deny(ErrorCode::RateLimited, Some(ratelimit::window(now, o.window_s).1));
            }
            _ => {}
        }

        if o.cache_ttl_s > 0 {
            if let Some(cached) = self.kv.get(&format!("{POSITIVE_PREFIX}{key_hash}")).await.ok().flatten() {
                if let Ok(ctx) = serde_json::from_str::<AuthContext>(&cached) {
                    return AuthResult { context: Some(ctx), ..Default::default() };
                }
            }
        }

        match self.db.first(KEY_SELECT_SQL, &[json!(key_hash)]).await {
            Ok(Some(row)) => {
                let id = text(&row, "id").unwrap_or_default();
                let ctx = AuthContext {
                    source: "d1".into(),
                    key_id: Some(id.clone()),
                    customer_id: text(&row, "customer_id"),
                    plan: text(&row, "plan").filter(|p| !p.is_empty()).unwrap_or_else(|| "starter".into()),
                    name: text(&row, "name"),
                    scopes: self.registry.granted(text(&row, "scopes").as_deref()),
                    rate_bucket: format!("apikey:{id}"),
                };
                if o.cache_ttl_s > 0 {
                    let json = serde_json::to_string(&ctx).unwrap_or_default();
                    let _ = self.kv.put(&format!("{POSITIVE_PREFIX}{key_hash}"), &json, Some(o.cache_ttl_s)).await;
                }
                // Accurate to within the cache TTL.
                let _ = self.db.run(TOUCH_SQL, &[json!(iso_from_unix(now as i64)), json!(id)]).await;
                return AuthResult { context: Some(ctx), ..Default::default() };
            }
            Ok(None) => {}
            // A failing lookup denies the request.
            Err(_) => return AuthResult::deny(ErrorCode::Unauthorized, None),
        }

        let mut matched: Option<&String> = None;
        for candidate in &o.allowlist {
            if keys::constant_time_eq(&raw, candidate) {
                matched = Some(candidate); // no early exit: compare every entry
            }
        }
        if let Some(m) = matched {
            let ctx = AuthContext {
                source: "allowlist".into(),
                key_id: None,
                customer_id: None,
                plan: "allowlist".into(),
                name: None,
                scopes: self.registry.allowed.clone(),
                rate_bucket: keys::allowlist_bucket(m),
            };
            return AuthResult { context: Some(ctx), ..Default::default() };
        }

        let _ = self.kv.put(&format!("{NEGATIVE_PREFIX}{key_hash}"), "1", Some(NEGATIVE_TTL_S)).await;
        self.count_bad(&bad_bucket, now).await
    }

    /// Drop the cached context of a key (call on revoke or scope change). Never fails.
    pub async fn invalidate(&self, key_id: &str) {
        if let Ok(Some(row)) = self.db.first("SELECT key_hash FROM api_keys WHERE id = ?", &[json!(key_id)]).await {
            if let Some(h) = text(&row, "key_hash") {
                let _ = self.kv.delete(&format!("{POSITIVE_PREFIX}{h}")).await;
            }
        }
    }

    /// Drop cached contexts of every key of a customer (call on suspend).
    pub async fn invalidate_customer(&self, customer_id: &str) {
        if let Ok(rows) = self.db.all("SELECT id FROM api_keys WHERE customer_id = ?", &[json!(customer_id)]).await {
            for r in rows {
                if let Some(id) = text(&r, "id") {
                    self.invalidate(&id).await;
                }
            }
        }
    }

    pub async fn revoke(&self, key_id: &str) -> Result<()> {
        self.db.run("UPDATE api_keys SET revoked_at = ? WHERE id = ?", &[json!(iso_from_unix(self.now() as i64)), json!(key_id)]).await?;
        self.invalidate(key_id).await;
        Ok(())
    }

    /// Insert a key. Returns `(raw key, id)`; the raw key is shown once and never stored.
    pub async fn create_key(
        &self,
        prefix: &str,
        customer_id: Option<&str>,
        name: Option<&str>,
        plan: &str,
        scopes: Option<&[String]>,
    ) -> Result<(String, String)> {
        let raw = keys::generate(prefix);
        let hash = keys::hash_key(&raw);
        let id = hash[..16].to_owned();
        let granted = serde_json::to_string(&self.registry.normalize(scopes)?).unwrap_or_default();
        self.db
            .run(
                INSERT_KEY_SQL,
                &[
                    json!(id),
                    json!(customer_id),
                    json!(keys::display_prefix(&raw, prefix)),
                    json!(hash),
                    json!(name),
                    json!(plan),
                    json!(granted),
                    json!(iso_from_unix(self.now() as i64)),
                ],
            )
            .await?;
        Ok((raw, id))
    }
}

/// Per-plan limits. A plan missing from `monthly_cap` is unlimited.
#[derive(Debug, Clone)]
pub struct Limits {
    pub rate_per_minute: HashMap<String, i64>,
    pub default_rate: i64,
    pub monthly_cap: HashMap<String, i64>,
    pub rate_fail_mode: FailMode,
    pub window_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rate_per_minute: HashMap::new(),
            default_rate: 60,
            monthly_cap: HashMap::new(),
            rate_fail_mode: FailMode::Open,
            window_s: ratelimit::WINDOW_SECONDS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GateResult {
    pub context: Option<AuthContext>,
    pub code: Option<ErrorCode>,
    pub status: u16,
    /// Rate limit and quota headers, plus Retry-After and WWW-Authenticate when they apply.
    pub headers: BTreeMap<String, String>,
}

impl GateResult {
    pub fn ok(&self) -> bool {
        self.code.is_none()
    }

    fn fail(code: ErrorCode, context: Option<AuthContext>, mut headers: BTreeMap<String, String>) -> Self {
        headers.extend(error_headers(code));
        Self { context, code: Some(code), status: code.status(), headers }
    }
}

/// Authenticate, then check scopes, rate limit and monthly quota, in that order.
pub struct Gate<D: Db, K: Kv> {
    pub auth: Authenticator<D, K>,
    pub limits: Limits,
}

impl<D: Db, K: Kv> Gate<D, K> {
    pub fn new(auth: Authenticator<D, K>, limits: Limits) -> Self {
        Self { auth, limits }
    }

    pub async fn check(
        &self,
        required_scopes: &[&str],
        authorization: Option<&str>,
        x_api_key: Option<&str>,
        client_ip: Option<&str>,
    ) -> GateResult {
        let res = self.auth.authenticate(authorization, x_api_key, client_ip).await;
        let Some(ctx) = res.context else {
            let h = res.retry_after.map(|r| BTreeMap::from([("Retry-After".to_owned(), r.to_string())])).unwrap_or_default();
            return GateResult::fail(res.code.unwrap_or(ErrorCode::Unauthorized), None, h);
        };
        if !has_all(&ctx.scopes, required_scopes) {
            return GateResult::fail(ErrorCode::ForbiddenScope, Some(ctx), BTreeMap::new());
        }
        let lim = &self.limits;
        let now = self.auth.now();
        let limit = lim.rate_per_minute.get(&ctx.plan).copied().unwrap_or(lim.default_rate);
        let rate = ratelimit::check(&self.auth.db, &ctx.rate_bucket, limit, lim.window_s, now, lim.rate_fail_mode).await;
        let mut headers = rate.headers.clone();
        if !rate.allowed {
            return GateResult::fail(ErrorCode::RateLimited, Some(ctx), headers);
        }
        if let (Some(cap), Some(key_id)) = (lim.monthly_cap.get(&ctx.plan), ctx.key_id.as_deref()) {
            let q = quota::check(&self.auth.db, &self.auth.kv, key_id, ctx.customer_id.as_deref(), *cap, &ctx.plan, now as i64).await;
            if let Some(q) = q {
                headers.extend(q.headers());
                if q.exceeded() {
                    return GateResult::fail(ErrorCode::QuotaExceeded, Some(ctx), headers);
                }
            }
        }
        GateResult { context: Some(ctx), code: None, status: 200, headers }
    }
}
