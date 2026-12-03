//! Monthly quota per account (SPEC section 5).

use crate::clock::{civil_from_days, day_string, days_from_civil, iso_from_unix};
use crate::store::{int, Db, Kv};
use serde_json::json;
use std::collections::BTreeMap;

pub const CACHE_TTL_SECONDS: u64 = 60;

pub const CUSTOMER_USAGE_SQL: &str = "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily \
WHERE key_id IN (SELECT id FROM api_keys WHERE customer_id = ?) AND day >= ? AND day < ?";
pub const KEY_USAGE_SQL: &str =
    "SELECT COALESCE(SUM(request_count), 0) AS n FROM usage_daily WHERE key_id = ? AND day >= ? AND day < ?";
/// Metering: one row per key and UTC day. Only responses with a body count.
pub const RECORD_USAGE_SQL: &str = "INSERT INTO usage_daily (key_id, day, request_count) VALUES (?, ?, 1) \
ON CONFLICT(key_id, day) DO UPDATE SET request_count = request_count + 1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonthWindow {
    pub first_day: String,
    pub next_first_day: String,
    pub reset_iso: String,
}

/// The UTC calendar month containing Unix time `now`.
pub fn month_window(now: i64) -> MonthWindow {
    let (y, m, _) = civil_from_days(now.div_euclid(86400));
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    let first = days_from_civil(y, m, 1) * 86400;
    let next = days_from_civil(ny, nm, 1) * 86400;
    MonthWindow { first_day: day_string(first), next_first_day: day_string(next), reset_iso: iso_from_unix(next) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaStatus {
    pub limit: i64,
    pub used: i64,
    pub reset_iso: String,
    pub plan: String,
    /// `account` or `key`.
    pub scope: String,
}

impl QuotaStatus {
    pub fn exceeded(&self) -> bool {
        self.used >= self.limit
    }

    pub fn headers(&self) -> BTreeMap<String, String> {
        let remaining = if self.exceeded() { 0 } else { (self.limit - self.used - 1).max(0) };
        BTreeMap::from([
            ("X-Quota-Limit".to_owned(), self.limit.to_string()),
            ("X-Quota-Remaining".to_owned(), remaining.to_string()),
            ("X-Quota-Reset".to_owned(), self.reset_iso.clone()),
            ("X-Quota-Scope".to_owned(), self.scope.clone()),
        ])
    }

    pub fn message(&self) -> String {
        let (en, es) = if self.scope == "key" { ("key", "de la clave") } else { ("account", "de la cuenta") };
        let Self { used, limit, plan, reset_iso, .. } = self;
        format!(
            "Monthly {en} quota exceeded: {used} of {limit} requests used this UTC month on plan '{plan}'. Resets {reset_iso}. \
| Cuota mensual {es} excedida: {used} de {limit} solicitudes usadas este mes (UTC) en el plan '{plan}'. Se reinicia {reset_iso}."
        )
    }
}

/// Usage so far this month, or `None` when it cannot be read (fails open).
/// The sum is cached in KV for 60 s, so a cap can overshoot by a minute of traffic.
pub async fn check(
    db: &impl Db,
    kv: &impl Kv,
    key_id: &str,
    customer_id: Option<&str>,
    limit: i64,
    plan: &str,
    now: i64,
) -> Option<QuotaStatus> {
    let w = month_window(now);
    let scope = if customer_id.is_some() { "account" } else { "key" };
    let cache_key = format!("quota:month:{scope}:{}:{}", customer_id.unwrap_or(key_id), w.first_day);
    let mut used = kv.get(&cache_key).await.ok().flatten().and_then(|s| s.parse::<i64>().ok());
    if used.is_none() {
        let row = match customer_id {
            Some(c) => db.first(CUSTOMER_USAGE_SQL, &[json!(c), json!(w.first_day), json!(w.next_first_day)]).await,
            None => db.first(KEY_USAGE_SQL, &[json!(key_id), json!(w.first_day), json!(w.next_first_day)]).await,
        }
        .ok()?;
        let n = int(&row, "n");
        let _ = kv.put(&cache_key, &n.to_string(), Some(CACHE_TTL_SECONDS)).await;
        used = Some(n);
    }
    Some(QuotaStatus { limit, used: used?, reset_iso: w.reset_iso, plan: plan.to_owned(), scope: scope.to_owned() })
}

/// Count one metered response (best effort).
pub async fn record(db: &impl Db, key_id: &str, now: i64) {
    let _ = db.run(RECORD_USAGE_SQL, &[json!(key_id), json!(day_string(now))]).await;
}
