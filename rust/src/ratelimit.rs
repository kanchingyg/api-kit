//! Fixed-window rate limit on D1 (SPEC section 4).

use crate::store::{int, Db};
use serde_json::json;
use std::collections::BTreeMap;

pub const WINDOW_SECONDS: u64 = 60;

pub const HIT_SQL: &str = "INSERT INTO rate_limit_counters (bucket_key, window_start, count) VALUES (?, ?, 1) \
ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1 RETURNING count";
pub const PEEK_SQL: &str = "SELECT count FROM rate_limit_counters WHERE bucket_key = ?";
/// D1 has no DELETE ... LIMIT, so chunk through a subselect.
pub const SWEEP_SQL: &str = "DELETE FROM rate_limit_counters WHERE bucket_key IN \
(SELECT bucket_key FROM rate_limit_counters WHERE window_start < ? LIMIT ?)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    /// Availability wins (paid reads).
    Open,
    /// Signup, login, bad-key buckets.
    Closed,
}

/// `(window_start, retry_after)`.
pub fn window(now: f64, window_s: u64) -> (u64, u64) {
    let ts = now.floor() as u64;
    let start = ts - ts % window_s;
    (start, (start + window_s).saturating_sub(ts).max(1))
}

pub fn bucket_key(bucket: &str, window_start: u64) -> String {
    format!("{bucket}:{window_start}")
}

/// `(allowed, remaining)`.
pub fn decide(count: i64, limit: i64) -> (bool, i64) {
    (count <= limit, (limit - count).max(0))
}

pub fn headers(limit: i64, remaining: i64, retry_after: u64, window_s: u64, allowed: bool) -> BTreeMap<String, String> {
    let mut out = BTreeMap::from([
        ("X-RateLimit-Limit".to_owned(), limit.to_string()),
        ("X-RateLimit-Remaining".to_owned(), remaining.to_string()),
        ("RateLimit-Policy".to_owned(), format!("\"default\";q={limit};w={window_s}")),
        ("RateLimit".to_owned(), format!("\"default\";r={remaining};t={retry_after}")),
    ]);
    if !allowed {
        out.insert("Retry-After".into(), retry_after.to_string());
    }
    out
}

#[derive(Debug, Clone)]
pub struct RateResult {
    pub allowed: bool,
    pub limit: i64,
    pub remaining: i64,
    pub retry_after: u64,
    pub window_s: u64,
    /// The store failed and the fail mode decided.
    pub degraded: bool,
    pub headers: BTreeMap<String, String>,
}

/// Count one hit atomically. Returns `(count including this one, retry_after)`.
pub async fn hit(db: &impl Db, bucket: &str, window_s: u64, now: f64) -> crate::Result<(i64, u64)> {
    let (start, retry_after) = window(now, window_s);
    let row = db.first(HIT_SQL, &[json!(bucket_key(bucket, start)), json!(start)]).await?;
    Ok((if row.is_some() { int(&row, "count") } else { 1 }, retry_after))
}

/// Current count without counting a hit.
pub async fn peek(db: &impl Db, bucket: &str, window_s: u64, now: f64) -> crate::Result<(i64, u64)> {
    let (start, retry_after) = window(now, window_s);
    let row = db.first(PEEK_SQL, &[json!(bucket_key(bucket, start))]).await?;
    Ok((int(&row, "count"), retry_after))
}

pub async fn check(db: &impl Db, bucket: &str, limit: i64, window_s: u64, now: f64, fail_mode: FailMode) -> RateResult {
    let (allowed, remaining, retry_after, degraded) = match hit(db, bucket, window_s, now).await {
        Ok((count, retry_after)) => {
            let (a, r) = decide(count, limit);
            (a, r, retry_after, false)
        }
        Err(_) => {
            let open = fail_mode == FailMode::Open;
            (open, if open { limit } else { 0 }, window(now, window_s).1, true)
        }
    };
    RateResult { allowed, limit, remaining, retry_after, window_s, degraded, headers: headers(limit, remaining, retry_after, window_s, allowed) }
}

/// Delete windows older than `keep_s` in bounded chunks. Returns rows deleted.
pub async fn sweep(db: &impl Db, now: f64, keep_s: u64, chunk: u64, max_chunks: u32) -> crate::Result<u64> {
    let cutoff = now.floor() as i64 - keep_s as i64;
    let mut total = 0;
    for _ in 0..max_chunks {
        let n = db.run(SWEEP_SQL, &[json!(cutoff), json!(chunk)]).await?;
        total += n;
        if n < chunk {
            break;
        }
    }
    Ok(total)
}
