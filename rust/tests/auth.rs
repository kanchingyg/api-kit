mod common;

use api_kit::auth::{cache_ttl, AuthOptions, Authenticator, Gate, Limits, NEGATIVE_PREFIX, POSITIVE_PREFIX};
use api_kit::envelope::ErrorCode;
use api_kit::ratelimit::{self, FailMode};
use api_kit::scopes::Registry;
use api_kit::{keys, quota, Db, NoKv};
use common::{MemoryKv, SqliteDb};
use futures_executor::block_on;
use serde_json::json;
use std::rc::Rc;

const IP: Option<&str> = Some("203.0.113.9");
const NOW: f64 = 1_796_299_230.0; // 2026-12-03T12:00:30Z, mid-window

fn reg() -> Registry {
    Registry::new(&["rates:official:read"], &["rates:official:read", "rates:market:read"]).unwrap()
}

fn opts() -> AuthOptions {
    AuthOptions { now: Rc::new(|| NOW), ..Default::default() }
}

fn seed_customer(db: &SqliteDb, status: &str) {
    db.exec(&format!("INSERT INTO customers (id, email, status, created_at) VALUES ('c1','a@b.c','{status}','x')"));
}

#[test]
fn missing_key_is_401_without_touching_d1() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), opts());
    let r = block_on(a.authenticate(None, None, IP));
    assert_eq!(r.code, Some(ErrorCode::Unauthorized));
    assert!(db.statements.borrow().is_empty());
}

#[test]
fn valid_key_then_positive_cache() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), opts());
    let (raw, id) = block_on(a.create_key("fx_live", None, None, "starter", Some(&["rates:market:read".to_owned()]))).unwrap();
    let r = block_on(a.authenticate(None, Some(&raw), IP));
    let ctx = r.context.unwrap();
    assert_eq!((ctx.key_id.as_deref(), ctx.scopes.clone(), ctx.rate_bucket.clone()), (Some(id.as_str()), vec!["rates:market:read".to_owned()], format!("apikey:{id}")));
    assert_eq!(kv.ttls.borrow()[&format!("{POSITIVE_PREFIX}{}", keys::hash_key(&raw))], Some(120));
    db.statements.borrow_mut().clear();
    let r2 = block_on(a.authenticate(Some(&format!("Bearer {raw}")), None, IP));
    assert_eq!(r2.context.unwrap(), ctx);
    assert_eq!(db.queries_matching("FROM api_keys k"), 0);
}

#[test]
fn cache_ttl_parsing_and_disabling() {
    let got: Vec<u64> = [None, Some(""), Some("abc"), Some("0"), Some("-5"), Some("30"), Some("300")].into_iter().map(cache_ttl).collect();
    assert_eq!(got, [120, 120, 120, 0, 0, 60, 300]);
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), AuthOptions { cache_ttl_s: 0, ..opts() });
    let (raw, _) = block_on(a.create_key("fx_live", None, None, "starter", None)).unwrap();
    block_on(a.authenticate(None, Some(&raw), IP));
    assert!(kv.data.borrow().is_empty());
}

#[test]
fn null_scopes_get_defaults() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    db.exec(&format!("INSERT INTO api_keys (id, prefix, key_hash, created_at, scopes) VALUES ('old','p','{}','x',NULL)", keys::hash_key("legacy")));
    let a = Authenticator::new(&db, &kv, reg(), opts());
    let r = block_on(a.authenticate(None, Some("legacy"), IP));
    assert_eq!(r.context.unwrap().scopes, ["rates:official:read"]);
}

#[test]
fn revoked_keys_and_suspended_customers_are_refused() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    seed_customer(&db, "active");
    let a = Authenticator::new(&db, &kv, reg(), AuthOptions { cache_ttl_s: 0, ..opts() });
    let (raw, id) = block_on(a.create_key("fx_live", Some("c1"), None, "starter", None)).unwrap();
    assert!(block_on(a.authenticate(None, Some(&raw), IP)).context.is_some());
    db.exec("UPDATE customers SET status='suspended'");
    assert_eq!(block_on(a.authenticate(None, Some(&raw), Some("1.1.1.1"))).code, Some(ErrorCode::Unauthorized));
    db.exec("UPDATE customers SET status='active'");
    kv.data.borrow_mut().clear();
    assert!(block_on(a.authenticate(None, Some(&raw), IP)).context.is_some());
    block_on(a.revoke(&id)).unwrap();
    assert_eq!(block_on(a.authenticate(None, Some(&raw), Some("2.2.2.2"))).code, Some(ErrorCode::Unauthorized));
}

#[test]
fn revoke_and_invalidate_customer_delete_the_positive_cache() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    seed_customer(&db, "active");
    let a = Authenticator::new(&db, &kv, reg(), opts());
    let (r1, id1) = block_on(a.create_key("fx_live", Some("c1"), None, "starter", None)).unwrap();
    let (r2, _) = block_on(a.create_key("fx_live", Some("c1"), None, "starter", None)).unwrap();
    for r in [&r1, &r2] {
        block_on(a.authenticate(None, Some(r), IP));
    }
    let h1 = format!("{POSITIVE_PREFIX}{}", keys::hash_key(&r1));
    assert!(kv.data.borrow().contains_key(&h1));
    block_on(a.revoke(&id1)).unwrap();
    assert!(!kv.data.borrow().contains_key(&h1));
    block_on(a.invalidate_customer("c1"));
    assert!(!kv.data.borrow().keys().any(|k| k.starts_with(POSITIVE_PREFIX)));
}

#[test]
fn allowlist_keys_have_their_own_bucket_and_all_scopes() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), AuthOptions { allowlist: vec!["fp-1".into(), "fp-2".into()], ..opts() });
    let ctx = block_on(a.authenticate(None, Some("fp-2"), IP)).context.unwrap();
    assert_eq!((ctx.source.as_str(), ctx.scopes.clone(), ctx.rate_bucket.clone()), ("allowlist", reg().allowed, keys::allowlist_bucket("fp-2")));
    assert_ne!(block_on(a.authenticate(None, Some("fp-1"), IP)).context.unwrap().rate_bucket, ctx.rate_bucket);
}

#[test]
fn wrong_key_writes_the_negative_cache_and_skips_d1_next_time() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), opts());
    assert_eq!(block_on(a.authenticate(None, Some("nope"), IP)).code, Some(ErrorCode::Unauthorized));
    assert_eq!(kv.ttls.borrow()[&format!("{NEGATIVE_PREFIX}{}", keys::hash_key("nope"))], Some(60));
    db.statements.borrow_mut().clear();
    assert_eq!(block_on(a.authenticate(None, Some("nope"), IP)).code, Some(ErrorCode::Unauthorized));
    assert_eq!(db.queries_matching("FROM api_keys k"), 0);
}

#[test]
fn bad_key_bucket_blocks_before_d1_even_for_valid_keys_per_ip() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), AuthOptions { bad_key_limit: 3, ..opts() });
    let (raw, _) = block_on(a.create_key("fx_live", None, None, "starter", None)).unwrap();
    let codes: Vec<_> = (0..5).map(|i| block_on(a.authenticate(None, Some(&format!("bad{i}")), IP)).code.unwrap()).collect();
    use ErrorCode::{RateLimited as R, Unauthorized as U};
    assert_eq!(codes, [U, U, U, R, R]);
    db.statements.borrow_mut().clear();
    let r = block_on(a.authenticate(None, Some("bad-new"), IP));
    assert_eq!((r.code, r.retry_after), (Some(R), Some(30)));
    assert_eq!(db.queries_matching("api_keys"), 0);
    assert_eq!(block_on(a.authenticate(None, Some(&raw), IP)).code, Some(R));
    assert!(block_on(a.authenticate(None, Some(&raw), Some("198.51.100.1"))).context.is_some());
}

#[test]
fn negative_cache_hits_still_count() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), AuthOptions { bad_key_limit: 2, ..opts() });
    let codes: Vec<_> = (0..4).map(|_| block_on(a.authenticate(None, Some("same"), IP)).code.unwrap()).collect();
    assert_eq!(codes, [ErrorCode::Unauthorized, ErrorCode::Unauthorized, ErrorCode::RateLimited, ErrorCode::RateLimited]);
}

#[test]
fn bad_key_bucket_fails_closed_when_d1_breaks() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    db.exec("DROP TABLE rate_limit_counters");
    let a = Authenticator::new(&db, &kv, reg(), opts());
    assert_eq!(block_on(a.authenticate(None, Some("x"), IP)).code, Some(ErrorCode::RateLimited));
    let open = Authenticator::new(&db, &kv, reg(), AuthOptions { bad_key_fail_mode: FailMode::Open, ..opts() });
    assert_eq!(block_on(open.authenticate(None, Some("x"), IP)).code, Some(ErrorCode::Unauthorized));
}

#[test]
fn works_without_kv_and_with_a_kv_that_fails() {
    let db = SqliteDb::new();
    let a = Authenticator::new(&db, NoKv, reg(), opts());
    let (raw, _) = block_on(a.create_key("fx_live", None, None, "starter", None)).unwrap();
    assert!(block_on(a.authenticate(None, Some(&raw), IP)).context.is_some());
    assert_eq!(block_on(a.authenticate(None, Some("bad"), IP)).code, Some(ErrorCode::Unauthorized));
    let broken = MemoryKv { broken: true, ..Default::default() };
    let b = Authenticator::new(&db, &broken, reg(), opts());
    assert!(block_on(b.authenticate(None, Some(&raw), Some("9.9.9.9"))).context.is_some());
}

fn gate<'a>(db: &'a SqliteDb, kv: &'a MemoryKv, limits: Limits) -> Gate<&'a SqliteDb, &'a MemoryKv> {
    Gate::new(Authenticator::new(db, kv, reg(), opts()), limits)
}

#[test]
fn gate_scopes_then_rate_limit_per_plan() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let g = gate(&db, &kv, Limits { rate_per_minute: [("pro".to_owned(), 2)].into(), ..Default::default() });
    let (raw, _) = block_on(g.auth.create_key("fx_live", None, None, "pro", None)).unwrap();
    let forbidden = block_on(g.check(&["rates:market:read"], None, Some(&raw), IP));
    assert_eq!((forbidden.code, forbidden.status), (Some(ErrorCode::ForbiddenScope), 403));
    let res: Vec<_> = (0..3).map(|_| block_on(g.check(&[], None, Some(&raw), IP))).collect();
    assert_eq!(res.iter().map(|r| r.status).collect::<Vec<_>>(), [200, 200, 429]);
    assert_eq!(res[0].headers["X-RateLimit-Remaining"], "1");
    assert_eq!((res[2].code, res[2].headers["Retry-After"].as_str()), (Some(ErrorCode::RateLimited), "30"));
}

#[test]
fn gate_401_carries_www_authenticate() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let r = block_on(gate(&db, &kv, Limits::default()).check(&[], None, None, IP));
    assert_eq!((r.status, r.headers["WWW-Authenticate"].as_str()), (401, "Bearer"));
}

#[test]
fn gate_rate_limit_fail_modes() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let open = Authenticator::new(&db, &kv, reg(), AuthOptions { bad_key_fail_mode: FailMode::Open, ..opts() });
    let (raw, _) = block_on(open.create_key("fx_live", None, None, "starter", None)).unwrap();
    db.exec("DROP TABLE rate_limit_counters");
    let g = Gate::new(open, Limits::default());
    assert!(block_on(g.check(&[], None, Some(&raw), IP)).ok());
    let g = Gate::new(Authenticator::new(&db, &kv, reg(), AuthOptions { bad_key_fail_mode: FailMode::Open, ..opts() }), Limits { rate_fail_mode: FailMode::Closed, ..Default::default() });
    assert_eq!(block_on(g.check(&[], None, Some(&raw), IP)).code, Some(ErrorCode::RateLimited));
}

#[test]
fn gate_monthly_quota_counts_the_month_per_account() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    seed_customer(&db, "active");
    let g = gate(&db, &kv, Limits { monthly_cap: [("starter".to_owned(), 3)].into(), ..Default::default() });
    let (raw, id) = block_on(g.auth.create_key("fx_live", Some("c1"), None, "starter", None)).unwrap();
    db.exec(&format!("INSERT INTO usage_daily VALUES ('{id}','2026-12-01',2)"));
    db.exec(&format!("INSERT INTO usage_daily VALUES ('{id}','2026-11-30',999)"));
    let ok = block_on(g.check(&[], None, Some(&raw), IP));
    assert!(ok.ok());
    assert_eq!((ok.headers["X-Quota-Remaining"].as_str(), ok.headers["X-Quota-Scope"].as_str(), ok.headers["X-Quota-Reset"].as_str()), ("0", "account", "2027-01-01T00:00:00Z"));
    kv.data.borrow_mut().clear();
    db.exec("UPDATE usage_daily SET request_count = 3 WHERE day = '2026-12-01'");
    let over = block_on(g.check(&[], None, Some(&raw), IP));
    assert_eq!((over.code, over.status, over.headers["X-Quota-Remaining"].as_str()), (Some(ErrorCode::QuotaExceeded), 429, "0"));
}

#[test]
fn quota_key_scope_cache_record_and_fail_open() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let now = 1_796_256_000; // 2026-12-03T00:00:00Z
    block_on(quota::record(&db, "k1", now));
    block_on(quota::record(&db, "k1", now));
    let q = block_on(quota::check(&db, &kv, "k1", None, 10, "starter", now)).unwrap();
    assert_eq!((q.used, q.scope.as_str(), kv.ttls.borrow()["quota:month:key:k1:2026-12-01"]), (2, "key", Some(60)));
    block_on(quota::record(&db, "k1", now));
    assert_eq!(block_on(quota::check(&db, &kv, "k1", None, 10, "starter", now)).unwrap().used, 2); // cached
    assert!(q.message().contains(" | "));
    db.exec("DROP TABLE usage_daily");
    kv.data.borrow_mut().clear();
    assert!(block_on(quota::check(&db, &kv, "k1", None, 10, "starter", now)).is_none());
}

#[test]
fn ratelimit_check_and_sweep() {
    let db = SqliteDb::new();
    let mut last = None;
    for _ in 0..3 {
        last = Some(block_on(ratelimit::check(&db, "b", 2, 60, NOW, FailMode::Open)));
    }
    let r = last.unwrap();
    assert_eq!((r.allowed, r.remaining, r.headers["Retry-After"].as_str()), (false, 0, "30"));
    block_on(ratelimit::check(&db, "old", 2, 60, NOW - 7200.0, FailMode::Open));
    assert_eq!(block_on(ratelimit::sweep(&db, NOW, 3600, 1, 20)).unwrap(), 1);
    assert_eq!(db.count("SELECT COUNT(*) FROM rate_limit_counters"), 1);
}

#[test]
fn cached_context_is_plain_json_shared_with_the_other_languages() {
    let (db, kv) = (SqliteDb::new(), MemoryKv::default());
    let a = Authenticator::new(&db, &kv, reg(), opts());
    let (raw, _) = block_on(a.create_key("fx_live", None, None, "starter", None)).unwrap();
    block_on(a.authenticate(None, Some(&raw), IP));
    let cached = kv.data.borrow()[&format!("{POSITIVE_PREFIX}{}", keys::hash_key(&raw))].clone();
    let v: serde_json::Value = serde_json::from_str(&cached).unwrap();
    let mut names: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(names, ["customer_id", "key_id", "name", "plan", "rate_bucket", "scopes", "source"]);
    let _ = block_on(db.first("SELECT 1 AS x", &[json!(1)]));
}
