//! Cloudflare Workers adapters on the `worker` crate (feature `worker`): KV, D1, Fetch, request glue.

use crate::auth::{Gate, GateResult};
use crate::headers::Headers;
use crate::store::{Db, Error, Kv, Result, Row};
use serde_json::Value;
use std::time::Duration;
use worker::wasm_bindgen::JsValue;

fn e(x: impl std::fmt::Display) -> Error {
    Error(x.to_string())
}

impl Kv for worker::kv::KvStore {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        worker::kv::KvStore::get(self, key).text().await.map_err(e)
    }

    async fn put(&self, key: &str, value: &str, expiration_ttl: Option<u64>) -> Result<()> {
        let mut b = worker::kv::KvStore::put(self, key, value).map_err(e)?;
        if let Some(ttl) = expiration_ttl {
            b = b.expiration_ttl(ttl);
        }
        b.execute().await.map_err(e)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        worker::kv::KvStore::delete(self, key).await.map_err(e)
    }
}

fn to_js(v: &Value) -> JsValue {
    match v {
        Value::Null => JsValue::NULL,
        Value::Bool(b) => JsValue::from_bool(*b),
        Value::Number(n) => JsValue::from_f64(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => JsValue::from_str(s),
        other => JsValue::from_str(&other.to_string()),
    }
}

fn prepare(db: &worker::D1Database, sql: &str, binds: &[Value]) -> Result<worker::D1PreparedStatement> {
    let args: Vec<JsValue> = binds.iter().map(to_js).collect();
    db.prepare(sql).bind(&args).map_err(e)
}

impl Db for worker::D1Database {
    async fn first(&self, sql: &str, binds: &[Value]) -> Result<Option<Row>> {
        prepare(self, sql, binds)?.first::<Row>(None).await.map_err(e)
    }

    async fn all(&self, sql: &str, binds: &[Value]) -> Result<Vec<Row>> {
        prepare(self, sql, binds)?.all().await.map_err(e)?.results::<Row>().map_err(e)
    }

    async fn run(&self, sql: &str, binds: &[Value]) -> Result<u64> {
        let res = prepare(self, sql, binds)?.run().await.map_err(e)?;
        Ok(res.meta().map_err(e)?.and_then(|m| m.changes).unwrap_or(0) as u64)
    }
}

/// Run the whole pipeline for a Worker request.
pub async fn check_request<D: Db, K: Kv>(gate: &Gate<D, K>, req: &worker::Request, required_scopes: &[&str]) -> GateResult {
    let h = req.headers();
    let (auth, key, ip) = (h.get("authorization").ok().flatten(), h.get("x-api-key").ok().flatten(), h.get("cf-connecting-ip").ok().flatten());
    gate.check(required_scopes, auth.as_deref(), key.as_deref(), ip.as_deref()).await
}

/// A canonical-JSON response with the given status and headers.
pub fn json_response(status: u16, headers: &Headers, body: &Value) -> worker::Result<worker::Response> {
    let out = worker::Headers::new();
    for (k, v) in headers {
        out.set(k, v)?;
    }
    Ok(worker::Response::ok(crate::canonical::to_string(body))?.with_status(status).with_headers(out))
}

/// One fetch attempt for `fetch::fetch_with_retries`: GET with your User-Agent, status >= 400 is an error.
pub async fn fetch_text(url: &str, user_agent: &str) -> std::result::Result<String, String> {
    let headers = worker::Headers::new();
    headers.set("User-Agent", user_agent).map_err(|x| x.to_string())?;
    let mut init = worker::RequestInit::new();
    init.with_headers(headers);
    let req = worker::Request::new_with_init(url, &init).map_err(|x| x.to_string())?;
    let mut resp = worker::Fetch::Request(req).send().await.map_err(|x| x.to_string())?;
    if resp.status_code() >= 400 {
        return Err(format!("upstream status {}", resp.status_code()));
    }
    resp.text().await.map_err(|x| x.to_string())
}

/// The `sleep` for `fetch::fetch_with_retries` on Workers.
pub fn sleep(d: Duration) -> worker::Delay {
    worker::Delay::from(d)
}
