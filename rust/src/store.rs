//! The storage seams: a KV namespace and a D1 database, as small async traits.

use serde_json::{Map, Value};

pub type Row = Map<String, Value>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error(msg.into()))
}

#[allow(async_fn_in_trait)]
pub trait Kv {
    async fn get(&self, key: &str) -> Result<Option<String>>;
    async fn put(&self, key: &str, value: &str, expiration_ttl: Option<u64>) -> Result<()>;
    async fn delete(&self, key: &str) -> Result<()>;
}

#[allow(async_fn_in_trait)]
pub trait Db {
    async fn first(&self, sql: &str, binds: &[Value]) -> Result<Option<Row>>;
    async fn all(&self, sql: &str, binds: &[Value]) -> Result<Vec<Row>>;
    /// Runs a statement and returns the number of rows it changed.
    async fn run(&self, sql: &str, binds: &[Value]) -> Result<u64>;
}

/// Use when there is no KV binding: every read misses and every write is dropped.
pub struct NoKv;

impl Kv for NoKv {
    async fn get(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    async fn put(&self, _: &str, _: &str, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    async fn delete(&self, _: &str) -> Result<()> {
        Ok(())
    }
}

pub(crate) fn int(row: &Option<Row>, key: &str) -> i64 {
    row.as_ref().and_then(|r| r.get(key)).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))).unwrap_or(0)
}

pub(crate) fn text(row: &Row, key: &str) -> Option<String> {
    row.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

impl<T: Kv> Kv for &T {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        (**self).get(key).await
    }
    async fn put(&self, key: &str, value: &str, expiration_ttl: Option<u64>) -> Result<()> {
        (**self).put(key, value, expiration_ttl).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        (**self).delete(key).await
    }
}

impl<T: Db> Db for &T {
    async fn first(&self, sql: &str, binds: &[Value]) -> Result<Option<Row>> {
        (**self).first(sql, binds).await
    }
    async fn all(&self, sql: &str, binds: &[Value]) -> Result<Vec<Row>> {
        (**self).all(sql, binds).await
    }
    async fn run(&self, sql: &str, binds: &[Value]) -> Result<u64> {
        (**self).run(sql, binds).await
    }
}
