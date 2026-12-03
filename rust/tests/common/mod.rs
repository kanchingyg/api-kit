#![allow(dead_code)]
use api_kit::{Db, Error, Kv, Result, Row};
use rusqlite::{params_from_iter, types::Value as Sql, types::ValueRef, Connection};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;

pub fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../vectors/vectors.json")).expect("vectors.json")
}

pub fn schema() -> &'static str {
    include_str!("../../../sql/0001_api_kit.sql")
}

/// Cloudflare KV stand-in. TTLs are recorded, not enforced.
#[derive(Default)]
pub struct MemoryKv {
    pub data: RefCell<HashMap<String, String>>,
    pub ttls: RefCell<HashMap<String, Option<u64>>>,
    pub broken: bool,
}

impl Kv for MemoryKv {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        if self.broken {
            return Err(Error("kv down".into()));
        }
        Ok(self.data.borrow().get(key).cloned())
    }
    async fn put(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()> {
        if self.broken {
            return Err(Error("kv down".into()));
        }
        self.data.borrow_mut().insert(key.into(), value.into());
        self.ttls.borrow_mut().insert(key.into(), ttl);
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<()> {
        if self.broken {
            return Err(Error("kv down".into()));
        }
        self.data.borrow_mut().remove(key);
        Ok(())
    }
}

/// D1 stand-in on SQLite running the real schema.
pub struct SqliteDb {
    pub conn: RefCell<Connection>,
    pub statements: RefCell<Vec<String>>,
}

impl SqliteDb {
    pub fn new() -> Self {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(schema()).unwrap();
        Self { conn: RefCell::new(conn), statements: RefCell::new(vec![]) }
    }

    pub fn exec(&self, sql: &str) {
        self.conn.borrow().execute_batch(sql).unwrap();
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.conn.borrow().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn queries_matching(&self, needle: &str) -> usize {
        self.statements.borrow().iter().filter(|s| s.contains(needle)).count()
    }

    fn query(&self, sql: &str, binds: &[Value]) -> Result<(Vec<Row>, u64)> {
        self.statements.borrow_mut().push(sql.to_owned());
        let conn = self.conn.borrow();
        let e = |e: rusqlite::Error| Error(e.to_string());
        let mut stmt = conn.prepare(sql).map_err(e)?;
        let params: Vec<Sql> = binds
            .iter()
            .map(|v| match v {
                Value::Null => Sql::Null,
                Value::Bool(b) => Sql::Integer(i64::from(*b)),
                Value::Number(n) => n.as_i64().map(Sql::Integer).unwrap_or_else(|| Sql::Real(n.as_f64().unwrap())),
                Value::String(s) => Sql::Text(s.clone()),
                other => Sql::Text(other.to_string()),
            })
            .collect();
        let cols: Vec<String> = stmt.column_names().into_iter().map(str::to_owned).collect();
        if cols.is_empty() {
            return Ok((vec![], stmt.execute(params_from_iter(params)).map_err(e)? as u64));
        }
        let mut out = vec![];
        let mut rows = stmt.query(params_from_iter(params)).map_err(e)?;
        while let Some(r) = rows.next().map_err(e)? {
            let mut row = Row::new();
            for (i, c) in cols.iter().enumerate() {
                row.insert(
                    c.clone(),
                    match r.get_ref(i).map_err(e)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(n) => n.into(),
                        ValueRef::Real(f) => f.into(),
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                        ValueRef::Blob(_) => Value::Null,
                    },
                );
            }
            out.push(row);
        }
        Ok((out, 0))
    }
}

impl Db for SqliteDb {
    async fn first(&self, sql: &str, binds: &[Value]) -> Result<Option<Row>> {
        Ok(self.query(sql, binds)?.0.into_iter().next())
    }
    async fn all(&self, sql: &str, binds: &[Value]) -> Result<Vec<Row>> {
        Ok(self.query(sql, binds)?.0)
    }
    async fn run(&self, sql: &str, binds: &[Value]) -> Result<u64> {
        Ok(self.query(sql, binds)?.1)
    }
}
