//! Job isolation for cron ticks (SPEC section 8).

use crate::store::Result;
use futures_util::future::LocalBoxFuture;
use serde_json::Value;

pub struct JobResult {
    pub name: String,
    pub ok: bool,
    pub value: Option<Value>,
    pub error: Option<String>,
}

pub type Job<'a> = (String, LocalBoxFuture<'a, Result<Value>>);

pub fn job<'a>(name: &str, fut: impl std::future::Future<Output = Result<Value>> + 'a) -> Job<'a> {
    (name.to_owned(), Box::pin(fut))
}

/// Run every job in order even if an earlier one fails. The tick itself never fails.
pub async fn run_jobs(jobs: Vec<Job<'_>>) -> Vec<JobResult> {
    let mut out = Vec::new();
    for (name, fut) in jobs {
        out.push(match fut.await {
            Ok(v) => JobResult { name, ok: true, value: Some(v), error: None },
            Err(e) => JobResult { name, ok: false, value: None, error: Some(e.to_string()) },
        });
    }
    out
}
