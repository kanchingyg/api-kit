//! Upstream fetch with per-attempt timeout and retries (SPEC section 7). Ingest only.
//!
//! No runtime is assumed: the caller injects `sleep`, which drives both the retry delays and the
//! per-attempt timeout (on Workers, `worker::Delay`; natively, any timer).

use futures_util::future::{select, Either};
use std::future::Future;
use std::time::Duration;

pub const DEFAULT_ATTEMPTS: u32 = 4;
pub const DEFAULT_DELAYS_S: [f64; 3] = [0.25, 0.75, 1.5];
pub const OFFICIAL_TIMEOUT_S: f64 = 8.0;
pub const MARKET_TIMEOUT_S: f64 = 5.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    Timeout,
    EmptyBody,
    Failed(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("timeout"),
            Self::EmptyBody => f.write_str("empty body"),
            Self::Failed(m) => write!(f, "fetch failed: {m}"),
        }
    }
}
impl std::error::Error for FetchError {}

pub fn user_agent(product: &str, version: &str, url: &str) -> String {
    format!("{product}-bot/{version} (+{url})")
}

/// Delay after the 0-based failed `attempt`. The last delay repeats; no delays means none.
pub fn delay_after_attempt(delays_s: &[f64], attempt: usize) -> f64 {
    delays_s.get(attempt.min(delays_s.len().saturating_sub(1))).copied().unwrap_or(0.0)
}

pub struct RetryOptions<'a> {
    pub attempts: u32,
    pub delays_s: &'a [f64],
    pub timeout_s: Option<f64>,
}

impl Default for RetryOptions<'_> {
    fn default() -> Self {
        Self { attempts: DEFAULT_ATTEMPTS, delays_s: &DEFAULT_DELAYS_S, timeout_s: Some(OFFICIAL_TIMEOUT_S) }
    }
}

/// Network errors, timeouts and empty or whitespace-only bodies are retried, then returned.
/// `fetch_once` returns the body, or `Err(message)` for network errors and HTTP status >= 400.
pub async fn fetch_with_retries<F, Fut, S, SFut>(
    fetch_once: F,
    url: &str,
    opts: RetryOptions<'_>,
    sleep: S,
) -> Result<String, FetchError>
where
    F: Fn(&str) -> Fut,
    Fut: Future<Output = Result<String, String>>,
    S: Fn(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let attempts = opts.attempts.max(1);
    let mut last = FetchError::Failed("no attempt".into());
    for i in 0..attempts {
        let attempt = async {
            match fetch_once(url).await {
                Ok(t) if t.trim().is_empty() => Err(FetchError::EmptyBody),
                Ok(t) => Ok(t),
                Err(m) => Err(FetchError::Failed(m)),
            }
        };
        let outcome = match opts.timeout_s {
            Some(t) => {
                futures_util::pin_mut!(attempt);
                let timer = sleep(Duration::from_secs_f64(t));
                futures_util::pin_mut!(timer);
                match select(attempt, timer).await {
                    Either::Left((r, _)) => r,
                    Either::Right(_) => Err(FetchError::Timeout),
                }
            }
            None => attempt.await,
        };
        match outcome {
            Ok(t) => return Ok(t),
            Err(e) => last = e,
        }
        if i + 1 < attempts {
            let d = delay_after_attempt(opts.delays_s, i as usize);
            if d > 0.0 {
                sleep(Duration::from_secs_f64(d)).await;
            }
        }
    }
    Err(last)
}
