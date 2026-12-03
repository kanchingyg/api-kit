//! Ingest guards (SPEC section 8).

use crate::{canonical, keys::sha256_hex};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub type Series = BTreeMap<String, Vec<f64>>;

#[derive(Debug, Clone, Copy)]
pub struct GuardOptions {
    pub max_move: f64,
    pub min_keep_ratio: f64,
    pub confirmations_needed: u32,
    pub max_prev_age_s: f64,
}

impl Default for GuardOptions {
    fn default() -> Self {
        Self { max_move: 0.20, min_keep_ratio: 0.7, confirmations_needed: 2, max_prev_age_s: 6.0 * 3600.0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Accept,
    Reject,
    Force,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Reject => "reject",
            Self::Force => "force",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardResult {
    pub action: Action,
    pub reason: Option<String>,
}

/// Plausibility of `new` against `prev` (both `code -> numbers`). `prior_sightings` counts earlier
/// consecutive ticks that produced this same rejected candidate (store `fingerprint(new)` and a
/// count). Too-few rejections are never forced.
pub fn check(prev: Option<&Series>, new: &Series, prev_age_s: f64, prior_sightings: u32, o: &GuardOptions) -> GuardResult {
    let result = |action, reason: Option<String>| GuardResult { action, reason };
    let Some(prev) = prev.filter(|p| !p.is_empty()) else { return result(Action::Accept, None) };
    if (new.len() as f64) < prev.len() as f64 * o.min_keep_ratio {
        return result(Action::Reject, Some(format!("too_few:{}/{}", new.len(), prev.len())));
    }
    // BTreeMap iterates in sorted code order, so the first offender is the first in sorted order.
    let offender = prev.iter().find(|(code, p)| {
        new.get(*code).is_some_and(|n| p.iter().zip(n).any(|(p, n)| *p != 0.0 && (n - p).abs() / p.abs() > o.max_move))
    });
    let Some((code, _)) = offender else { return result(Action::Accept, None) };
    if prior_sightings + 1 >= o.confirmations_needed || prev_age_s > o.max_prev_age_s {
        return result(Action::Force, Some(format!("force:moved:{code}")));
    }
    result(Action::Reject, Some(format!("moved:{code}")))
}

/// Reject a snapshot older than the stored one (ISO dates compare as strings).
pub fn monotonic_ok(stored: Option<&str>, incoming: &str) -> bool {
    stored.is_none_or(|s| incoming >= s)
}

pub fn fingerprint(series: &Series) -> String {
    let v: Value = json!(series);
    sha256_hex(&canonical::to_string(&v))
}
