//! Weak content ETags and conditional GET (SPEC section 6).

use crate::{canonical, keys::sha256_hex};
use serde_json::Value;
use std::collections::BTreeMap;

pub const NOT_MODIFIED_CACHE_CONTROL: &str = "private, max-age=0, must-revalidate";

/// Hash only the fields a client cares about; leave out fetched_at and generated_at.
pub fn content_etag(value: &Value) -> String {
    format!("W/\"{}\"", &sha256_hex(&canonical::to_string(value))[..16])
}

fn opaque(tag: &str) -> &str {
    let t = tag.trim();
    t.strip_prefix("W/").unwrap_or(t).trim().trim_matches('"')
}

/// RFC 9110 weak comparison over a comma-separated list. `*` matches anything.
pub fn if_none_match_matches(header: Option<&str>, etag: &str) -> bool {
    let Some(h) = header else { return false };
    let target = opaque(etag);
    h.split(',').map(str::trim).any(|c| !c.is_empty() && (c == "*" || opaque(c) == target))
}

pub fn not_modified_headers(etag: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("ETag".into(), etag.to_owned()), ("Cache-Control".into(), NOT_MODIFIED_CACHE_CONTROL.into())])
}
