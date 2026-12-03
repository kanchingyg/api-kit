//! API keys: generation, hashing, presentation, comparison (SPEC section 1).

use sha2::{Digest, Sha256};

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).expect("platform CSPRNG unavailable");
    hex::encode(buf)
}

/// `<prefix>_<32 lowercase hex>` from the platform CSPRNG (128 bits).
pub fn generate(prefix: &str) -> String {
    format!("{prefix}_{}", random_hex(16))
}

pub fn hash_key(raw: &str) -> String {
    sha256_hex(raw)
}

/// `<prefix>_` plus the first 8 hex characters. Never an identity.
pub fn display_prefix(raw: &str, prefix: &str) -> String {
    raw.chars().take(prefix.chars().count() + 1 + 8).collect()
}

pub fn valid_shape(prefix: &str, raw: &str) -> bool {
    raw.strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('_'))
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// X-API-Key wins; otherwise `Authorization: Bearer <key>`. Anything else is no key.
pub fn extract(authorization: Option<&str>, x_api_key: Option<&str>) -> Option<String> {
    if let Some(k) = x_api_key.map(str::trim).filter(|k| !k.is_empty()) {
        return Some(k.to_owned());
    }
    let a = authorization?;
    if a.len() >= 7 && a.is_char_boundary(7) && a[..7].eq_ignore_ascii_case("bearer ") {
        return Some(a[7..].trim().to_owned()).filter(|k| !k.is_empty());
    }
    None
}

/// Constant time over the longer input; the length difference is folded into the result.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    let mut diff = x.len() ^ y.len();
    for i in 0..x.len().max(y.len()) {
        diff |= usize::from(x.get(i).copied().unwrap_or(0) ^ y.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

/// Each first-party key gets its own rate-limit bucket.
pub fn allowlist_bucket(raw: &str) -> String {
    format!("allow:{}", &hash_key(raw)[..16])
}

pub fn parse_allowlist(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("").split(',').map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned).collect()
}
