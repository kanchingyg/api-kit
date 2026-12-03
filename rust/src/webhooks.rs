//! Outbound webhook signing, Standard Webhooks with HMAC-SHA256 (SPEC section 14).

use crate::keys::{constant_time_eq, random_hex};
use crate::store::{err, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;

pub const TOLERANCE_S: f64 = 300.0;

pub fn new_id() -> String {
    format!("msg_{}", random_hex(16))
}

pub fn new_secret() -> String {
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).expect("platform CSPRNG unavailable");
    format!("whsec_{}", STANDARD.encode(b))
}

fn mac(secret: &str, id: &str, timestamp: &str, body: &[u8]) -> Result<String> {
    let Some(b64) = secret.strip_prefix("whsec_") else { return err("secret must start with whsec_") };
    let key = STANDARD.decode(b64).map_err(|e| crate::Error(e.to_string()))?;
    let mut m = Hmac::<Sha256>::new_from_slice(&key).map_err(|e| crate::Error(e.to_string()))?;
    m.update(format!("{id}.{timestamp}.").as_bytes());
    m.update(body);
    Ok(STANDARD.encode(m.finalize().into_bytes()))
}

pub fn sign(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> Result<String> {
    Ok(format!("v1,{}", mac(secret, id, &timestamp.to_string(), body)?))
}

pub fn headers(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> Result<BTreeMap<String, String>> {
    Ok(BTreeMap::from([
        ("webhook-id".to_owned(), id.to_owned()),
        ("webhook-timestamp".to_owned(), timestamp.to_string()),
        ("webhook-signature".to_owned(), sign(secret, id, timestamp, body)?),
    ]))
}

/// `timestamp` is the raw `webhook-timestamp` header; `signature_header` the raw `webhook-signature`.
pub fn verify(secret: &str, id: &str, timestamp: &str, body: &[u8], signature_header: &str, now: f64, tolerance_s: f64) -> bool {
    let ts = timestamp.trim();
    let Ok(secs) = ts.parse::<u64>() else { return false };
    if (now - secs as f64).abs() > tolerance_s {
        return false;
    }
    let Ok(expected) = mac(secret, id, ts, body) else { return false };
    let mut ok = false;
    for part in signature_header.split_whitespace() {
        if let Some(sig) = part.strip_prefix("v1,") {
            ok |= constant_time_eq(sig, &expected);
        }
    }
    ok
}
