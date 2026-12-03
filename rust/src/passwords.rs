//! Customer passwords and session tokens (SPEC section 13).

use crate::keys::{constant_time_eq, random_hex, sha256_hex};
use hmac::Hmac;
use sha2::Sha256;

pub const DEFAULT_ROUNDS: u32 = 100_000; // Workers Web Crypto caps PBKDF2 at 100k

fn derive(password: &str, salt: &str, rounds: u32) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt.as_bytes(), rounds, &mut out).expect("HMAC accepts any key length");
    hex::encode(out)
}

pub fn hash_password(password: &str, rounds: u32) -> String {
    hash_password_with_salt(password, rounds, &random_hex(16))
}

pub fn hash_password_with_salt(password: &str, rounds: u32, salt: &str) -> String {
    format!("pbkdf2_sha256${rounds}${salt}${}", derive(password, salt, rounds))
}

fn parse(stored: &str) -> Option<(u32, &str, &str)> {
    let p: Vec<&str> = stored.split('$').collect();
    match p.as_slice() {
        ["pbkdf2_sha256", rounds, salt, digest] => rounds.parse::<u32>().ok().filter(|r| *r > 0).map(|r| (r, *salt, *digest)),
        _ => None,
    }
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    parse(stored).is_some_and(|(rounds, salt, digest)| constant_time_eq(&derive(password, salt, rounds), digest))
}

pub fn needs_rehash(stored: &str, rounds: u32) -> bool {
    parse(stored).is_none_or(|(r, _, _)| r < rounds)
}

/// 32 random bytes, hex. Store only `token_hash(token)`.
pub fn new_token() -> String {
    random_hex(32)
}

pub fn token_hash(token: &str) -> String {
    sha256_hex(token)
}
