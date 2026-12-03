//! api-kit: shared protocols for value APIs. See SPEC.md at the repository root.
//!
//! The core is pure Rust and native-testable. KV and D1 are reached through the [`store::Kv`] and
//! [`store::Db`] traits; the optional `worker` feature implements them for Cloudflare Workers.

pub mod auth;
pub mod botshield;
pub mod canonical;
pub mod clock;
pub mod envelope;
pub mod etag;
pub mod fetch;
pub mod formats;
pub mod guard;
pub mod headers;
pub mod jobs;
pub mod keys;
pub mod passwords;
pub mod quota;
pub mod ratelimit;
pub mod scopes;
pub mod store;
pub mod webhooks;

#[cfg(feature = "worker")]
pub mod worker_adapter;

pub use store::{Db, Error, Kv, NoKv, Result, Row};
