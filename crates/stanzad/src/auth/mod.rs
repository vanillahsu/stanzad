//! Pluggable authentication backends (`SCRAM-SHA-256` default, optional `rradius`).

pub mod rate_limit;
pub mod rradius;

pub use rate_limit::{AuthRateLimiter, RateLimitGuard, RateLimitTier};

use std::future::Future;
use std::pin::Pin;

use crate::jid::BareJid;

pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

/// Selected authentication backend mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthBackend {
    #[default]
    LocalScram,
    Rradius,
}

/// Unified asynchronous password verification interface.
pub trait AuthProvider: Send + Sync {
    fn verify_password<'a>(&'a self, jid: &'a BareJid, password: &'a [u8]) -> AuthFuture<'a>;
}
