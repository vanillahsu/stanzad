//! Optional `rradius` authentication backend adapter.
//!
//! Zero runtime overhead when disabled; local `SCRAM-SHA-256` remains the default.

use std::sync::Arc;

use crate::auth::{AuthFuture, AuthProvider};
use crate::jid::BareJid;

/// Configuration for optional `rradius` enterprise authentication delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RradiusAuthConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub timeout_ms: u64,
}

impl Default for RradiusAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            timeout_ms: 2000,
        }
    }
}

/// Abstract client trait for delegating credential verification to `rradius`.
pub trait RradiusClient: Send + Sync {
    fn authenticate<'a>(&'a self, username: &'a str, password: &'a [u8]) -> AuthFuture<'a>;
}

/// Adapter implementing [`AuthProvider`] on top of a [`RradiusClient`].
pub struct RradiusAuthAdapter {
    client: Arc<dyn RradiusClient>,
}

impl RradiusAuthAdapter {
    pub fn new(client: Arc<dyn RradiusClient>) -> Self {
        Self { client }
    }
}

impl AuthProvider for RradiusAuthAdapter {
    fn verify_password<'a>(&'a self, jid: &'a BareJid, password: &'a [u8]) -> AuthFuture<'a> {
        self.client.authenticate(jid.as_str(), password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    struct MockRradius {
        accept: bool,
    }

    impl RradiusClient for MockRradius {
        fn authenticate<'a>(&'a self, _username: &'a str, _password: &'a [u8]) -> AuthFuture<'a> {
            let ok = self.accept;
            Box::pin(async move { Ok(ok) })
        }
    }

    #[tokio::test]
    async fn rradius_adapter_delegates_authentication() -> Result<(), String> {
        let jid = BareJid::parse("alice@example.com").must()?;
        let ok_adapter = RradiusAuthAdapter::new(Arc::new(MockRradius { accept: true }));
        assert!(ok_adapter.verify_password(&jid, b"pw").await.must()?);

        let deny_adapter = RradiusAuthAdapter::new(Arc::new(MockRradius { accept: false }));
        assert!(!deny_adapter.verify_password(&jid, b"pw").await.must()?);
        Ok(())
    }
}
