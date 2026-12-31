//! XEP-0388 (SASL2) inline authentication and XEP-0484 (FAST) short-lived tokens.
//!
//! FAST tokens are stored strictly as SHA-256 digests and verified exclusively
//! with [`aws_lc_rs::constant_time::verify_slices_are_equal`]. Plaintext tokens
//! are wrapped in [`zeroize::Zeroizing`] and wiped on drop.

use std::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::jid::BareJid;
use crate::store::{FastTokenRecord, Store};

pub const NS_SASL2: &str = "urn:xmpp:sasl:2";
pub const NS_FAST: &str = "urn:xmpp:fast:0";

pub const FAST_TOKEN_RAW_LEN: usize = 32;
pub const DEFAULT_FAST_TOKEN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sasl2Error {
    AuthenticationFailed,
    InvalidParameter(&'static str),
    CryptoFailure,
    Store(String),
}

impl fmt::Display for Sasl2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::InvalidParameter(msg) => write!(f, "invalid SASL2 parameter: {msg}"),
            Self::CryptoFailure => f.write_str("SASL2 cryptographic failure"),
            Self::Store(msg) => write!(f, "SASL2 store error: {msg}"),
        }
    }
}

impl std::error::Error for Sasl2Error {}

/// Computes the SHA-256 digest of a raw FAST token.
pub fn hash_fast_token(raw_token: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, raw_token);
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Manages XEP-0484 FAST short-lived reconnection tokens backed by [`Store`].
#[derive(Debug, Default, Clone, Copy)]
pub struct FastTokenManager;

impl FastTokenManager {
    pub fn new() -> Self {
        Self
    }

    /// Generates a random FAST token, persists strictly its SHA-256 hash in `store`,
    /// and returns `(zeroizing_base64_token, expires_at_ms)`.
    pub async fn issue_token(
        &self,
        store: &dyn Store,
        jid: &BareJid,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<(Zeroizing<String>, i64), Sasl2Error> {
        if ttl_ms <= 0 {
            return Err(Sasl2Error::InvalidParameter("ttl_ms must be positive"));
        }
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(Sasl2Error::InvalidParameter("ttl_ms overflow"))?;

        let mut raw = Zeroizing::new(vec![0_u8; FAST_TOKEN_RAW_LEN]);
        SystemRandom::new()
            .fill(raw.as_mut_slice())
            .map_err(|_| Sasl2Error::CryptoFailure)?;
        let token_hash = hash_fast_token(raw.as_slice());
        let encoded = Zeroizing::new(BASE64.encode(raw.as_slice()));

        store
            .store_fast_token(FastTokenRecord {
                token_hash,
                bare_jid: jid.clone(),
                expires_at_ms,
                created_at_ms: now_ms,
            })
            .await
            .map_err(|e| Sasl2Error::Store(e.to_string()))?;

        Ok((encoded, expires_at_ms))
    }

    /// Verifies a client-supplied base64 FAST token in constant time against all
    /// stored hashes for `jid`. Expired or revoked tokens fail with generic
    /// [`Sasl2Error::AuthenticationFailed`].
    pub async fn verify_token(
        &self,
        store: &dyn Store,
        jid: &BareJid,
        token_b64: &str,
        now_ms: i64,
    ) -> Result<(), Sasl2Error> {
        let raw = Zeroizing::new(
            BASE64
                .decode(token_b64)
                .map_err(|_| Sasl2Error::AuthenticationFailed)?,
        );
        if raw.len() != FAST_TOKEN_RAW_LEN {
            return Err(Sasl2Error::AuthenticationFailed);
        }
        let candidate_hash = Zeroizing::new(hash_fast_token(raw.as_slice()));

        let records = store
            .list_fast_tokens(jid)
            .await
            .map_err(|e| Sasl2Error::Store(e.to_string()))?;

        let mut matched_valid = false;
        for record in &records {
            if verify_slices_are_equal(candidate_hash.as_ref(), &record.token_hash).is_ok()
                && record.expires_at_ms > now_ms
            {
                matched_valid = true;
            }
        }

        if matched_valid {
            Ok(())
        } else {
            Err(Sasl2Error::AuthenticationFailed)
        }
    }

    /// Revokes a FAST token by deleting its SHA-256 hash from `store`.
    pub async fn revoke_token(
        &self,
        store: &dyn Store,
        token_b64: &str,
    ) -> Result<bool, Sasl2Error> {
        let raw = Zeroizing::new(
            BASE64
                .decode(token_b64)
                .map_err(|_| Sasl2Error::InvalidParameter("invalid base64 token"))?,
        );
        let token_hash = hash_fast_token(raw.as_slice());
        store
            .delete_fast_token(&token_hash)
            .await
            .map_err(|e| Sasl2Error::Store(e.to_string()))
    }
}

/// Optional inline actions requested during XEP-0388 SASL2 authentication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sasl2InlineRequest {
    pub bind_resource: Option<String>,
    pub resume_previd: Option<String>,
    pub resume_h: Option<u32>,
    pub request_fast_token: bool,
}

/// Result summary emitted inside a XEP-0388 `<success xmlns='urn:xmpp:sasl:2'>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sasl2InlineResult {
    pub authorization_id: String,
    pub bound_jid: Option<String>,
    pub resumed_xml: Option<String>,
    pub fast_token_b64: Option<String>,
    pub fast_expiry_ms: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use crate::test_support::{Must, MustErr};

    #[tokio::test]
    async fn fast_token_issue_verify_expire_and_revoke() -> Result<(), String> {
        let store = MemoryStore::new();
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let mgr = FastTokenManager::new();
        let t0 = 1_700_000_000_000_i64;

        let (token, exp) = mgr.issue_token(&store, &alice, 60_000, t0).await.must()?;
        assert_eq!(exp, t0 + 60_000);

        // Stored record contains strictly the SHA-256 hash, never the raw token.
        let stored = store.list_fast_tokens(&alice).await.must()?;
        assert_eq!(stored.len(), 1);
        let raw = BASE64.decode(token.as_str()).must()?;
        assert_ne!(stored[0].token_hash.as_slice(), raw.as_slice());
        assert_eq!(stored[0].token_hash, hash_fast_token(&raw));

        // Valid token succeeds before expiry.
        mgr.verify_token(&store, &alice, token.as_str(), t0 + 30_000)
            .await
            .must()?;

        // Wrong user fails.
        let err_user = mgr
            .verify_token(&store, &bob, token.as_str(), t0 + 30_000)
            .await
            .must_err()?;
        assert_eq!(err_user, Sasl2Error::AuthenticationFailed);

        // Expired token fails.
        let err_exp = mgr
            .verify_token(&store, &alice, token.as_str(), t0 + 60_000)
            .await
            .must_err()?;
        assert_eq!(err_exp, Sasl2Error::AuthenticationFailed);

        // Revoked token fails even before expiry.
        assert!(mgr.revoke_token(&store, token.as_str()).await.must()?);
        let err_revoked = mgr
            .verify_token(&store, &alice, token.as_str(), t0 + 1_000)
            .await
            .must_err()?;
        assert_eq!(err_revoked, Sasl2Error::AuthenticationFailed);

        Ok(())
    }
}
