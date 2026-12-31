//! XEP-0215 External Service Discovery (STUN / TURN) with time-limited
//! RFC 5766 / coturn REST API HMAC-SHA1 credentials.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::xml::{XmlError, XmlWriter};

/// XEP-0215 namespace.
pub const NS_EXTDISCO: &str = "urn:xmpp:extdisco:2";

/// External media relay service kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Stun,
    Turn,
}

impl ServiceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stun => "stun",
            Self::Turn => "turn",
        }
    }
}

/// Configured STUN/TURN endpoint advertised via XEP-0215.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalService {
    pub kind: ServiceKind,
    pub host: String,
    pub port: u16,
    pub transport: String,
}

/// Derived time-limited TURN credential pair.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnCredential {
    pub username: String,
    pub password: Zeroizing<String>,
    pub ttl_secs: u64,
}

/// Derives a TURN REST API credential pair (`<expiry>:<user_hint>` + base64 HMAC-SHA1).
pub fn derive_turn_credential(
    shared_secret: &Zeroizing<Vec<u8>>,
    user_hint: &str,
    ttl_secs: u64,
    now_epoch_secs: u64,
) -> Result<TurnCredential, XmlError> {
    if shared_secret.is_empty() {
        return Err(XmlError::MalformedXml(
            "TURN shared secret must not be empty".to_owned(),
        ));
    }
    let expiry = now_epoch_secs.saturating_add(ttl_secs);
    let username = format!("{expiry}:{user_hint}");
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        shared_secret.as_slice(),
    );
    let mut sig = Zeroizing::new([0_u8; 20]);
    hmac::sign_to_buffer(&key, username.as_bytes(), &mut *sig)
        .map_err(|_| XmlError::MalformedXml("HMAC-SHA1 signing failed".to_owned()))?;
    let password = Zeroizing::new(BASE64.encode(*sig));
    Ok(TurnCredential {
        username,
        password,
        ttl_secs,
    })
}

/// Verifies a TURN REST API credential in constant time and checks expiry.
pub fn verify_turn_credential(
    shared_secret: &Zeroizing<Vec<u8>>,
    username: &str,
    password_b64: &str,
    now_epoch_secs: u64,
) -> bool {
    let Some((expiry_str, _)) = username.split_once(':') else {
        return false;
    };
    let Ok(expiry) = expiry_str.parse::<u64>() else {
        return false;
    };
    if expiry < now_epoch_secs || shared_secret.is_empty() {
        return false;
    }
    let Ok(provided) = BASE64.decode(password_b64) else {
        return false;
    };
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        shared_secret.as_slice(),
    );
    let mut expected = Zeroizing::new([0_u8; 20]);
    if hmac::sign_to_buffer(&key, username.as_bytes(), &mut *expected).is_err() {
        return false;
    }
    verify_slices_are_equal(&provided, expected.as_slice()).is_ok()
}

/// Parameters used to derive short-lived TURN credentials.
pub struct TurnConfig<'a> {
    pub secret: &'a Zeroizing<Vec<u8>>,
    pub ttl_secs: u64,
    pub now_epoch_secs: u64,
}

/// Builds an XEP-0215 `<services xmlns="urn:xmpp:extdisco:2">` IQ result.
pub fn build_services_response(
    id: Option<&str>,
    from: &str,
    to: &str,
    user_hint: &str,
    services: &[ExternalService],
    turn: &TurnConfig<'_>,
) -> Result<String, XmlError> {
    let mut iq_attrs: Vec<(&str, &str)> = vec![("type", "result"), ("from", from), ("to", to)];
    if let Some(id) = id {
        iq_attrs.push(("id", id));
    }

    let mut w = XmlWriter::new();
    w.start_element("iq", &iq_attrs)?;
    w.start_element("services", &[("xmlns", NS_EXTDISCO)])?;

    for svc in services {
        let port_str = svc.port.to_string();
        match svc.kind {
            ServiceKind::Stun => {
                w.empty_element(
                    "service",
                    &[
                        ("type", svc.kind.as_str()),
                        ("host", &svc.host),
                        ("port", &port_str),
                        ("transport", &svc.transport),
                    ],
                )?;
            }
            ServiceKind::Turn => {
                let cred = derive_turn_credential(
                    turn.secret,
                    user_hint,
                    turn.ttl_secs,
                    turn.now_epoch_secs,
                )?;
                let ttl_str = cred.ttl_secs.to_string();
                w.empty_element(
                    "service",
                    &[
                        ("type", svc.kind.as_str()),
                        ("host", &svc.host),
                        ("port", &port_str),
                        ("transport", &svc.transport),
                        ("username", &cred.username),
                        ("password", cred.password.as_str()),
                        ("ttl", &ttl_str),
                    ],
                )?;
            }
        }
    }

    w.end_element()?;
    w.end_element()?;
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn turn_credentials_include_expiry_and_verify_in_constant_time() -> Result<(), String> {
        let secret = Zeroizing::new(b"coturn-shared-secret-value".to_vec());
        let now = 1_700_000_000_u64;
        let ttl = 3_600_u64;

        let cred = derive_turn_credential(&secret, "alice", ttl, now).must()?;
        assert_eq!(cred.username, format!("{}:alice", now + ttl));
        assert!(verify_turn_credential(
            &secret,
            &cred.username,
            &cred.password,
            now + 10
        ));
        // Expired credential fails.
        assert!(!verify_turn_credential(
            &secret,
            &cred.username,
            &cred.password,
            now + ttl + 1
        ));
        // Tampered password fails.
        assert!(!verify_turn_credential(
            &secret,
            &cred.username,
            "AAAA",
            now
        ));

        let services = vec![
            ExternalService {
                kind: ServiceKind::Stun,
                host: "stun.example.com".to_owned(),
                port: 3478,
                transport: "udp".to_owned(),
            },
            ExternalService {
                kind: ServiceKind::Turn,
                host: "turn.example.com".to_owned(),
                port: 5349,
                transport: "tcp".to_owned(),
            },
        ];
        let xml = build_services_response(
            Some("ext1"),
            "example.com",
            "alice@example.com/phone",
            "alice",
            &services,
            &TurnConfig {
                secret: &secret,
                ttl_secs: ttl,
                now_epoch_secs: now,
            },
        )
        .must()?;

        assert!(xml.contains("urn:xmpp:extdisco:2"));
        assert!(xml.contains(&format!("username=\"{}:alice\"", now + ttl)));
        assert!(xml.contains("host=\"stun.example.com\""));
        assert!(xml.contains("host=\"turn.example.com\""));
        Ok(())
    }
}
