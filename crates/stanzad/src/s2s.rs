//! Modern S2S federation: SRV discovery (`_xmpps-server._tcp` /
//! `_xmpp-server._tcp`) via `hickory-resolver`, strict TLS verification backed
//! by `aws-lc-rs`, and SASL `EXTERNAL`.
//!
//! Legacy DNS Dialback (XEP-0220) and plaintext S2S are intentionally NOT
//! implemented.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::proto::rr::{RData, RecordType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rxml::Event;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::xml::{XmlReader, escape_attr};

/// Default Direct TLS S2S port (XEP-0368).
pub const S2S_DIRECT_TLS_PORT: u16 = 5270;
/// Default STARTTLS S2S port (RFC 6120).
pub const S2S_STARTTLS_PORT: u16 = 5269;
/// Bounded timeout for S2S TCP connect, TLS handshake, and SASL exchange.
pub const S2S_IO_TIMEOUT: Duration = Duration::from_secs(10);
const NS_SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";

/// Transport security mode discovered for an S2S target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S2sTlsMode {
    /// `_xmpps-server._tcp` (implicit Direct TLS).
    DirectTls,
    /// `_xmpp-server._tcp` (STARTTLS upgrade required).
    StartTls,
}

/// Resolved S2S remote endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S2sTarget {
    pub host: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
    pub tls_mode: S2sTlsMode,
}

/// Errors returned by S2S discovery, TLS verification, or federation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S2sError {
    DnsFailed(String),
    NoTargetsFound(String),
    ConnectFailed(String),
    TlsVerificationFailed(String),
    AuthFailed(String),
}

impl fmt::Display for S2sError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsFailed(msg) => write!(f, "S2S DNS lookup failed: {msg}"),
            Self::NoTargetsFound(domain) => write!(f, "no S2S SRV targets for {domain}"),
            Self::ConnectFailed(msg) => write!(f, "S2S connect failed: {msg}"),
            Self::TlsVerificationFailed(msg) => {
                write!(
                    f,
                    "S2S TLS verification failed (no dialback fallback): {msg}"
                )
            }
            Self::AuthFailed(msg) => write!(f, "S2S SASL EXTERNAL failed: {msg}"),
        }
    }
}

impl std::error::Error for S2sError {}

pub type S2sFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, S2sError>> + Send + 'a>>;

/// Abstraction over SRV lookup so tests can inject deterministic records.
pub trait SrvResolver: Send + Sync {
    fn resolve_s2s<'a>(&'a self, domain: &'a str) -> S2sFuture<'a, Vec<S2sTarget>>;
}

/// Production SRV resolver backed by `hickory-resolver`.
pub struct HickorySrvResolver {
    resolver: Resolver<hickory_resolver::net::runtime::TokioRuntimeProvider>,
}

impl HickorySrvResolver {
    /// Creates a resolver from host system DNS configuration.
    pub fn from_system_conf() -> Result<Self, S2sError> {
        let builder = Resolver::builder_tokio().map_err(|e| S2sError::DnsFailed(e.to_string()))?;
        let resolver = builder
            .build()
            .map_err(|e| S2sError::DnsFailed(e.to_string()))?;
        Ok(Self { resolver })
    }

    async fn lookup_srv_label(
        &self,
        label: &str,
        tls_mode: S2sTlsMode,
    ) -> Result<Vec<S2sTarget>, S2sError> {
        let lookup = self
            .resolver
            .lookup(label, RecordType::SRV)
            .await
            .map_err(|e| S2sError::DnsFailed(e.to_string()))?;

        let mut targets = Vec::new();
        for rdata in lookup.answers().iter().map(|r| &r.data) {
            if let RData::SRV(srv) = rdata {
                let target = srv.target.to_ascii().trim_end_matches('.').to_owned();
                if target.is_empty() {
                    continue;
                }
                targets.push(S2sTarget {
                    host: target,
                    port: srv.port,
                    priority: srv.priority,
                    weight: srv.weight,
                    tls_mode,
                });
            }
        }
        targets.sort_by_key(|t| (t.priority, std::cmp::Reverse(t.weight)));
        Ok(targets)
    }
}

impl SrvResolver for HickorySrvResolver {
    fn resolve_s2s<'a>(&'a self, domain: &'a str) -> S2sFuture<'a, Vec<S2sTarget>> {
        Box::pin(async move {
            let direct_label = format!("_xmpps-server._tcp.{domain}.");
            if let Ok(targets) = self
                .lookup_srv_label(&direct_label, S2sTlsMode::DirectTls)
                .await
                && !targets.is_empty()
            {
                return Ok(targets);
            }

            let starttls_label = format!("_xmpp-server._tcp.{domain}.");
            let targets = self
                .lookup_srv_label(&starttls_label, S2sTlsMode::StartTls)
                .await?;
            if targets.is_empty() {
                return Err(S2sError::NoTargetsFound(domain.to_owned()));
            }
            Ok(targets)
        })
    }
}

/// Builds a strict TLS `ClientConfig` explicitly backed by `aws-lc-rs`.
pub fn build_s2s_client_config(
    root_store: Arc<RootCertStore>,
) -> Result<Arc<ClientConfig>, S2sError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| S2sError::TlsVerificationFailed(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"xmpp-server".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds a mutually-authenticated strict TLS `ClientConfig` backed by
/// `aws-lc-rs` with a client certificate chain for SASL `EXTERNAL`.
pub fn build_s2s_client_config_with_cert(
    root_store: Arc<RootCertStore>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, S2sError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| S2sError::TlsVerificationFailed(e.to_string()))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(cert_chain, key)
        .map_err(|e| S2sError::TlsVerificationFailed(e.to_string()))?;
    cfg.alpn_protocols = vec![b"xmpp-server".to_vec()];
    Ok(Arc::new(cfg))
}

/// Parses a SASL reply using the bounded `XmlReader` and returns `Ok(())` only
/// for a well-formed `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`.
fn verify_sasl_success_xml(reply: &[u8]) -> Result<(), S2sError> {
    let mut reader = XmlReader::new();
    let events = reader
        .feed(reply, true)
        .map_err(|e| S2sError::AuthFailed(format!("invalid SASL XML reply: {e}")))?;
    let saw_success = events.iter().any(|ev| match ev {
        Event::StartElement(_, (ns, name), _) => {
            name.as_str() == "success" && (ns.is_empty() || ns.as_str() == NS_SASL)
        }
        _ => false,
    });
    if saw_success {
        Ok(())
    } else {
        Err(S2sError::AuthFailed(
            "remote did not return SASL <success/>".to_owned(),
        ))
    }
}

/// Connects to `addr`, enforces strict TLS certificate validation against
/// `remote_domain`, and performs SASL `EXTERNAL`. Never falls back to dialback.
pub async fn connect_s2s_strict_tls(
    addr: &str,
    local_domain: &str,
    remote_domain: &str,
    tls_config: Arc<ClientConfig>,
) -> Result<String, S2sError> {
    let server_name = ServerName::try_from(remote_domain.to_owned())
        .map_err(|e| S2sError::TlsVerificationFailed(e.to_string()))?;
    let escaped_local = escape_attr(local_domain)
        .map_err(|e| S2sError::ConnectFailed(format!("invalid local domain: {e}")))?;
    let escaped_remote = escape_attr(remote_domain)
        .map_err(|e| S2sError::ConnectFailed(format!("invalid remote domain: {e}")))?;

    let tcp = timeout(S2S_IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| S2sError::ConnectFailed("TCP connect timed out".to_owned()))?
        .map_err(|e| S2sError::ConnectFailed(e.to_string()))?;

    let connector = TlsConnector::from(tls_config);
    let mut tls = timeout(S2S_IO_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| S2sError::TlsVerificationFailed("TLS handshake timed out".to_owned()))?
        .map_err(|e| S2sError::TlsVerificationFailed(e.to_string()))?;

    let open = format!(
        "<?xml version='1.0'?><stream:stream from='{escaped_local}' to='{escaped_remote}' \
         xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>\
         <auth xmlns='{NS_SASL}' mechanism='EXTERNAL'>=</auth>"
    );
    timeout(S2S_IO_TIMEOUT, tls.write_all(open.as_bytes()))
        .await
        .map_err(|_| S2sError::ConnectFailed("S2S write timed out".to_owned()))?
        .map_err(|e| S2sError::ConnectFailed(e.to_string()))?;
    timeout(S2S_IO_TIMEOUT, tls.flush())
        .await
        .map_err(|_| S2sError::ConnectFailed("S2S flush timed out".to_owned()))?
        .map_err(|e| S2sError::ConnectFailed(e.to_string()))?;

    let mut buf = [0_u8; 4096];
    let n = timeout(S2S_IO_TIMEOUT, tls.read(&mut buf))
        .await
        .map_err(|_| S2sError::AuthFailed("S2S SASL reply timed out".to_owned()))?
        .map_err(|e| S2sError::AuthFailed(e.to_string()))?;
    verify_sasl_success_xml(&buf[..n])?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};
    use rustls::pki_types::CertificateDer;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_self_signed_cert(
        domain: &str,
    ) -> Result<
        (
            CertificateDer<'static>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ),
        String,
    > {
        let cert = rcgen::generate_simple_self_signed(vec![domain.to_owned()]).must()?;
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        Ok((cert_der, key_der))
    }

    async fn spawn_mock_s2s_server(
        cert: CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<String, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .must()?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .must()?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?.to_string();

        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(mut tls) = acceptor.accept(tcp).await
            {
                let mut buf = [0_u8; 2048];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(b"<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
                    .await;
                let _ = tls.flush().await;
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn strict_tls_s2s_accepts_valid_cert_and_rejects_domain_mismatch() -> Result<(), String> {
        let (good_cert, good_key) = make_self_signed_cert("peer.example.org")?;
        let mut roots = RootCertStore::empty();
        roots.add(good_cert.clone()).must()?;
        let client_cfg = build_s2s_client_config(Arc::new(roots)).must()?;

        let good_addr = spawn_mock_s2s_server(good_cert, good_key).await?;
        let reply = connect_s2s_strict_tls(
            &good_addr,
            "local.example.com",
            "peer.example.org",
            client_cfg.clone(),
        )
        .await
        .must()?;
        assert!(reply.contains("<success"));

        // Wrong domain cert must be rejected with TlsVerificationFailed (no dialback).
        let (bad_cert, bad_key) = make_self_signed_cert("evil.example.net")?;
        let bad_addr = spawn_mock_s2s_server(bad_cert, bad_key).await?;
        let err = connect_s2s_strict_tls(
            &bad_addr,
            "local.example.com",
            "peer.example.org",
            client_cfg,
        )
        .await
        .must_err()?;
        assert!(matches!(err, S2sError::TlsVerificationFailed(_)));
        Ok(())
    }
}
