//! Unified `rustls` + `aws-lc-rs` TLS configuration and live reload support.

use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::shutdown::Live;

/// ALPN protocol identifier advertised by the Direct TLS listener (port 5223).
pub const ALPN_XMPP_CLIENT: &[u8] = b"xmpp-client";

/// Errors produced while loading or constructing TLS server configurations.
#[derive(Debug)]
pub enum TlsError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse(String),
    Build(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read TLS file '{}': {source}", path.display())
            }
            Self::Parse(msg) => write!(f, "failed to parse TLS PEM: {msg}"),
            Self::Build(msg) => write!(f, "failed to build rustls ServerConfig: {msg}"),
        }
    }
}

impl Error for TlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse(_) | Self::Build(_) => None,
        }
    }
}

/// Builds a `rustls::ServerConfig` backed explicitly by `aws-lc-rs` with safe
/// default protocol versions (`prefer-post-quantum` + TLS 1.2/1.3) and optional
/// ALPN protocol identifiers.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| TlsError::Parse(format!("invalid certificate chain: {err}")))?;
    if certs.is_empty() {
        return Err(TlsError::Parse(
            "certificate PEM contains no certificates".to_string(),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| TlsError::Parse(format!("invalid private key: {err}")))?;

    let mut config = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::Build(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| TlsError::Build(err.to_string()))?;

    config.alpn_protocols = alpn.iter().map(|proto| (*proto).to_vec()).collect();
    Ok(config)
}

/// Loads certificate and private key PEM files from disk and constructs a
/// `rustls::ServerConfig`.
pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    let cert_pem = fs::read(cert_path).map_err(|source| TlsError::Io {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_pem = fs::read(key_path).map_err(|source| TlsError::Io {
        path: key_path.to_path_buf(),
        source,
    })?;
    build_server_config_from_pem(&cert_pem, &key_pem, alpn)
}

/// Live-reloadable TLS configurations for STARTTLS (5222) and Direct TLS (5223).
#[derive(Clone)]
pub struct TlsAcceptorSet {
    pub starttls: Live<Arc<ServerConfig>>,
    pub direct_tls: Live<Arc<ServerConfig>>,
}

impl TlsAcceptorSet {
    /// Builds both STARTTLS and Direct TLS (`ALPN: xmpp-client`) server configs
    /// from PEM slices.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let starttls_cfg = build_server_config_from_pem(cert_pem, key_pem, &[])?;
        let direct_cfg = build_server_config_from_pem(cert_pem, key_pem, &[ALPN_XMPP_CLIENT])?;
        Ok(Self {
            starttls: Live::new(Arc::new(starttls_cfg)),
            direct_tls: Live::new(Arc::new(direct_cfg)),
        })
    }

    /// Loads both STARTTLS and Direct TLS (`ALPN: xmpp-client`) server configs
    /// from disk.
    pub fn from_files(cert_path: &Path, key_path: &Path) -> Result<Self, TlsError> {
        let cert_pem = fs::read(cert_path).map_err(|source| TlsError::Io {
            path: cert_path.to_path_buf(),
            source,
        })?;
        let key_pem = fs::read(key_path).map_err(|source| TlsError::Io {
            path: key_path.to_path_buf(),
            source,
        })?;
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Atomically reloads both TLS configurations outside the lock.
    pub fn reload_from_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), TlsError> {
        let cert_pem = fs::read(cert_path).map_err(|source| TlsError::Io {
            path: cert_path.to_path_buf(),
            source,
        })?;
        let key_pem = fs::read(key_path).map_err(|source| TlsError::Io {
            path: key_path.to_path_buf(),
            source,
        })?;
        let starttls_cfg = build_server_config_from_pem(&cert_pem, &key_pem, &[])?;
        let direct_cfg = build_server_config_from_pem(&cert_pem, &key_pem, &[ALPN_XMPP_CLIENT])?;
        self.starttls.swap(Arc::new(starttls_cfg));
        self.direct_tls.swap(Arc::new(direct_cfg));
        Ok(())
    }

    /// Returns a `TlsAcceptor` snapshot for STARTTLS (port 5222).
    pub fn starttls_acceptor(&self) -> TlsAcceptor {
        let cfg = self.starttls.get();
        TlsAcceptor::from(Arc::clone(&*cfg))
    }

    /// Returns a `TlsAcceptor` snapshot for Direct TLS (port 5223).
    pub fn direct_tls_acceptor(&self) -> TlsAcceptor {
        let cfg = self.direct_tls.get();
        TlsAcceptor::from(Arc::clone(&*cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    fn generate_self_signed(
        host: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, CertificateDer<'static>), String> {
        let certified = rcgen::generate_simple_self_signed(vec![host.to_string()]).must()?;
        let cert_pem = certified.cert.pem().into_bytes();
        let key_pem = certified.signing_key.serialize_pem().into_bytes();
        let cert_der = certified.cert.der().clone();
        Ok((cert_pem, key_pem, cert_der))
    }

    fn build_client_config(
        root_cert: CertificateDer<'static>,
        alpn: &[&[u8]],
    ) -> Result<ClientConfig, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root_cert).must()?;
        let mut cfg = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .must()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| (*p).to_vec()).collect();
        Ok(cfg)
    }

    #[tokio::test]
    async fn direct_tls_negotiates_xmpp_client_alpn() -> Result<(), String> {
        let (cert_pem, key_pem, cert_der) = generate_self_signed("localhost")?;
        let acceptors = TlsAcceptorSet::from_pem(&cert_pem, &key_pem).must()?;
        let server_acceptor = acceptors.direct_tls_acceptor();

        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.must()?;
            let mut tls = server_acceptor.accept(tcp).await.must()?;
            let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
            let mut buf = [0_u8; 4];
            tls.read_exact(&mut buf).await.must()?;
            tls.write_all(&buf).await.must()?;
            tls.flush().await.must()?;
            Ok::<_, String>(alpn)
        });

        let client_cfg = build_client_config(cert_der, &[ALPN_XMPP_CLIENT])?;
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.must()?;
        let server_name = ServerName::try_from("localhost").must()?;
        let mut tls = connector.connect(server_name, tcp).await.must()?;

        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_XMPP_CLIENT));
        tls.write_all(b"ping").await.must()?;
        tls.flush().await.must()?;
        let mut reply = [0_u8; 4];
        tls.read_exact(&mut reply).await.must()?;
        assert_eq!(&reply, b"ping");

        let server_alpn = server_task.await.must()??;
        assert_eq!(server_alpn.as_deref(), Some(ALPN_XMPP_CLIENT));
        Ok(())
    }

    #[test]
    fn live_reload_replaces_server_config() -> Result<(), String> {
        let (cert1, key1, _) = generate_self_signed("one.example")?;
        let (cert2, key2, _) = generate_self_signed("two.example")?;
        let acceptors = TlsAcceptorSet::from_pem(&cert1, &key1).must()?;
        let before = Arc::as_ptr(&acceptors.direct_tls.get());

        let tmp = tempfile::tempdir().must()?;
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        fs::write(&cert_path, &cert2).must()?;
        fs::write(&key_path, &key2).must()?;

        acceptors.reload_from_files(&cert_path, &key_path).must()?;
        let after = Arc::as_ptr(&acceptors.direct_tls.get());
        assert_ne!(before, after);
        Ok(())
    }
}
