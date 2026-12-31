//! Inter-node mTLS stanza forwarding backed exclusively by `rustls` + `aws-lc-rs`.
//!
//! Active sessions and presence remain strictly in local node memory (never in
//! Raft). Remote stanzas are forwarded over bounded mTLS links with timeouts;
//! callers fall back to `hiqlite` offline storage when forwarding fails.

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::jid::{BareJid, Jid};
use crate::router::Router;

/// Bounded queue capacity for outbound frames to each peer node.
pub const RPC_QUEUE_CAPACITY: usize = 256;

/// Hard upper bound for a single length-prefixed inter-node RPC frame (128 KiB).
pub const MAX_RPC_FRAME_BYTES: usize = 128 * 1024;

/// Maximum concurrent inbound mTLS peer connections accepted by the RPC server.
pub const MAX_RPC_CONCURRENT_PEERS: usize = 64;

/// Maximum duration allowed for an inbound mTLS RPC handshake.
const RPC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum idle duration between frames on an inbound RPC connection.
const RPC_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Backoff delay before attempting to reconnect a dropped peer link.
const RPC_RECONNECT_BACKOFF: Duration = Duration::from_millis(50);

/// JSON-encoded stanza forwarding envelope sent between cluster nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardFrame {
    pub target_jid: String,
    pub stanza_xml: String,
}

/// Errors produced by inter-node mTLS RPC setup or forwarding.
#[derive(Debug)]
pub enum RpcError {
    Tls(String),
    Io(std::io::Error),
    Codec(String),
    FrameTooLarge(usize),
    Timeout,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(msg) => write!(f, "cluster mTLS error: {msg}"),
            Self::Io(err) => write!(f, "cluster RPC I/O error: {err}"),
            Self::Codec(msg) => write!(f, "cluster RPC codec error: {msg}"),
            Self::FrameTooLarge(len) => {
                write!(
                    f,
                    "cluster RPC frame length {len} exceeds {MAX_RPC_FRAME_BYTES}"
                )
            }
            Self::Timeout => f.write_str("cluster RPC timed out"),
        }
    }
}

impl Error for RpcError {}

/// Builds an mTLS `rustls::ServerConfig` backed explicitly by `aws-lc-rs`,
/// requiring valid client certificates signed by `ca_pem`.
pub fn build_mtls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<ServerConfig, RpcError> {
    let certs = parse_certs(cert_pem)?;
    let key = parse_key(key_pem)?;
    let roots = parse_roots(ca_pem)?;
    let provider = Arc::new(aws_lc_rs::default_provider());

    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|err| RpcError::Tls(format!("failed to build client verifier: {err}")))?;

    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| RpcError::Tls(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|err| RpcError::Tls(err.to_string()))
}

/// Builds an mTLS `rustls::ClientConfig` backed explicitly by `aws-lc-rs`.
pub fn build_mtls_client_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<ClientConfig, RpcError> {
    let certs = parse_certs(cert_pem)?;
    let key = parse_key(key_pem)?;
    let roots = parse_roots(ca_pem)?;
    let provider = Arc::new(aws_lc_rs::default_provider());

    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| RpcError::Tls(err.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|err| RpcError::Tls(err.to_string()))
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, RpcError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| RpcError::Tls(format!("invalid certificate PEM: {err}")))?;
    if certs.is_empty() {
        return Err(RpcError::Tls("empty certificate PEM".to_string()));
    }
    Ok(certs)
}

fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, RpcError> {
    PrivateKeyDer::from_pem_slice(pem)
        .map_err(|err| RpcError::Tls(format!("invalid private key PEM: {err}")))
}

fn parse_roots(pem: &[u8]) -> Result<RootCertStore, RpcError> {
    let mut store = RootCertStore::empty();
    for cert in parse_certs(pem)? {
        store
            .add(cert)
            .map_err(|err| RpcError::Tls(format!("invalid CA certificate: {err}")))?;
    }
    Ok(store)
}

/// Encodes a [`ForwardFrame`] with a 4-byte big-endian length prefix.
pub fn encode_frame(frame: &ForwardFrame) -> Result<Vec<u8>, RpcError> {
    let payload = serde_json::to_vec(frame).map_err(|err| RpcError::Codec(err.to_string()))?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(RpcError::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| RpcError::FrameTooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Reads and decodes a single length-prefixed [`ForwardFrame`].
pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ForwardFrame>, RpcError> {
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(RpcError::Io(err)),
    }
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > MAX_RPC_FRAME_BYTES {
        return Err(RpcError::FrameTooLarge(len));
    }
    let mut payload = vec![0_u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(RpcError::Io)?;
    let frame: ForwardFrame =
        serde_json::from_slice(&payload).map_err(|err| RpcError::Codec(err.to_string()))?;
    Ok(Some(frame))
}

/// Spawns the inter-node mTLS RPC receiver that delivers incoming stanzas
/// directly to the local [`Router`]. Enforces a concurrency cap and handshake/read timeouts.
pub fn spawn_rpc_server(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    router: Arc<Router>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    let peer_limit = Arc::new(Semaphore::new(MAX_RPC_CONCURRENT_PEERS));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (tcp, peer) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "cluster RPC accept failed");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&peer_limit).try_acquire_owned() else {
                        tracing::warn!(peer = %peer, "cluster RPC max concurrent peers reached; dropping");
                        drop(tcp);
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let router = Arc::clone(&router);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(mut tls)) =
                            timeout(RPC_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                        else {
                            tracing::debug!(peer = %peer, "cluster mTLS handshake failed or timed out");
                            return;
                        };
                        while let Ok(Ok(Some(frame))) =
                            timeout(RPC_READ_TIMEOUT, read_frame(&mut tls)).await
                        {
                            let delivered = deliver_local(&router, &frame);
                            let ack = if delivered > 0 { b"1" } else { b"0" };
                            if tls.write_all(ack).await.is_err() || tls.flush().await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    })
}

fn deliver_local(router: &Router, frame: &ForwardFrame) -> usize {
    let Ok(target) = Jid::parse(&frame.target_jid) else {
        return 0;
    };
    match target {
        Jid::Full(full) => {
            if router.send_to_full(&full, frame.stanza_xml.clone()) {
                1
            } else {
                router.send_to_bare(&full.to_bare(), frame.stanza_xml.clone())
            }
        }
        Jid::Bare(bare) => router.send_to_bare(&bare, frame.stanza_xml.clone()),
    }
}

struct QueuedRpc {
    encoded: Vec<u8>,
    ack_tx: oneshot::Sender<bool>,
}

/// Outbound mTLS forwarder maintaining one persistent pooled connection per peer
/// fed by a bounded `mpsc` queue (`RPC_QUEUE_CAPACITY`) with reconnect backoff.
#[derive(Clone)]
pub struct ClusterForwarder {
    peers: Vec<mpsc::Sender<QueuedRpc>>,
    rpc_timeout: Duration,
}

impl ClusterForwarder {
    pub fn new(
        peers: Vec<(SocketAddr, ServerName<'static>)>,
        client_config: Arc<ClientConfig>,
        rpc_timeout: Duration,
    ) -> Self {
        let connector = TlsConnector::from(client_config);
        let senders = peers
            .into_iter()
            .map(|(addr, server_name)| {
                let (tx, rx) = mpsc::channel(RPC_QUEUE_CAPACITY);
                tokio::spawn(run_peer_worker(
                    addr,
                    server_name,
                    connector.clone(),
                    rx,
                    rpc_timeout,
                ));
                tx
            })
            .collect();
        Self {
            peers: senders,
            rpc_timeout,
        }
    }

    /// Forwards a stanza to peers over pooled mTLS links within `rpc_timeout`.
    /// Returns the number of remote deliveries acknowledged (`0` means caller
    /// should fall back to offline storage).
    pub async fn forward(&self, target: &BareJid, stanza_xml: &str) -> usize {
        let frame = ForwardFrame {
            target_jid: target.as_str().to_string(),
            stanza_xml: stanza_xml.to_string(),
        };
        let Ok(encoded) = encode_frame(&frame) else {
            return 0;
        };

        let mut delivered = 0_usize;
        for tx in &self.peers {
            let (ack_tx, ack_rx) = oneshot::channel();
            let item = QueuedRpc {
                encoded: encoded.clone(),
                ack_tx,
            };
            if tx.try_send(item).is_err() {
                continue;
            }
            if let Ok(Ok(true)) = timeout(self.rpc_timeout, ack_rx).await {
                delivered += 1;
            }
        }
        delivered
    }
}

async fn run_peer_worker(
    addr: SocketAddr,
    server_name: ServerName<'static>,
    connector: TlsConnector,
    mut rx: mpsc::Receiver<QueuedRpc>,
    rpc_timeout: Duration,
) {
    let mut conn: Option<ClientTlsStream<TcpStream>> = None;

    while let Some(item) = rx.recv().await {
        let mut acked = false;
        for attempt in 0..2 {
            if conn.is_none() {
                if attempt > 0 {
                    tokio::time::sleep(RPC_RECONNECT_BACKOFF).await;
                }
                let connect_fut = async {
                    let tcp = TcpStream::connect(addr).await.map_err(RpcError::Io)?;
                    connector
                        .connect(server_name.clone(), tcp)
                        .await
                        .map_err(RpcError::Io)
                };
                match timeout(rpc_timeout, connect_fut).await {
                    Ok(Ok(stream)) => conn = Some(stream),
                    _ => continue,
                }
            }

            if let Some(ref mut stream) = conn {
                let io_fut = async {
                    stream
                        .write_all(&item.encoded)
                        .await
                        .map_err(RpcError::Io)?;
                    stream.flush().await.map_err(RpcError::Io)?;
                    let mut ack = [0_u8; 1];
                    stream.read_exact(&mut ack).await.map_err(RpcError::Io)?;
                    Ok::<bool, RpcError>(ack[0] == b'1')
                };
                match timeout(rpc_timeout, io_fut).await {
                    Ok(Ok(ok)) => {
                        acked = ok;
                        break;
                    }
                    _ => {
                        conn = None;
                    }
                }
            }
        }
        let _ = item.ack_tx.send(acked);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jid::FullJid;
    use crate::router::OutboundFrame;
    use crate::test_support::Must;

    type MtlsBundle = (Vec<u8>, Vec<u8>, Vec<u8>);

    fn make_mtls_bundle() -> Result<MtlsBundle, String> {
        let certified =
            rcgen::generate_simple_self_signed(vec!["node2.local".to_string()]).must()?;
        let cert_pem = certified.cert.pem().into_bytes();
        let key_pem = certified.signing_key.serialize_pem().into_bytes();
        // Self-signed CA == leaf cert for local mTLS loopback test.
        Ok((cert_pem.clone(), key_pem, cert_pem))
    }

    #[tokio::test]
    async fn cross_node_mtls_forwarding_delivers_to_remote_router() -> Result<(), String> {
        let (cert_pem, key_pem, ca_pem) = make_mtls_bundle()?;
        let server_cfg = Arc::new(build_mtls_server_config(&cert_pem, &key_pem, &ca_pem).must()?);
        let client_cfg = Arc::new(build_mtls_client_config(&cert_pem, &key_pem, &ca_pem).must()?);

        // Node 2 hosts bob@example.com/phone in its local memory router.
        let node2_router = Arc::new(Router::new());
        let bob_full = FullJid::parse("bob@example.com/phone").must()?;
        let bob_bare = bob_full.to_bare();
        let (_bob_h, mut bob_rx) = node2_router.register(bob_full);

        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let node2_addr = listener.local_addr().must()?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv = spawn_rpc_server(listener, server_cfg, Arc::clone(&node2_router), stop_rx);

        // Node 1 forwards a message for bob over mTLS.
        let server_name = ServerName::try_from("node2.local").must()?.to_owned();
        let forwarder = ClusterForwarder::new(
            vec![(node2_addr, server_name)],
            client_cfg,
            Duration::from_secs(3),
        );

        let xml = "<message from=\"alice@example.com/a1\" to=\"bob@example.com\"><body>hi across nodes</body></message>";
        let delivered = forwarder.forward(&bob_bare, xml).await;
        assert_eq!(delivered, 1);

        let frame = bob_rx.try_recv().must()?;
        assert_eq!(frame, OutboundFrame::Stanza(xml.to_string()));

        let _ = stop_tx.send(true);
        let _ = srv.await;
        Ok(())
    }
}
