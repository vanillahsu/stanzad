//! Minimal RFC 7395 XMPP over WebSocket (`/xmpp-websocket`, subprotocol `xmpp`)
//! adapter reusing the bounded `XmlReader`, SCRAM-SHA-256, and `Router`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::handlers::sm::{NS_SM, SmSession, persist_sessions_to_offline};
use crate::handlers::{HandlerContext, NS_BIND, NS_SASL};
use crate::jid::BareJid;
use crate::sasl::{self, Mechanism, ScramServer};
use crate::session::{
    PrebindResumeOutcome, StreamReader, TransportMode, run_bound_transport, try_resume_prebind,
};
use crate::xml::{MAX_STANZA_BYTES, XmlError, XmlReader, XmlWriter};

/// RFC 7395 framing namespace.
pub const NS_FRAMING: &str = "urn:ietf:params:xml:ns:xmpp-framing";
/// Required WebSocket subprotocol.
pub const WS_SUBPROTOCOL: &str = "xmpp";
/// RFC 6455 accept-key GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum HTTP upgrade request size.
const MAX_UPGRADE_BYTES: usize = 8192;
/// Idle read timeout during HTTP upgrade and pre-authentication negotiation.
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Parsed WebSocket upgrade headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    pub path: String,
    pub key: String,
    pub has_xmpp_subprotocol: bool,
}

/// Computes `Sec-WebSocket-Accept` per RFC 6455 §4.2.2.
pub fn compute_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(sha1.as_ref())
}

/// Parses an HTTP/1.1 WebSocket upgrade request.
pub fn parse_upgrade_request(raw: &str) -> Option<UpgradeRequest> {
    let mut lines = raw.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if method != "GET" {
        return None;
    }

    let mut key: Option<String> = None;
    let mut has_upgrade = false;
    let mut has_xmpp = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let val = val.trim();
        match lower.as_str() {
            "upgrade" if val.eq_ignore_ascii_case("websocket") => has_upgrade = true,
            "sec-websocket-key" if !val.is_empty() => key = Some(val.to_string()),
            "sec-websocket-protocol"
                if val
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case(WS_SUBPROTOCOL)) =>
            {
                has_xmpp = true;
            }
            _ => {}
        }
    }

    if !has_upgrade {
        return None;
    }
    Some(UpgradeRequest {
        path: path.to_string(),
        key: key?,
        has_xmpp_subprotocol: has_xmpp,
    })
}

/// Reads an HTTP/1.1 WebSocket upgrade request and writes `101 Switching Protocols`
/// if `path` matches `expected_path` and subprotocol `xmpp` is offered.
pub async fn accept_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected_path: &str,
) -> Result<(), &'static str> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0_u8; 1024];
    loop {
        let n = timeout(WS_HANDSHAKE_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| "upgrade timed out")?
            .map_err(|_| "io error")?;
        if n == 0 {
            return Err("eof during upgrade");
        }
        if buf.len().saturating_add(n) > MAX_UPGRADE_BYTES {
            return Err("upgrade request too large");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let raw = std::str::from_utf8(&buf).map_err(|_| "invalid utf8")?;
    let Some(req) = parse_upgrade_request(raw) else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("invalid upgrade request");
    };
    if req.path != expected_path {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        return Err("path mismatch");
    }
    if !req.has_xmpp_subprotocol {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("xmpp subprotocol mismatch");
    }

    let accept = compute_accept_key(&req.key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Sec-WebSocket-Protocol: {WS_SUBPROTOCOL}\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|_| "write failed")?;
    stream.flush().await.map_err(|_| "flush failed")?;
    Ok(())
}

/// Writes a single unmasked RFC 6455 text frame (server -> client) with the
/// default bounded write timeout.
pub async fn write_text_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    text: &str,
) -> Result<(), std::io::Error> {
    write_text_frame_with_timeout(writer, text, crate::handlers::DEFAULT_WRITE_TIMEOUT).await
}

/// Decoded RFC 6455 frame returned by [`read_ws_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Bounded RFC 6455 fragmented text-frame reassembly buffer.
#[derive(Debug, Default)]
pub struct WsFragmentBuf {
    in_progress: bool,
    buf: Vec<u8>,
}

/// Ensures standalone RFC 7395 stanza frames (`<message>`, `<iq>`, `<presence>`)
/// declare `xmlns="jabber:client"` on the root element when no default `xmlns` is present.
pub fn ensure_ws_xmlns(xml: &str) -> String {
    let trimmed = xml.trim_start();
    let Some(rest) = trimmed.strip_prefix('<') else {
        return xml.to_string();
    };
    let tag_end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(rest.len());
    let name = &rest[..tag_end];
    if name != "message" && name != "iq" && name != "presence" {
        return xml.to_string();
    }
    let Some(open_end) = rest.find('>') else {
        return xml.to_string();
    };
    let header = &rest[..open_end];
    if header.contains(" xmlns=\"") || header.contains(" xmlns='") {
        return xml.to_string();
    }
    let insert_at = (xml.len() - trimmed.len()) + 1 + tag_end;
    let mut out = String::with_capacity(xml.len() + 22);
    out.push_str(&xml[..insert_at]);
    out.push_str(" xmlns=\"jabber:client\"");
    out.push_str(&xml[insert_at..]);
    out
}

/// Formats a standalone RFC 7395 `<stream:error>` frame (valid XML with
/// `xmlns:stream` and no trailing `</stream:stream>`).
pub fn ws_stream_error_xml(condition: &str) -> String {
    format!(
        "<stream:error xmlns:stream=\"http://etherx.jabber.org/streams\">\
         <{condition} xmlns=\"urn:ietf:params:xml:ns:xmpp-streams\"/></stream:error>"
    )
}

/// Writes an unmasked RFC 6455 frame with an arbitrary opcode (server -> client).
pub async fn write_ws_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F)); // FIN + opcode
    if payload.len() <= 125 {
        header.push(u8::try_from(payload.len()).unwrap_or(125));
    } else if payload.len() <= usize::from(u16::MAX) {
        header.push(126);
        let len16 = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        header.extend_from_slice(&len16.to_be_bytes());
    } else {
        header.push(127);
        let len64 = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        header.extend_from_slice(&len64.to_be_bytes());
    }
    match timeout(write_timeout, async {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
        writer.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "websocket write timed out",
        )),
    }
}

/// Writes a single unmasked RFC 6455 text frame (server -> client) with an
/// explicit per-write timeout.
pub async fn write_text_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    text: &str,
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    write_ws_frame_with_timeout(writer, 0x01, text.as_bytes(), write_timeout).await
}

/// Writes an unmasked RFC 6455 Pong frame (opcode `0x0A`) echoing `payload`.
pub async fn write_pong_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    let bounded = &payload[..payload.len().min(125)];
    write_ws_frame_with_timeout(writer, 0x0A, bounded, write_timeout).await
}

/// Writes an unmasked RFC 6455 Close frame (opcode `0x08`) with a 2-byte status code.
pub async fn write_close_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status_code: u16,
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    write_ws_frame_with_timeout(writer, 0x08, &status_code.to_be_bytes(), write_timeout).await
}

/// Error returned by [`read_ws_frame`] distinguishing transport I/O failures
/// (which trigger XEP-0198 hibernation) from protocol/framing errors (which
/// emit `<stream:error/>` and do not hibernate).
#[derive(Debug)]
pub enum WsReadError {
    /// Transport I/O error or unexpected EOF mid-frame.
    Io(std::io::Error),
    /// Framing, length, control-frame, UTF-8, opcode, or policy violation.
    Protocol(XmlError),
}

impl std::fmt::Display for WsReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "websocket i/o error: {err}"),
            Self::Protocol(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WsReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Protocol(err) => Some(err),
        }
    }
}

/// Reads a single RFC 6455 client->server frame with `FIN=0` + continuation
/// reassembly bounded by [`MAX_STANZA_BYTES`]. Enforces RFC 6455 §5.1 masking.
/// Control frames (`Ping`/`Pong`/`Close`) are returned immediately even when
/// interleaved inside a fragmented text message.
pub async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    frag: &mut WsFragmentBuf,
) -> Result<Option<WsFrame>, WsReadError> {
    read_ws_frame_inner(reader, frag, true).await
}

async fn read_ws_frame_inner<R: AsyncRead + Unpin>(
    reader: &mut R,
    frag: &mut WsFragmentBuf,
    require_masked: bool,
) -> Result<Option<WsFrame>, WsReadError> {
    loop {
        let mut hdr = [0_u8; 2];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(WsReadError::Io(err)),
        }

        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;
        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0_u8; 2];
                reader.read_exact(&mut ext).await.map_err(WsReadError::Io)?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                reader.read_exact(&mut ext).await.map_err(WsReadError::Io)?;
                usize::try_from(u64::from_be_bytes(ext)).unwrap_or(usize::MAX)
            }
            _ => {
                return Err(WsReadError::Protocol(XmlError::MalformedXml(
                    "invalid ws length".to_string(),
                )));
            }
        };

        // RFC 6455 §5.5: control frames must have payload <= 125 bytes and FIN=1.
        let is_control = (opcode & 0x08) != 0;
        if is_control && (!fin || payload_len > 125) {
            return Err(WsReadError::Protocol(XmlError::MalformedXml(
                "invalid websocket control frame".to_string(),
            )));
        }

        if payload_len > MAX_STANZA_BYTES {
            return Err(WsReadError::Protocol(XmlError::PolicyViolation(
                "websocket frame exceeds limit",
            )));
        }

        // RFC 6455 §5.1: a server MUST close the connection upon receiving an unmasked client frame.
        if require_masked && !masked {
            return Err(WsReadError::Protocol(XmlError::MalformedXml(
                "unmasked client websocket frame".to_string(),
            )));
        }

        let mut mask = [0_u8; 4];
        if masked {
            reader
                .read_exact(&mut mask)
                .await
                .map_err(WsReadError::Io)?;
        }

        let mut data = vec![0_u8; payload_len];
        reader
            .read_exact(&mut data)
            .await
            .map_err(WsReadError::Io)?;
        if masked {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }

        match opcode {
            0x08 => return Ok(Some(WsFrame::Close)),
            0x09 => return Ok(Some(WsFrame::Ping(data))),
            0x0A => return Ok(Some(WsFrame::Pong(data))),
            0x01 => {
                if frag.in_progress {
                    return Err(WsReadError::Protocol(XmlError::MalformedXml(
                        "unexpected text frame during fragmentation".to_string(),
                    )));
                }
                if fin {
                    let text = String::from_utf8(data).map_err(|_| {
                        WsReadError::Protocol(XmlError::MalformedXml(
                            "non-utf8 websocket frame".into(),
                        ))
                    })?;
                    return Ok(Some(WsFrame::Text(text)));
                }
                frag.in_progress = true;
                frag.buf = data;
            }
            0x00 => {
                if !frag.in_progress {
                    return Err(WsReadError::Protocol(XmlError::MalformedXml(
                        "unexpected continuation frame".to_string(),
                    )));
                }
                if frag.buf.len().saturating_add(data.len()) > MAX_STANZA_BYTES {
                    frag.in_progress = false;
                    frag.buf.clear();
                    return Err(WsReadError::Protocol(XmlError::PolicyViolation(
                        "fragmented websocket message exceeds limit",
                    )));
                }
                frag.buf.extend_from_slice(&data);
                if fin {
                    frag.in_progress = false;
                    let completed = std::mem::take(&mut frag.buf);
                    let text = String::from_utf8(completed).map_err(|_| {
                        WsReadError::Protocol(XmlError::MalformedXml(
                            "non-utf8 websocket frame".into(),
                        ))
                    })?;
                    return Ok(Some(WsFrame::Text(text)));
                }
            }
            _ => {
                return Err(WsReadError::Protocol(XmlError::MalformedXml(format!(
                    "unsupported websocket opcode {opcode:#x}"
                ))));
            }
        }
    }
}

/// Reads a single unmasked RFC 6455 text frame (server -> client) for test
/// clients, rejecting frames over [`MAX_STANZA_BYTES`]. Returns `Ok(None)` on
/// Close frame or EOF.
pub async fn read_text_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, XmlError> {
    let mut frag = WsFragmentBuf::default();
    loop {
        match read_ws_frame_inner(reader, &mut frag, false).await {
            Ok(Some(WsFrame::Text(text))) => return Ok(Some(text)),
            Ok(Some(WsFrame::Close) | None) => return Ok(None),
            Ok(Some(WsFrame::Ping(_) | WsFrame::Pong(_))) => {}
            Err(WsReadError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(WsReadError::Io(err)) => return Err(XmlError::MalformedXml(err.to_string())),
            Err(WsReadError::Protocol(err)) => return Err(err),
        }
    }
}

/// Spawns the production WebSocket C2S accept loop with optional HAProxy PROXY
/// protocol v2 resolution (`proxy_enabled`, `trusted_proxies`, `proxy_timeout`)
/// applied before the HTTP/1.1 WebSocket upgrade handshake.
#[allow(clippy::too_many_arguments)]
pub fn spawn_ws_listener(
    listener: tokio::net::TcpListener,
    ws_path: String,
    ctx: Arc<HandlerContext>,
    conn_limit: Arc<tokio::sync::Semaphore>,
    proxy_enabled: bool,
    trusted_proxies: crate::proxy_proto::TrustedProxies,
    proxy_timeout: Duration,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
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
                    let (mut stream, peer_addr) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "WebSocket C2S accept failed");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        tracing::warn!(peer = %peer_addr, "max_connections reached; dropping WebSocket connection");
                        drop(stream);
                        continue;
                    };
                    let path = ws_path.clone();
                    let c = Arc::clone(&ctx);
                    let trusted = trusted_proxies.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let client_addr = match crate::proxy_proto::resolve_client_addr(
                            &mut stream,
                            peer_addr,
                            proxy_enabled,
                            &trusted,
                            proxy_timeout,
                        )
                        .await
                        {
                            Ok(addr) => addr,
                            Err(err) => {
                                tracing::debug!(
                                    peer = %peer_addr,
                                    error = %err,
                                    "rejected WebSocket connection during PROXY protocol v2 check"
                                );
                                return;
                            }
                        };
                        handle_ws_connection_with_peer(stream, client_addr, &path, c).await;
                    });
                }
            }
        }
    })
}

/// Handles an RFC 7395 XMPP-over-WebSocket connection using loopback as fallback
/// peer address (convenience wrapper for unit/integration tests without a peer addr).
pub async fn handle_ws_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    expected_path: &str,
    ctx: Arc<HandlerContext>,
) {
    handle_ws_connection_with_peer(
        stream,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        expected_path,
        ctx,
    )
    .await;
}

/// Handles an RFC 7395 XMPP-over-WebSocket connection through `Open -> SASL -> Bind/Resume -> Bound`,
/// propagating the real client `peer_addr` (for rate limiting and audit logging) and
/// sharing the exact XEP-0198 SM state machine with TCP TLS (`TransportMode::WebSocket`).
pub async fn handle_ws_connection_with_peer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    peer_addr: SocketAddr,
    expected_path: &str,
    ctx: Arc<HandlerContext>,
) {
    if accept_upgrade(&mut stream, expected_path).await.is_err() {
        return;
    }

    let mut scram_in_progress: Option<(
        ScramServer,
        BareJid,
        bool,
        Option<crate::auth::RateLimitGuard>,
        u64,
    )> = None;
    let mut authed_bare: Option<BareJid> = None;
    let mut authed_epoch: u64 = 0;
    let mut ws_frag = WsFragmentBuf::default();

    // Pre-bind loop: <open/>, SCRAM-SHA-256 auth, Resource Bind or XEP-0198 <resume/>.
    let (full_jid, handle, rx, resume_init) = loop {
        let frame = match timeout(
            WS_HANDSHAKE_TIMEOUT,
            read_ws_frame(&mut stream, &mut ws_frag),
        )
        .await
        {
            Ok(Ok(Some(WsFrame::Text(f)))) => f,
            Ok(Ok(Some(WsFrame::Ping(payload)))) => {
                if write_pong_frame_with_timeout(&mut stream, &payload, ctx.write_timeout)
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
            Ok(Ok(Some(WsFrame::Pong(_)))) => continue,
            Ok(Ok(Some(WsFrame::Close))) => {
                let _ = write_close_frame_with_timeout(&mut stream, 1000, ctx.write_timeout).await;
                let _ = stream.shutdown().await;
                return;
            }
            Ok(Ok(None)) | Ok(Err(WsReadError::Io(_))) | Err(_) => {
                return;
            }
            Ok(Err(WsReadError::Protocol(XmlError::PolicyViolation(_)))) => {
                let err_xml = ws_stream_error_xml("policy-violation");
                let _ = write_text_frame(&mut stream, &err_xml).await;
                let _ = write_text_frame(
                    &mut stream,
                    "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>",
                )
                .await;
                let _ = write_close_frame_with_timeout(&mut stream, 1009, ctx.write_timeout).await;
                let _ = stream.shutdown().await;
                return;
            }
            Ok(Err(WsReadError::Protocol(XmlError::MalformedXml(_)))) => {
                let err_xml = ws_stream_error_xml("not-well-formed");
                let _ = write_text_frame(&mut stream, &err_xml).await;
                let _ = write_text_frame(
                    &mut stream,
                    "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>",
                )
                .await;
                let _ = write_close_frame_with_timeout(&mut stream, 1002, ctx.write_timeout).await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        let Ok(el) = parse_standalone_element(&frame) else {
            let err_xml = ws_stream_error_xml("not-well-formed");
            let _ = write_text_frame(&mut stream, &err_xml).await;
            let _ =
                write_text_frame(&mut stream, &format!("<close xmlns=\"{NS_FRAMING}\"/>")).await;
            return;
        };

        match (el.name.as_str(), el.namespace.as_str()) {
            ("open", NS_FRAMING) => {
                let id = random_hex();
                let open = format!(
                    "<open xmlns=\"{NS_FRAMING}\" from=\"{}\" id=\"{id}\" version=\"1.0\"/>",
                    ctx.domain.as_str()
                );
                if write_text_frame(&mut stream, &open).await.is_err() {
                    return;
                }
                let features = if authed_bare.is_none() {
                    format!(
                        "<stream:features xmlns:stream=\"http://etherx.jabber.org/streams\">\
                         <mechanisms xmlns=\"{NS_SASL}\"><mechanism>SCRAM-SHA-256</mechanism></mechanisms>\
                         </stream:features>"
                    )
                } else {
                    let mut inner = format!("<bind xmlns=\"{NS_BIND}\"/>");
                    if ctx.services.sm_registry.is_some() {
                        inner.push_str("<sm xmlns=\"urn:xmpp:sm:3\"/>");
                        inner.push_str("<csi xmlns=\"urn:xmpp:csi:0\"/>");
                    }
                    format!(
                        "<stream:features xmlns:stream=\"http://etherx.jabber.org/streams\">\
                         {inner}</stream:features>"
                    )
                };
                if write_text_frame(&mut stream, &features).await.is_err() {
                    return;
                }
            }
            ("auth", NS_SASL) if authed_bare.is_none() => {
                if el.attr("mechanism") != Some("SCRAM-SHA-256") {
                    let _ = write_text_frame(
                        &mut stream,
                        &format!("<failure xmlns=\"{NS_SASL}\"><invalid-mechanism/></failure>"),
                    )
                    .await;
                    continue;
                }
                let Ok(decoded) = BASE64.decode(el.text().trim()) else {
                    return;
                };
                let Ok(msg) = std::str::from_utf8(&decoded) else {
                    return;
                };
                let Ok(cf) = sasl::parse_client_first(msg) else {
                    let _ = write_text_frame(
                        &mut stream,
                        &format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>"),
                    )
                    .await;
                    continue;
                };
                let jid_str = if cf.username.contains('@') {
                    cf.username.clone()
                } else {
                    format!("{}@{}", cf.username, ctx.domain.as_str())
                };
                let Ok(bare) = BareJid::parse(&jid_str) else {
                    continue;
                };
                let rate_guard = if let Some(ref limiter) = ctx.services.auth_rate_limiter {
                    match limiter.reserve(peer_addr.ip(), bare.as_str()).await {
                        Ok(guard) => guard,
                        Err(tier) => {
                            tracing::warn!(
                                peer_ip = %peer_addr.ip(),
                                jid = %bare,
                                ?tier,
                                "WebSocket SASL login rate-limited"
                            );
                            let _ = write_text_frame(
                                &mut stream,
                                &format!(
                                    "<failure xmlns=\"{NS_SASL}\"><temporary-auth-failure/></failure>"
                                ),
                            )
                            .await;
                            let _ = write_text_frame(
                                &mut stream,
                                &format!("<close xmlns=\"{NS_FRAMING}\"/>"),
                            )
                            .await;
                            return;
                        }
                    }
                } else {
                    None
                };
                // Record auth_epoch BEFORE reading credentials (Change 18).
                let auth_epoch = ctx.router.current_auth_epoch(&bare);
                let (credential, is_dummy) = match ctx.store.get_account(&bare).await {
                    Ok(Some(account)) => (account.credential, false),
                    Ok(None) => (
                        sasl::derive_dummy_credential(
                            &ctx.services.dummy_salt_secret,
                            bare.as_str(),
                            ctx.services.dummy_scram_iterations,
                        ),
                        true,
                    ),
                    Err(err) => {
                        if let Some(guard) = rate_guard {
                            guard.refund_transient_error();
                        }
                        tracing::error!(error = %err, jid = %bare, "failed to look up account during WS SASL");
                        let _ = write_text_frame(
                            &mut stream,
                            &format!(
                                "<failure xmlns=\"{NS_SASL}\"><temporary-auth-failure/></failure>"
                            ),
                        )
                        .await;
                        continue;
                    }
                };
                let Ok((server, server_first)) =
                    ScramServer::start(Mechanism::ScramSha256, &cf, &credential, None)
                else {
                    continue;
                };
                scram_in_progress = Some((server, bare, is_dummy, rate_guard, auth_epoch));
                let ch = format!(
                    "<challenge xmlns=\"{NS_SASL}\">{}</challenge>",
                    BASE64.encode(server_first.as_bytes())
                );
                if write_text_frame(&mut stream, &ch).await.is_err() {
                    return;
                }
            }
            ("response", NS_SASL) if authed_bare.is_none() => {
                let Some((mut server, bare, is_dummy, rate_guard, auth_epoch)) =
                    scram_in_progress.take()
                else {
                    return;
                };
                let Ok(decoded) = BASE64.decode(el.text().trim()) else {
                    return;
                };
                let Ok(client_final) = std::str::from_utf8(&decoded) else {
                    return;
                };
                let Ok(server_final) = server.finish(client_final) else {
                    let _ = write_text_frame(
                        &mut stream,
                        &format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>"),
                    )
                    .await;
                    continue;
                };
                if is_dummy {
                    let _ = write_text_frame(
                        &mut stream,
                        &format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>"),
                    )
                    .await;
                    continue;
                }
                if let Some(guard) = rate_guard {
                    guard.record_success();
                }
                let ok = format!(
                    "<success xmlns=\"{NS_SASL}\">{}</success>",
                    BASE64.encode(server_final.as_bytes())
                );
                if write_text_frame(&mut stream, &ok).await.is_err() {
                    return;
                }
                authed_bare = Some(bare);
                authed_epoch = auth_epoch;
            }
            ("resume", NS_SM) => {
                let Some(ref bare) = authed_bare else {
                    continue;
                };
                let (Some(previd), Some(h_raw)) = (el.attr("previd"), el.attr("h")) else {
                    let fail = SmSession::build_failed("bad-request", None);
                    let _ = write_text_frame(&mut stream, &fail).await;
                    continue;
                };
                let Ok(client_h) = h_raw.parse::<u32>() else {
                    let fail = SmSession::build_failed("bad-request", None);
                    let _ = write_text_frame(&mut stream, &fail).await;
                    continue;
                };
                match try_resume_prebind(
                    &ctx,
                    bare,
                    previd,
                    client_h,
                    authed_epoch,
                    TransportMode::WebSocket,
                )
                .await
                {
                    PrebindResumeOutcome::Resumed {
                        full_jid,
                        handle,
                        rx,
                        init,
                    } => break (full_jid, handle, rx, Some(*init)),
                    PrebindResumeOutcome::FatalError(error_xml) => {
                        let _ = write_text_frame(&mut stream, &error_xml).await;
                        let _ = write_text_frame(
                            &mut stream,
                            &format!("<close xmlns=\"{NS_FRAMING}\"/>"),
                        )
                        .await;
                        return;
                    }
                    PrebindResumeOutcome::Failed(failed_xml) => {
                        let _ = write_text_frame(&mut stream, &failed_xml).await;
                    }
                }
            }
            ("iq", _) if el.attr("type") == Some("set") => {
                let Some(ref bare) = authed_bare else {
                    continue;
                };
                if let Some(bind_el) = el.child_ns("bind", NS_BIND) {
                    let resource = bind_el
                        .child("resource")
                        .map(|r| r.text())
                        .filter(|r| !r.is_empty())
                        .unwrap_or_else(random_hex);
                    let Ok(full) = bare.with_resource(&resource) else {
                        continue;
                    };
                    if let Some(ref reg) = ctx.services.sm_registry {
                        let hib = reg.take_hibernated_for_full_jid(&full);
                        if !hib.is_empty() {
                            let _ = persist_sessions_to_offline(
                                ctx.store.as_ref(),
                                hib,
                                ctx.muc_domain.as_deref(),
                            )
                            .await;
                        }
                    }
                    let Ok((handle, rx)) =
                        ctx.router.register_with_epoch(full.clone(), authed_epoch)
                    else {
                        let err_xml = ws_stream_error_xml("not-authorized");
                        let _ = write_text_frame(&mut stream, &err_xml).await;
                        let _ = write_text_frame(
                            &mut stream,
                            &format!("<close xmlns=\"{NS_FRAMING}\"/>"),
                        )
                        .await;
                        return;
                    };
                    let waiters = ctx.router.take_rebind_waiters(&full, handle.id());
                    for waiter in waiters {
                        let _ = timeout(Duration::from_secs(5), waiter).await;
                    }
                    let id = el.attr("id").unwrap_or("bind-1");
                    let mut w = XmlWriter::new();
                    let built = (|| -> Result<String, XmlError> {
                        w.start_element(
                            "iq",
                            &[("xmlns", "jabber:client"), ("type", "result"), ("id", id)],
                        )?;
                        w.start_element("bind", &[("xmlns", NS_BIND)])?;
                        w.start_element("jid", &[])?;
                        w.text(full.as_str())?;
                        w.end_element()?;
                        w.end_element()?;
                        w.end_element()?;
                        w.finish()
                    })();
                    let Ok(reply) = built else {
                        crate::session::abort_failed_bind(&ctx, bare, &full, handle, rx).await;
                        return;
                    };
                    if write_text_frame(&mut stream, &reply).await.is_err() {
                        crate::session::abort_failed_bind(&ctx, bare, &full, handle, rx).await;
                        return;
                    }
                    break (full, handle, rx, None);
                }
            }
            ("close", NS_FRAMING) => {
                let _ = write_text_frame(&mut stream, &format!("<close xmlns=\"{NS_FRAMING}\"/>"))
                    .await;
                return;
            }
            _ => {}
        }
    };

    let (read_half, write_half) = tokio::io::split(stream);
    run_bound_transport(
        read_half,
        write_half,
        StreamReader::new(),
        std::collections::VecDeque::new(),
        ctx,
        full_jid,
        handle,
        rx,
        peer_addr,
        resume_init,
        TransportMode::WebSocket,
    )
    .await;
}

pub(crate) fn parse_standalone_element(xml: &str) -> Result<crate::handlers::XmlElement, XmlError> {
    let mut reader = XmlReader::new();
    let events = reader.feed(xml.as_bytes(), true)?;
    let mut stack: Vec<crate::handlers::XmlElement> = Vec::new();
    let mut root = None;
    for ev in events {
        match ev {
            rxml::Event::StartElement(_, (ns, name), attrs) => {
                stack.push(crate::handlers::XmlElement {
                    namespace: ns.as_str().to_owned(),
                    name: name.as_str().to_owned(),
                    attrs: crate::handlers::collect_rxml_attrs(attrs),
                    children: Vec::new(),
                });
            }
            rxml::Event::Text(_, t) => {
                if let Some(top) = stack.last_mut() {
                    top.children
                        .push(crate::handlers::XmlNode::Text(t.as_str().to_owned()));
                }
            }
            rxml::Event::EndElement(..) => {
                if let Some(done) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent
                            .children
                            .push(crate::handlers::XmlNode::Element(done));
                    } else {
                        root = Some(done);
                    }
                }
            }
            rxml::Event::XmlDeclaration(..) => {}
        }
    }
    root.ok_or_else(|| XmlError::MalformedXml("empty websocket XML frame".to_string()))
}

fn random_hex() -> String {
    let mut raw = [0_u8; 16];
    let _ = SystemRandom::new().fill(&mut raw);
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0F));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::Router;
    use crate::store::{MemoryStore, Store, now_epoch_ms};
    use crate::test_support::Must;
    use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN};
    use aws_lc_rs::{hmac, pbkdf2};
    use std::num::NonZeroU32;
    use tokio::net::{TcpListener, TcpStream};
    use zeroize::Zeroizing;

    async fn write_masked_text_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        text: &str,
    ) -> Result<(), String> {
        let mask = [0x12_u8, 0x34, 0x56, 0x78];
        let payload = text.as_bytes();
        let mut out = Vec::with_capacity(14 + payload.len());
        out.push(0x81);
        if payload.len() <= 125 {
            out.push(0x80 | u8::try_from(payload.len()).must()?);
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&u16::try_from(payload.len()).must()?.to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        writer.write_all(&out).await.must()?;
        writer.flush().await.must()?;
        Ok(())
    }

    #[test]
    fn accept_key_matches_rfc6455_vector() {
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn websocket_client_completes_xmpp_sasl_and_bind() -> Result<(), String> {
        let store = Arc::new(MemoryStore::new());
        let alice = BareJid::parse("alice@example.com").must()?;
        let cred = sasl::generate_credential(b"pw-ws", sasl::DEFAULT_ITERATIONS).must()?;
        store
            .create_account(&alice, cred, now_epoch_ms())
            .await
            .must()?;
        let router = Arc::new(Router::new());
        let ctx = Arc::new(HandlerContext::new(
            BareJid::parse("example.com").must()?,
            store,
            Arc::clone(&router),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;
        let server_ctx = Arc::clone(&ctx);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.must()?;
            handle_ws_connection(tcp, "/xmpp-websocket", server_ctx).await;
            Ok::<(), String>(())
        });

        let mut client = TcpStream::connect(addr).await.must()?;
        let req = "GET /xmpp-websocket HTTP/1.1\r\n\
                   Host: example.com\r\n\
                   Upgrade: websocket\r\n\
                   Connection: Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                   Sec-WebSocket-Protocol: xmpp\r\n\
                   Sec-WebSocket-Version: 13\r\n\r\n";
        client.write_all(req.as_bytes()).await.must()?;
        client.flush().await.must()?;

        let mut resp = vec![0_u8; 512];
        let n = client.read(&mut resp).await.must()?;
        let resp_str = std::str::from_utf8(&resp[..n]).must()?;
        assert!(resp_str.contains("101 Switching Protocols"));
        assert!(resp_str.contains("Sec-WebSocket-Protocol: xmpp"));

        // <open/>
        write_masked_text_frame(
            &mut client,
            "<open xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\" to=\"example.com\" version=\"1.0\"/>",
        )
        .await?;
        let open_reply = read_text_frame(&mut client).await.must()?.must()?;
        assert!(open_reply.contains("<open"));
        let feat_reply = read_text_frame(&mut client).await.must()?.must()?;
        assert!(feat_reply.contains("SCRAM-SHA-256"));

        // SCRAM-SHA-256 <auth/>
        let cf_bare = "n=alice,r=wsNonce1";
        let cf = format!("n,,{cf_bare}");
        write_masked_text_frame(
            &mut client,
            &format!(
                "<auth xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\" mechanism=\"SCRAM-SHA-256\">{}</auth>",
                BASE64.encode(cf.as_bytes())
            ),
        )
        .await?;
        let ch_xml = read_text_frame(&mut client).await.must()?.must()?;
        let ch_el = parse_standalone_element(&ch_xml).must()?;
        let sf_bytes = BASE64.decode(ch_el.text().trim()).must()?;
        let sf = std::str::from_utf8(&sf_bytes).must()?;

        let mut nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;
        for f in sf.split(',') {
            if let Some(v) = f.strip_prefix("r=") {
                nonce = Some(v);
            } else if let Some(v) = f.strip_prefix("s=") {
                salt_b64 = Some(v);
            } else if let Some(v) = f.strip_prefix("i=") {
                iterations = Some(v.parse::<u32>().must()?);
            }
        }
        let salt = BASE64.decode(salt_b64.must()?).must()?;
        let mut salted = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(iterations.must()?).must()?,
            &salt,
            b"pw-ws",
            &mut *salted,
        );
        let ck = {
            let k = hmac::Key::new(hmac::HMAC_SHA256, &*salted);
            let mut out = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
            hmac::sign_to_buffer(&k, b"Client Key", &mut *out).must()?;
            out
        };
        let sk = digest(&SHA256, &*ck);
        let without_proof = format!("c=biws,r={}", nonce.must()?);
        let auth_msg = format!("{cf_bare},{sf},{without_proof}");
        let cs = {
            let k = hmac::Key::new(hmac::HMAC_SHA256, sk.as_ref());
            let mut out = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
            hmac::sign_to_buffer(&k, auth_msg.as_bytes(), &mut *out).must()?;
            out
        };
        let mut proof = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        for i in 0..SHA256_OUTPUT_LEN {
            proof[i] = ck[i] ^ cs[i];
        }
        let cfinal = format!("{without_proof},p={}", BASE64.encode(*proof));
        write_masked_text_frame(
            &mut client,
            &format!(
                "<response xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">{}</response>",
                BASE64.encode(cfinal.as_bytes())
            ),
        )
        .await?;
        let succ = read_text_frame(&mut client).await.must()?.must()?;
        assert!(succ.contains("<success"));

        // Resource Bind
        write_masked_text_frame(
            &mut client,
            "<iq type=\"set\" id=\"b1\"><bind xmlns=\"urn:ietf:params:xml:ns:xmpp-bind\"><resource>web</resource></bind></iq>",
        )
        .await?;
        let bound = read_text_frame(&mut client).await.must()?.must()?;
        assert!(bound.contains("alice@example.com/web"));
        assert_eq!(router.active_sessions(), 1);

        // Clean <close/>
        write_masked_text_frame(
            &mut client,
            "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>",
        )
        .await?;
        let closed = read_text_frame(&mut client).await.must()?.must()?;
        assert!(closed.contains("<close"));

        server.await.must()??;
        assert_eq!(router.active_sessions(), 0);
        Ok(())
    }
}
