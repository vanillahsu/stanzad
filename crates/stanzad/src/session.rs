//! Typestate C2S session engine enforcing `Open -> TlsEstablished -> Authenticated -> Bound`.
//!
//! Unauthenticated or unbound sessions cannot obtain a `Router` handle at compile time.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use parking_lot::Mutex;
use rxml::Event;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::handlers::sm::{
    ActiveBytesGuard, NS_SM, ResumeOutcome, SmOutboundEntry, SmSession,
    dispatch_or_persist_eviction, merge_offline_and_pending, persist_session_to_offline,
    persist_sessions_to_offline,
};
use crate::handlers::{
    HandlerContext, NS_BIND, NS_JABBER_CLIENT, NS_SASL, NS_STREAM, NS_STREAMS_ERR, NS_TLS,
    SessionState, XmlElement, XmlNode, dispatch_stanza, iq_error, presence,
};
use crate::jid::{BareJid, FullJid};
use crate::router::{
    ActiveSmHandle, EvictedPersistGuard, OutboundFrame, PersistGuard, SessionHandle,
    TakeoverPayload,
};
use crate::sasl::{self, Mechanism, ScramServer, TLS_EXPORTER_CB_NAME};
use crate::shutdown::Live;
use crate::store::{OfflineMessage, OfflinePageCursor, now_epoch_ms};
use crate::xml::{XmlError, XmlReader, XmlWriter};

/// Size of socket read buffer per call.
const READ_BUF_SIZE: usize = 8192;

/// Idle read timeout during pre-authentication negotiation.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Typestate marker: plaintext TCP connection before STARTTLS.
pub struct Open;

/// Typestate marker: TLS-encrypted stream before SASL authentication.
pub struct TlsEstablished {
    channel_binding: Option<Vec<u8>>,
}

/// Typestate marker: SASL-authenticated stream before Resource Bind.
pub struct Authenticated {
    bare_jid: BareJid,
    auth_epoch: u64,
}

/// Initial state passed into a resumed bound session so `<resumed/>` and
/// replay frames are written strictly before `pending`, presence, or live frames.
pub(crate) struct ResumeInit {
    sm_session: SmSession,
    replay: Vec<(u32, SmOutboundEntry)>,
    pending: Vec<SmOutboundEntry>,
    /// Live `pending` entries newer than the first offline DB page, held until
    /// cursor paging reaches their `receive_seq` or completes round 1 (Round 6 Fix 1).
    held_pending: Vec<SmOutboundEntry>,
    pending_presence: Vec<String>,
    unsent_frames: Vec<OutboundFrame>,
    resumed_xml: String,
    initial_presence_sent: bool,
    inherited_presence: bool,
    offline_cursor_after_id: Option<OfflinePageCursor>,
}

const OFFLINE_RETRY_INITIAL: Duration = Duration::from_millis(100);
const OFFLINE_RETRY_MAX: Duration = Duration::from_secs(5);

struct ResumeOfflinePage {
    msgs: Vec<OfflineMessage>,
    next_cursor: Option<OfflinePageCursor>,
    page_last_seq: Option<i64>,
    read_failed: bool,
}

fn split_pending_at_page(
    pending: Vec<SmOutboundEntry>,
    page: &ResumeOfflinePage,
) -> (Vec<SmOutboundEntry>, Vec<SmOutboundEntry>) {
    if page.next_cursor.is_none() {
        return (pending, Vec::new());
    }
    if page.read_failed {
        return (Vec::new(), pending);
    }
    let Some(last_seq) = page.page_last_seq else {
        return (pending, Vec::new());
    };
    let mut now_pending = Vec::new();
    let mut held_pending = Vec::new();
    for entry in pending {
        if entry.receive_seq <= last_seq {
            now_pending.push(entry);
        } else {
            held_pending.push(entry);
        }
    }
    (now_pending, held_pending)
}

/// Safe zero-`unsafe` future wrapper catching panics in per-stanza dispatch so
/// the session still runs full router unregister, SM offline persistence, and
/// `unavailable` broadcast cleanup.
struct CatchUnwind<F>(F);

impl<F: std::future::Future + Unpin> std::future::Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::pin::Pin::new(&mut self.0).poll(cx)
        })) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(val)) => std::task::Poll::Ready(Ok(val)),
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        }
    }
}

struct HibernatingGuard<'a> {
    router: &'a crate::router::Router,
    sm_id: String,
}

impl Drop for HibernatingGuard<'_> {
    fn drop(&mut self) {
        self.router.finish_hibernating(&self.sm_id);
    }
}

fn format_fatal_sm_error(error_xml: String, mode: TransportMode) -> String {
    if mode == TransportMode::WebSocket {
        crate::handlers::sm::build_handled_count_too_high_error_ws()
    } else {
        error_xml
    }
}

/// Transport framing mode for the shared bound SM session engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportMode {
    XmlStream,
    WebSocket,
}

/// Result of attempting pre-bind XEP-0198 `<resume/>` (shared by TCP TLS and WebSocket).
pub(crate) enum PrebindResumeOutcome {
    Resumed {
        full_jid: FullJid,
        handle: SessionHandle,
        rx: mpsc::Receiver<OutboundFrame>,
        init: Box<ResumeInit>,
    },
    /// Fatal stream error (e.g. `handled-count-too-high`) — caller writes XML and closes socket.
    FatalError(String),
    /// Non-fatal failure (e.g. `item-not-found`) — caller writes XML and keeps socket open for bind.
    Failed(String),
}

/// Typestate marker: bound active session holding a [`SessionHandle`] in the router.
pub struct Bound {
    full_jid: FullJid,
    handle: SessionHandle,
    rx: mpsc::Receiver<OutboundFrame>,
    resume_init: Option<ResumeInit>,
}

/// Streaming frame emitted by [`StreamReader`].
pub(crate) enum StreamEvent {
    StreamOpen,
    StreamClose,
    Stanza(XmlElement),
}

/// Wraps [`XmlReader`] to extract XMPP `<stream:stream>` boundaries and
/// complete top-level stanzas (`iq`, `presence`, `message`, `starttls`, `auth`, `response`).
pub(crate) struct StreamReader {
    inner: XmlReader,
    stream_opened: bool,
    stack: Vec<XmlElement>,
    pending_buf: Vec<u8>,
}

impl StreamReader {
    pub(crate) fn new() -> Self {
        Self {
            inner: XmlReader::new_stream(),
            stream_opened: false,
            stack: Vec::new(),
            pending_buf: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.inner = XmlReader::new_stream();
        self.stream_opened = false;
        self.stack.clear();
        self.pending_buf.clear();
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<Vec<StreamEvent>, XmlError> {
        let events = self.inner.feed(bytes, false)?;
        let mut out = Vec::new();
        for ev in events {
            match ev {
                Event::XmlDeclaration(..) => {}
                Event::StartElement(_, (ns, name), attrs) => {
                    let ns_str = ns.as_str().to_owned();
                    let name_str = name.as_str().to_owned();
                    if !self.stream_opened && name_str == "stream" && ns_str == NS_STREAM {
                        self.stream_opened = true;
                        out.push(StreamEvent::StreamOpen);
                        continue;
                    }
                    let attr_pairs = crate::handlers::collect_rxml_attrs(attrs);
                    self.stack.push(XmlElement {
                        namespace: ns_str,
                        name: name_str,
                        attrs: attr_pairs,
                        children: Vec::new(),
                    });
                }
                Event::Text(_, text) => {
                    if let Some(top) = self.stack.last_mut() {
                        top.children.push(XmlNode::Text(text.as_str().to_owned()));
                    }
                }
                Event::EndElement(..) => {
                    if let Some(finished) = self.stack.pop() {
                        if let Some(parent) = self.stack.last_mut() {
                            parent.children.push(XmlNode::Element(finished));
                        } else {
                            out.push(StreamEvent::Stanza(finished));
                        }
                    } else if self.stream_opened {
                        self.stream_opened = false;
                        out.push(StreamEvent::StreamClose);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn next_event<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        queue: &mut std::collections::VecDeque<StreamEvent>,
    ) -> Result<Option<StreamEvent>, SessionReadError> {
        loop {
            if let Some(ev) = queue.pop_front() {
                return Ok(Some(ev));
            }
            if !self.pending_buf.is_empty() {
                let chunk = std::mem::take(&mut self.pending_buf);
                let evs = self.feed(&chunk).map_err(SessionReadError::Xml)?;
                queue.extend(evs);
                continue;
            }
            let mut buf = [0_u8; READ_BUF_SIZE];
            let n = stream.read(&mut buf).await.map_err(SessionReadError::Io)?;
            if n == 0 {
                return Ok(None);
            }
            let evs = self.feed(&buf[..n]).map_err(SessionReadError::Xml)?;
            queue.extend(evs);
        }
    }
}

enum SessionReadError {
    Xml(XmlError),
    Io(std::io::Error),
}

/// Typestate C2S session parameterized by lifecycle state `S` and transport `T`.
pub struct Session<S, T> {
    stream: T,
    reader: StreamReader,
    events: std::collections::VecDeque<StreamEvent>,
    ctx: Arc<HandlerContext>,
    peer_addr: SocketAddr,
    state: S,
}

impl Session<Open, TcpStream> {
    pub fn new_open(stream: TcpStream, peer_addr: SocketAddr, ctx: Arc<HandlerContext>) -> Self {
        Self {
            stream,
            reader: StreamReader::new(),
            events: std::collections::VecDeque::new(),
            ctx,
            peer_addr,
            state: Open,
        }
    }

    /// Runs the plaintext pre-TLS negotiation loop.
    ///
    /// Only `<starttls>` is accepted before TLS upgrade. Any premature `<auth>`,
    /// `<iq>`, `<message>`, or `<presence>` is rejected with `<policy-violation/>`
    /// and closes the connection without advancing state.
    pub async fn negotiate_starttls(
        mut self,
        tls_live: &Live<Arc<rustls::ServerConfig>>,
    ) -> Option<Session<TlsEstablished, TlsStream<TcpStream>>> {
        let mut stream_id = random_hex_id();
        loop {
            let next = timeout(
                HANDSHAKE_TIMEOUT,
                self.reader.next_event(&mut self.stream, &mut self.events),
            )
            .await;

            let ev = match next {
                Ok(Ok(Some(ev))) => ev,
                Ok(Ok(None)) => return None,
                Ok(Err(SessionReadError::Xml(err))) => {
                    send_xml_stream_error(&mut self.stream, &err).await;
                    return None;
                }
                Ok(Err(SessionReadError::Io(err))) => {
                    tracing::debug!(peer = %self.peer_addr, error = %err, "pre-TLS I/O error");
                    return None;
                }
                Err(_) => {
                    tracing::debug!(peer = %self.peer_addr, "pre-TLS handshake timed out");
                    return None;
                }
            };

            match ev {
                StreamEvent::StreamOpen => {
                    stream_id = random_hex_id();
                    let header = build_stream_open_with_features(
                        self.ctx.domain.as_str(),
                        &stream_id,
                        &format!("<starttls xmlns=\"{NS_TLS}\"><required/></starttls>"),
                    );
                    if write_all_flush(&mut self.stream, header.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }
                }
                StreamEvent::Stanza(el) if el.name == "starttls" && el.namespace == NS_TLS => {
                    let proceed = format!("<proceed xmlns=\"{NS_TLS}\"/>");
                    if write_all_flush(&mut self.stream, proceed.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }
                    let acceptor = TlsAcceptor::from(Arc::clone(&*tls_live.get()));
                    let tls_stream = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(self.stream))
                        .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            tracing::debug!(peer = %self.peer_addr, error = %err, "STARTTLS handshake failed");
                            return None;
                        }
                        Err(_) => {
                            tracing::debug!(peer = %self.peer_addr, "STARTTLS handshake timed out");
                            return None;
                        }
                    };
                    let channel_binding = extract_tls_exporter(&tls_stream);
                    let mut reader = StreamReader::new();
                    reader.reset();
                    let _ = stream_id;
                    return Some(Session {
                        stream: tls_stream,
                        reader,
                        events: std::collections::VecDeque::new(),
                        ctx: self.ctx,
                        peer_addr: self.peer_addr,
                        state: TlsEstablished { channel_binding },
                    });
                }
                StreamEvent::Stanza(el) => {
                    tracing::debug!(
                        peer = %self.peer_addr,
                        stanza = %el.name,
                        "rejecting premature stanza before TLS"
                    );
                    send_stream_error(&mut self.stream, "policy-violation").await;
                    return None;
                }
                StreamEvent::StreamClose => {
                    let _ = write_all_flush(&mut self.stream, b"</stream:stream>").await;
                    return None;
                }
            }
        }
    }
}

impl Session<TlsEstablished, TlsStream<TcpStream>> {
    /// Constructs a session directly in `TlsEstablished` state (Direct TLS 5223).
    pub fn new_tls(
        stream: TlsStream<TcpStream>,
        peer_addr: SocketAddr,
        ctx: Arc<HandlerContext>,
    ) -> Self {
        let channel_binding = extract_tls_exporter(&stream);
        Self {
            stream,
            reader: StreamReader::new(),
            events: std::collections::VecDeque::new(),
            ctx,
            peer_addr,
            state: TlsEstablished { channel_binding },
        }
    }

    /// Runs SCRAM-SHA-256 / SCRAM-SHA-256-PLUS authentication over the TLS stream.
    pub async fn authenticate(mut self) -> Option<Session<Authenticated, TlsStream<TcpStream>>> {
        let mut scram_in_progress: Option<(
            ScramServer,
            BareJid,
            bool,
            Option<crate::auth::RateLimitGuard>,
            u64,
        )> = None;
        loop {
            let next = timeout(
                HANDSHAKE_TIMEOUT,
                self.reader.next_event(&mut self.stream, &mut self.events),
            )
            .await;

            let ev = match next {
                Ok(Ok(Some(ev))) => ev,
                Ok(Ok(None)) => return None,
                Ok(Err(SessionReadError::Xml(err))) => {
                    send_xml_stream_error(&mut self.stream, &err).await;
                    return None;
                }
                Ok(Err(SessionReadError::Io(err))) => {
                    tracing::debug!(peer = %self.peer_addr, error = %err, "SASL I/O error");
                    return None;
                }
                Err(_) => {
                    tracing::debug!(peer = %self.peer_addr, "SASL handshake timed out");
                    return None;
                }
            };

            match ev {
                StreamEvent::StreamOpen => {
                    let stream_id = random_hex_id();
                    let mut mechs = String::from("<mechanism>SCRAM-SHA-256</mechanism>");
                    if self.state.channel_binding.is_some() {
                        mechs.push_str("<mechanism>SCRAM-SHA-256-PLUS</mechanism>");
                    }
                    let features = format!("<mechanisms xmlns=\"{NS_SASL}\">{mechs}</mechanisms>");
                    let header = build_stream_open_with_features(
                        self.ctx.domain.as_str(),
                        &stream_id,
                        &features,
                    );
                    if write_all_flush(&mut self.stream, header.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }
                }
                StreamEvent::Stanza(el) if el.name == "auth" && el.namespace == NS_SASL => {
                    let mech_name = el.attr("mechanism").unwrap_or("");
                    let mechanism = match mech_name {
                        "SCRAM-SHA-256" => Mechanism::ScramSha256,
                        "SCRAM-SHA-256-PLUS" if self.state.channel_binding.is_some() => {
                            Mechanism::ScramSha256Plus
                        }
                        _ => {
                            let fail = format!(
                                "<failure xmlns=\"{NS_SASL}\"><invalid-mechanism/></failure>"
                            );
                            let _ = write_all_flush(&mut self.stream, fail.as_bytes()).await;
                            continue;
                        }
                    };

                    let b64 = el.text();
                    let decoded = match BASE64.decode(b64.trim()) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            send_sasl_not_authorized(&mut self.stream).await;
                            continue;
                        }
                    };
                    let Ok(msg) = std::str::from_utf8(&decoded) else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };
                    let Ok(client_first) = sasl::parse_client_first(msg) else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };

                    let candidate_jid = if client_first.username.contains('@') {
                        BareJid::parse(&client_first.username)
                    } else {
                        BareJid::parse(&format!(
                            "{}@{}",
                            client_first.username,
                            self.ctx.domain.as_str()
                        ))
                    };
                    let Ok(bare_jid) = candidate_jid else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };

                    // Atomic reserve-before-verify rate limit check (Stage B):
                    // waits up to 10s if `failures < max` and slots are in-flight.
                    let rate_guard = if let Some(ref limiter) = self.ctx.services.auth_rate_limiter
                    {
                        match limiter
                            .reserve(self.peer_addr.ip(), bare_jid.as_str())
                            .await
                        {
                            Ok(guard) => guard,
                            Err(tier) => {
                                tracing::warn!(
                                    peer_ip = %self.peer_addr.ip(),
                                    jid = %bare_jid,
                                    ?tier,
                                    "SASL login rate-limited"
                                );
                                let fail = format!(
                                    "<failure xmlns=\"{NS_SASL}\"><temporary-auth-failure/></failure>"
                                );
                                let _ = write_all_flush(&mut self.stream, fail.as_bytes()).await;
                                let _ =
                                    write_all_flush(&mut self.stream, b"</stream:stream>").await;
                                return None;
                            }
                        }
                    } else {
                        None
                    };

                    // Record auth_epoch BEFORE reading credentials (Change 18).
                    let auth_epoch = self.ctx.router.current_auth_epoch(&bare_jid);
                    let (credential, is_dummy) = match self.ctx.store.get_account(&bare_jid).await {
                        Ok(Some(acc)) => (acc.credential, false),
                        Ok(None) => (
                            sasl::derive_dummy_credential(
                                &self.ctx.services.dummy_salt_secret,
                                bare_jid.as_str(),
                                self.ctx.services.dummy_scram_iterations,
                            ),
                            true,
                        ),
                        Err(err) => {
                            if let Some(guard) = rate_guard {
                                guard.refund_transient_error();
                            }
                            tracing::error!(error = %err, jid = %bare_jid, "failed to look up account during SASL");
                            let fail = format!(
                                "<failure xmlns=\"{NS_SASL}\"><temporary-auth-failure/></failure>"
                            );
                            let _ = write_all_flush(&mut self.stream, fail.as_bytes()).await;
                            continue;
                        }
                    };

                    // Pass TLS channel binding whenever PLUS was advertised on this stream
                    // so `ScramServer` enforces RFC 5802 §6 downgrade protection on `y`.
                    let cb_slice = self.state.channel_binding.as_deref();

                    let (server, server_first) =
                        match ScramServer::start(mechanism, &client_first, &credential, cb_slice) {
                            Ok(pair) => pair,
                            Err(_) => {
                                send_sasl_not_authorized(&mut self.stream).await;
                                continue;
                            }
                        };

                    scram_in_progress = Some((server, bare_jid, is_dummy, rate_guard, auth_epoch));
                    let challenge = format!(
                        "<challenge xmlns=\"{NS_SASL}\">{}</challenge>",
                        BASE64.encode(server_first.as_bytes())
                    );
                    if write_all_flush(&mut self.stream, challenge.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }
                }
                StreamEvent::Stanza(el) if el.name == "response" && el.namespace == NS_SASL => {
                    let Some((mut server, bare_jid, is_dummy, rate_guard, auth_epoch)) =
                        scram_in_progress.take()
                    else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };
                    let b64 = el.text();
                    let Ok(decoded) = BASE64.decode(b64.trim()) else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };
                    let Ok(client_final) = std::str::from_utf8(&decoded) else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };
                    let Ok(server_final) = server.finish(client_final) else {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    };
                    if is_dummy {
                        send_sasl_not_authorized(&mut self.stream).await;
                        continue;
                    }
                    if let Some(guard) = rate_guard {
                        guard.record_success();
                    }

                    let success = format!(
                        "<success xmlns=\"{NS_SASL}\">{}</success>",
                        BASE64.encode(server_final.as_bytes())
                    );
                    if write_all_flush(&mut self.stream, success.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }

                    self.reader.reset();
                    self.events.clear();
                    return Some(Session {
                        stream: self.stream,
                        reader: self.reader,
                        events: self.events,
                        ctx: self.ctx,
                        peer_addr: self.peer_addr,
                        state: Authenticated {
                            bare_jid,
                            auth_epoch,
                        },
                    });
                }
                StreamEvent::Stanza(_) => {
                    send_stream_error(&mut self.stream, "not-authorized").await;
                    return None;
                }
                StreamEvent::StreamClose => {
                    let _ = write_all_flush(&mut self.stream, b"</stream:stream>").await;
                    return None;
                }
            }
        }
    }
}

impl Session<Authenticated, TlsStream<TcpStream>> {
    /// Handles Resource Bind and registers the resulting `FullJid` in the router.
    pub async fn bind(mut self) -> Option<Session<Bound, TlsStream<TcpStream>>> {
        loop {
            let next = timeout(
                HANDSHAKE_TIMEOUT,
                self.reader.next_event(&mut self.stream, &mut self.events),
            )
            .await;

            let ev = match next {
                Ok(Ok(Some(ev))) => ev,
                Ok(Ok(None)) => return None,
                Ok(Err(SessionReadError::Xml(err))) => {
                    send_xml_stream_error(&mut self.stream, &err).await;
                    return None;
                }
                Ok(Err(SessionReadError::Io(err))) => {
                    tracing::debug!(peer = %self.peer_addr, error = %err, "bind I/O error");
                    return None;
                }
                Err(_) => {
                    tracing::debug!(peer = %self.peer_addr, "bind timed out");
                    return None;
                }
            };

            match ev {
                StreamEvent::StreamOpen => {
                    let stream_id = random_hex_id();
                    let mut features = format!("<bind xmlns=\"{NS_BIND}\"/>");
                    if self.ctx.services.sm_registry.is_some() {
                        features.push_str("<sm xmlns=\"urn:xmpp:sm:3\"/>");
                        features.push_str("<csi xmlns=\"urn:xmpp:csi:0\"/>");
                    }
                    let header = build_stream_open_with_features(
                        self.ctx.domain.as_str(),
                        &stream_id,
                        &features,
                    );
                    if write_all_flush(&mut self.stream, header.as_bytes())
                        .await
                        .is_err()
                    {
                        return None;
                    }
                }
                StreamEvent::Stanza(el) if el.namespace == NS_SM && el.name == "resume" => {
                    let (Some(previd), Some(h_raw)) = (el.attr("previd"), el.attr("h")) else {
                        let fail = SmSession::build_failed("bad-request", None);
                        let _ = write_all_flush(&mut self.stream, fail.as_bytes()).await;
                        continue;
                    };
                    let Ok(client_h) = h_raw.parse::<u32>() else {
                        let fail = SmSession::build_failed("bad-request", None);
                        let _ = write_all_flush(&mut self.stream, fail.as_bytes()).await;
                        continue;
                    };
                    match try_resume_prebind(
                        &self.ctx,
                        &self.state.bare_jid,
                        previd,
                        client_h,
                        self.state.auth_epoch,
                        TransportMode::XmlStream,
                    )
                    .await
                    {
                        PrebindResumeOutcome::Resumed {
                            full_jid,
                            handle,
                            rx,
                            init,
                        } => {
                            return Some(Session {
                                stream: self.stream,
                                reader: self.reader,
                                events: self.events,
                                ctx: self.ctx,
                                peer_addr: self.peer_addr,
                                state: Bound {
                                    full_jid,
                                    handle,
                                    rx,
                                    resume_init: Some(*init),
                                },
                            });
                        }
                        PrebindResumeOutcome::FatalError(error_xml) => {
                            let _ = write_all_flush(&mut self.stream, error_xml.as_bytes()).await;
                            return None;
                        }
                        PrebindResumeOutcome::Failed(failed_xml) => {
                            let _ = write_all_flush(&mut self.stream, failed_xml.as_bytes()).await;
                        }
                    }
                }
                StreamEvent::Stanza(el) if el.name == "iq" && el.attr("type") == Some("set") => {
                    let id = el.attr("id");
                    if let Some(bind_el) = el.child_ns("bind", NS_BIND) {
                        let requested = bind_el
                            .child("resource")
                            .map(XmlElement::text)
                            .filter(|r| !r.is_empty());
                        let resource = requested.unwrap_or_else(random_hex_id);
                        let Ok(full_jid) = self.state.bare_jid.with_resource(&resource) else {
                            if let Ok(err_xml) = iq_error(
                                id,
                                Some(self.ctx.domain.as_str()),
                                None,
                                "modify",
                                "jid-malformed",
                            ) {
                                let _ = write_all_flush(&mut self.stream, err_xml.as_bytes()).await;
                            }
                            continue;
                        };

                        // Re-bind same full JID: persist any hibernated session immediately
                        // BEFORE replying bind success so subsequent offline fetch sees them.
                        if let Some(ref reg) = self.ctx.services.sm_registry {
                            let hib = reg.take_hibernated_for_full_jid(&full_jid);
                            if !hib.is_empty() {
                                let _ = persist_sessions_to_offline(
                                    self.ctx.store.as_ref(),
                                    hib,
                                    self.ctx.muc_domain.as_deref(),
                                )
                                .await;
                            }
                        }

                        let Ok((handle, rx)) = self
                            .ctx
                            .router
                            .register_with_epoch(full_jid.clone(), self.state.auth_epoch)
                        else {
                            let err_xml = "<stream:error><not-authorized xmlns=\"urn:ietf:params:xml:ns:xmpp-streams\"/></stream:error></stream:stream>";
                            let _ = write_all_flush(&mut self.stream, err_xml.as_bytes()).await;
                            return None;
                        };
                        // Wait (bounded) for any evicted live session of the same full JID
                        // to finish persisting its unacked messages before replying bind OK.
                        let waiters = self.ctx.router.take_rebind_waiters(&full_jid, handle.id());
                        for waiter in waiters {
                            let _ = timeout(REBIND_PERSIST_TIMEOUT, waiter).await;
                        }
                        let reply = (|| -> Result<String, XmlError> {
                            let mut attrs = vec![("type", "result")];
                            if let Some(id) = id {
                                attrs.push(("id", id));
                            }
                            let mut w = XmlWriter::new();
                            w.start_element("iq", &attrs)?;
                            w.start_element("bind", &[("xmlns", NS_BIND)])?;
                            w.start_element("jid", &[])?;
                            w.text(full_jid.as_str())?;
                            w.end_element()?;
                            w.end_element()?;
                            w.end_element()?;
                            w.finish()
                        })();
                        let Ok(reply_xml) = reply else {
                            abort_failed_bind(
                                &self.ctx,
                                &self.state.bare_jid,
                                &full_jid,
                                handle,
                                rx,
                            )
                            .await;
                            return None;
                        };
                        if write_all_flush(&mut self.stream, reply_xml.as_bytes())
                            .await
                            .is_err()
                        {
                            abort_failed_bind(
                                &self.ctx,
                                &self.state.bare_jid,
                                &full_jid,
                                handle,
                                rx,
                            )
                            .await;
                            return None;
                        }
                        return Some(Session {
                            stream: self.stream,
                            reader: self.reader,
                            events: self.events,
                            ctx: self.ctx,
                            peer_addr: self.peer_addr,
                            state: Bound {
                                full_jid,
                                handle,
                                rx,
                                resume_init: None,
                            },
                        });
                    }
                    if let Ok(err_xml) = iq_error(
                        id,
                        Some(self.ctx.domain.as_str()),
                        None,
                        "cancel",
                        "not-authorized",
                    ) {
                        let _ = write_all_flush(&mut self.stream, err_xml.as_bytes()).await;
                    }
                }
                StreamEvent::Stanza(_) => {
                    send_stream_error(&mut self.stream, "not-authorized").await;
                    return None;
                }
                StreamEvent::StreamClose => {
                    let _ = write_all_flush(&mut self.stream, b"</stream:stream>").await;
                    return None;
                }
            }
        }
    }
}

const REBIND_PERSIST_TIMEOUT: Duration = Duration::from_secs(5);

enum SmWriterItem {
    /// Installs `SmSession` and registers `ActiveSmHandle` ONLY after `<enabled/>`
    /// has been flushed to the wire, so no pre-enable stanza is ever counted.
    Enable {
        session: Box<SmSession>,
        enabled_xml: String,
        active_handle: Arc<ActiveSmHandle>,
        early_inbound_h: Arc<AtomicU32>,
    },
    /// Nonza (`<enabled/>`, `<resumed/>`, `<a/>`, `<r/>`, `<failed/>`, `<stream:error>`).
    /// Never counted in `outbound_h`.
    Nonza(String),
    /// Replayed unacked stanza carrying its original sequence number.
    /// Never re-counted in `outbound_h`.
    Replay(String),
    /// Outbound stanza (`<message>`, `<iq>`, `<presence>`) counted in `outbound_h`
    /// BEFORE writing to the socket so immediate client acks never race.
    Stanza(SmOutboundEntry),
}

fn is_sm_countable_stanza(xml: &str) -> bool {
    let trimmed = xml.trim_start();
    trimmed.starts_with("<message")
        || trimmed.starts_with("<iq")
        || trimmed.starts_with("<presence")
}

fn frame_to_sm_entry(frame: OutboundFrame, fallback_bare: &BareJid) -> Option<SmOutboundEntry> {
    match frame {
        OutboundFrame::StanzaWithMeta {
            xml,
            sender_bare,
            received_at_ms,
            receive_seq,
        } => Some(SmOutboundEntry::with_seq(
            xml,
            sender_bare,
            received_at_ms,
            receive_seq,
            None,
        )),
        OutboundFrame::Stanza(xml) => {
            let sender_bare = crate::handlers::parse_single_xml_element(&xml)
                .and_then(|el| el.attr("from").map(str::to_owned))
                .and_then(|f| crate::jid::Jid::parse(&f).ok())
                .map_or_else(|| fallback_bare.clone(), |j| j.to_bare());
            Some(SmOutboundEntry::new(xml, sender_bare, now_epoch_ms(), None))
        }
        OutboundFrame::CloseStream => None,
    }
}

struct DrainQueues<'a> {
    stalled: Option<SmOutboundEntry>,
    post_replay: &'a mut VecDeque<SmWriterItem>,
    backlog: &'a mut VecDeque<SmOutboundEntry>,
    held_pending: &'a mut VecDeque<SmOutboundEntry>,
    held_unsent: &'a mut VecDeque<SmOutboundEntry>,
    held_presence: &'a mut VecDeque<SmOutboundEntry>,
    deferred_live: &'a mut VecDeque<SmOutboundEntry>,
    sm_out_rx: &'a mut mpsc::UnboundedReceiver<SmWriterItem>,
    rx: &'a mut mpsc::Receiver<OutboundFrame>,
}

async fn drain_writer_queues(
    queues: DrainQueues<'_>,
    sm_shared: &Arc<Mutex<Option<SmSession>>>,
    fallback_bare: &BareJid,
    sm_out_bytes: &AtomicUsize,
) -> Vec<OutboundFrame> {
    let DrainQueues {
        stalled,
        post_replay,
        backlog,
        held_pending,
        held_unsent,
        held_presence,
        deferred_live,
        sm_out_rx,
        rx,
    } = queues;
    let mut unsent_entries = Vec::new();
    let mut unsent_frames = Vec::new();

    if let Some(e) = stalled {
        unsent_entries.push(e);
    }
    while let Some(item) = post_replay.pop_front() {
        if let SmWriterItem::Stanza(e) = item {
            unsent_entries.push(e);
        }
    }
    // Preserve non-DB entries from `backlog` so nothing is ever lost on disconnect.
    // Entries with `offline_id: Some(_)` already live safely in the offline DB.
    while let Some(e) = backlog.pop_front() {
        if e.offline_id.is_none() {
            unsent_entries.push(e);
        }
    }
    // Preserve entries held behind multi-page offline cursor paging (Round 6 Fix 1).
    while let Some(e) = held_pending.pop_front() {
        unsent_entries.push(e);
    }
    while let Some(e) = held_unsent.pop_front() {
        unsent_entries.push(e);
    }
    while let Some(e) = held_presence.pop_front() {
        unsent_entries.push(e);
    }
    // Drain live messages deferred behind backlog during ack-space wait (Item 5).
    while let Some(e) = deferred_live.pop_front() {
        unsent_entries.push(e);
    }
    // Close and drain via `recv().await` (NOT `try_recv()`) so any concurrent
    // sender that reserved a permit before `close()` finishes enqueuing first.
    sm_out_rx.close();
    while let Some(item) = sm_out_rx.recv().await {
        if let SmWriterItem::Stanza(e) = item {
            let len = e.byte_len();
            let _ = sm_out_bytes.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(len))
            });
            unsent_entries.push(e);
        }
    }
    rx.close();
    while let Some(frame) = rx.recv().await {
        if let Some(e) = frame_to_sm_entry(frame, fallback_bare) {
            unsent_entries.push(e);
        }
    }

    let mut guard = sm_shared.lock();
    if let Some(ref mut s) = *guard {
        for e in unsent_entries {
            s.force_push_pending(e);
        }
    } else {
        for e in unsent_entries {
            unsent_frames.push(OutboundFrame::StanzaWithMeta {
                xml: e.stanza_xml,
                sender_bare: e.sender_bare,
                received_at_ms: e.received_at_ms,
                receive_seq: e.receive_seq,
            });
        }
    }
    unsent_frames
}

/// Cleans up a newly registered session whose bind reply could not be built
/// or written: holds `PersistGuard::for_account` *before* `unregister` so a
/// concurrent login waits for any in-flight offline persistence, drains `rx`
/// asynchronously via `recv().await`, persists eligible frames, and broadcasts
/// `unavailable` if this handle inherited presence from a replaced live session.
pub(crate) async fn abort_failed_bind(
    ctx: &HandlerContext,
    bare_jid: &BareJid,
    full_jid: &FullJid,
    handle: SessionHandle,
    mut rx: mpsc::Receiver<OutboundFrame>,
) {
    let inherited = handle.has_inherited_presence();
    let _evicted_persist_guard =
        EvictedPersistGuard::new(&ctx.router, bare_jid.clone(), handle.evicted_persist_flag());
    let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
    ctx.router.unregister(bare_jid, handle.id());
    drop(handle);
    rx.close();
    let mut unsent = Vec::new();
    while let Some(frame) = rx.recv().await {
        unsent.push(frame);
    }
    persist_unsent_frames(ctx, bare_jid, unsent).await;
    drop(_persist_guard);
    drop(_evicted_persist_guard);
    if inherited && !ctx.router.has_full_jid(full_jid) {
        let mut pres_state = SessionState::new(full_jid.clone(), 0);
        pres_state.inherited_presence = true;
        presence::broadcast_unavailable(ctx, &pres_state).await;
    }
}

async fn write_frame_mode<W: AsyncWrite + Unpin>(
    writer: &mut W,
    xml: &str,
    write_timeout: Duration,
    mode: TransportMode,
) -> Result<(), std::io::Error> {
    match mode {
        TransportMode::XmlStream => {
            write_all_flush_with_timeout(writer, xml.as_bytes(), write_timeout).await
        }
        TransportMode::WebSocket => {
            let ns_xml = crate::ws::ensure_ws_xmlns(xml);
            crate::ws::write_text_frame_with_timeout(writer, &ns_xml, write_timeout).await
        }
    }
}

async fn write_frame_with_abort<W: AsyncWrite + Unpin>(
    writer: &mut W,
    xml: &str,
    write_timeout: Duration,
    abort: &Notify,
    mode: TransportMode,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        _ = abort.notified() => Err(()),
        res = write_frame_mode(writer, xml, write_timeout, mode) => res.map_err(|_| ()),
    }
}

async fn write_close_mode<W: AsyncWrite + Unpin>(
    writer: &mut W,
    write_timeout: Duration,
    mode: TransportMode,
) {
    let close_xml = match mode {
        TransportMode::XmlStream => "</stream:stream>",
        TransportMode::WebSocket => "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>",
    };
    let _ = write_frame_mode(writer, close_xml, write_timeout, mode).await;
    let _ = shutdown_write_half(writer).await;
}

async fn read_next_event_mode<R: AsyncRead + Unpin>(
    stream: &mut R,
    reader: &mut StreamReader,
    events: &mut std::collections::VecDeque<StreamEvent>,
    ws_frag: &mut crate::ws::WsFragmentBuf,
    pong_tx: &mpsc::Sender<Vec<u8>>,
    mode: TransportMode,
) -> Result<Option<StreamEvent>, SessionReadError> {
    match mode {
        TransportMode::XmlStream => reader.next_event(stream, events).await,
        TransportMode::WebSocket => loop {
            let text = match crate::ws::read_ws_frame(stream, ws_frag).await {
                Ok(Some(crate::ws::WsFrame::Text(t))) => t,
                Ok(Some(crate::ws::WsFrame::Ping(payload))) => {
                    let _ = pong_tx.try_send(payload);
                    continue;
                }
                Ok(Some(crate::ws::WsFrame::Pong(_))) => continue,
                Ok(Some(crate::ws::WsFrame::Close)) | Ok(None) => return Ok(None),
                Err(crate::ws::WsReadError::Io(err)) => return Err(SessionReadError::Io(err)),
                Err(crate::ws::WsReadError::Protocol(err)) => {
                    return Err(SessionReadError::Xml(err));
                }
            };
            let el = crate::ws::parse_standalone_element(&text).map_err(SessionReadError::Xml)?;
            if el.namespace == crate::ws::NS_FRAMING {
                match el.name.as_str() {
                    "open" => return Ok(Some(StreamEvent::StreamOpen)),
                    "close" => return Ok(Some(StreamEvent::StreamClose)),
                    _ => return Ok(Some(StreamEvent::Stanza(el))),
                }
            } else {
                return Ok(Some(StreamEvent::Stanza(el)));
            }
        },
    }
}

/// Shared pre-bind XEP-0198 `<resume/>` logic for both TCP TLS and WebSocket.
pub(crate) async fn try_resume_prebind(
    ctx: &Arc<HandlerContext>,
    bare_jid: &BareJid,
    previd: &str,
    client_h: u32,
    expected_auth_epoch: u64,
    mode: TransportMode,
) -> PrebindResumeOutcome {
    let Some(ref registry) = ctx.services.sm_registry else {
        return PrebindResumeOutcome::Failed(SmSession::build_failed(
            "feature-not-implemented",
            None,
        ));
    };
    let limits = registry.limits();

    let (outcome, maybe_reg) = ctx.router.resume_session_with_epoch(
        previd,
        bare_jid,
        client_h,
        Instant::now(),
        Some(expected_auth_epoch),
    );
    match outcome {
        ResumeOutcome::Resumed {
            session,
            replay,
            pending,
            pending_presence,
            acked_offline_ids,
            resumed_xml,
            eviction,
        } => {
            dispatch_or_persist_eviction(ctx, eviction).await;
            if !acked_offline_ids.is_empty()
                && let Err(err) = ctx
                    .store
                    .delete_offline_ids(bare_jid, &acked_offline_ids)
                    .await
            {
                tracing::error!(
                    error = %err,
                    jid = %bare_jid,
                    count = acked_offline_ids.len(),
                    "failed to delete offline messages acked on <resume>"
                );
            }
            if let Some((handle, rx)) = maybe_reg {
                let full_jid = handle.jid().clone();
                let initial_presence_sent = session.initial_presence_sent;
                let inherited_presence = session.inherited_presence;
                let page =
                    load_offline_for_resume(ctx, bare_jid, &replay, &pending, limits, true).await;
                let (now_pending, held_pending) = split_pending_at_page(pending, &page);
                let merged_pending = merge_offline_and_pending(page.msgs, now_pending);
                return PrebindResumeOutcome::Resumed {
                    full_jid,
                    handle,
                    rx,
                    init: Box::new(ResumeInit {
                        sm_session: *session,
                        replay,
                        pending: merged_pending,
                        held_pending,
                        pending_presence,
                        unsent_frames: Vec::new(),
                        resumed_xml,
                        initial_presence_sent,
                        inherited_presence,
                        offline_cursor_after_id: page.next_cursor,
                    }),
                };
            }
            PrebindResumeOutcome::Failed(SmSession::build_failed("item-not-found", None))
        }
        ResumeOutcome::HandledCountTooHigh {
            error_xml,
            mut session,
            eviction,
        } => {
            let _bytes_guard =
                ActiveBytesGuard::new(Arc::clone(registry), session.id().to_string());
            let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
            let _ = persist_session_to_offline(
                ctx.store.as_ref(),
                &mut session,
                ctx.muc_domain.as_deref(),
            )
            .await;
            drop(_persist_guard);
            dispatch_or_persist_eviction(ctx, eviction).await;
            let full_jid = session.owner().clone();
            if (session.initial_presence_sent || session.inherited_presence)
                && !ctx.router.has_full_jid(&full_jid)
            {
                let mut pres_state = SessionState::new(full_jid, 0);
                pres_state.initial_presence_sent = session.initial_presence_sent;
                pres_state.inherited_presence = session.inherited_presence;
                presence::broadcast_unavailable(ctx, &pres_state).await;
            }
            PrebindResumeOutcome::FatalError(format_fatal_sm_error(error_xml, mode))
        }
        ResumeOutcome::Failed {
            failed_xml,
            eviction,
        } => {
            dispatch_or_persist_eviction(ctx, eviction).await;
            // Attempt live-session takeover if the old socket (TCP or WS) is still open.
            if let Some(active) = ctx.router.take_active_sm(previd, bare_jid) {
                let (reply_tx, reply_rx) = oneshot::channel();
                let sent = active
                    .takeover_tx
                    .lock()
                    .take()
                    .is_some_and(|tx| tx.send(reply_tx).is_ok());
                if sent {
                    active.abort_write.notify_one();
                    if let Ok(Ok(mut payload)) = timeout(Duration::from_secs(2), reply_rx).await {
                        match payload.sm_session.handle_ack_checked(client_h) {
                            Ok(acked_offline_ids) => {
                                if !acked_offline_ids.is_empty()
                                    && let Err(err) = ctx
                                        .store
                                        .delete_offline_ids(bare_jid, &acked_offline_ids)
                                        .await
                                {
                                    tracing::error!(
                                        error = %err,
                                        jid = %bare_jid,
                                        count = acked_offline_ids.len(),
                                        "failed to delete offline messages acked on takeover <resume>"
                                    );
                                }
                                let full_jid = payload.sm_session.owner().clone();
                                let Ok((handle, rx)) =
                                    ctx.router.complete_takeover_register_with_epoch(
                                        active.session_id,
                                        full_jid.clone(),
                                        payload.carbons_enabled,
                                        payload.initial_presence_sent,
                                        payload.inherited_presence,
                                        expected_auth_epoch,
                                    )
                                else {
                                    // Password changed during takeover: persist all undelivered
                                    // messages offline and reject the racing session.
                                    let _bytes_guard = ActiveBytesGuard::new(
                                        Arc::clone(registry),
                                        payload.sm_session.id().to_string(),
                                    );
                                    let _persist_guard =
                                        PersistGuard::for_account(&ctx.router, bare_jid.clone());
                                    let _ = persist_session_to_offline(
                                        ctx.store.as_ref(),
                                        &mut payload.sm_session,
                                        ctx.muc_domain.as_deref(),
                                    )
                                    .await;
                                    let _ =
                                        persist_unsent_frames(ctx, bare_jid, payload.unsent_frames)
                                            .await;
                                    drop(_persist_guard);
                                    if (payload.initial_presence_sent || payload.inherited_presence)
                                        && !ctx.router.has_full_jid(&full_jid)
                                    {
                                        let mut pres_state = SessionState::new(full_jid, 0);
                                        pres_state.initial_presence_sent =
                                            payload.initial_presence_sent;
                                        pres_state.inherited_presence = payload.inherited_presence;
                                        presence::broadcast_unavailable(ctx, &pres_state).await;
                                    }
                                    return PrebindResumeOutcome::FatalError(
                                        format_fatal_sm_error(
                                            "<stream:error><not-authorized xmlns=\"urn:ietf:params:xml:ns:xmpp-streams\"/></stream:error></stream:stream>".to_string(),
                                            mode,
                                        ),
                                    );
                                };
                                let replay = payload.sm_session.replay_entries();
                                let pending = payload.sm_session.drain_pending();
                                let page = load_offline_for_resume(
                                    ctx, bare_jid, &replay, &pending, limits, true,
                                )
                                .await;
                                let (now_pending, held_pending) =
                                    split_pending_at_page(pending, &page);
                                let merged_pending =
                                    merge_offline_and_pending(page.msgs, now_pending);
                                let pending_presence = payload.sm_session.drain_pending_presence();
                                let resumed_xml = payload.sm_session.build_resumed();
                                let ev = registry.record_active_bytes(
                                    payload.sm_session.id(),
                                    payload.sm_session.unacked_bytes(),
                                );
                                dispatch_or_persist_eviction(ctx, ev).await;
                                return PrebindResumeOutcome::Resumed {
                                    full_jid,
                                    handle,
                                    rx,
                                    init: Box::new(ResumeInit {
                                        sm_session: payload.sm_session,
                                        replay,
                                        pending: merged_pending,
                                        held_pending,
                                        pending_presence,
                                        unsent_frames: payload.unsent_frames,
                                        resumed_xml,
                                        initial_presence_sent: payload.initial_presence_sent,
                                        inherited_presence: payload.inherited_presence,
                                        offline_cursor_after_id: page.next_cursor,
                                    }),
                                };
                            }
                            Err(error_xml) => {
                                let _bytes_guard = ActiveBytesGuard::new(
                                    Arc::clone(registry),
                                    payload.sm_session.id().to_string(),
                                );
                                let _persist_guard =
                                    PersistGuard::for_account(&ctx.router, bare_jid.clone());
                                let _ = persist_session_to_offline(
                                    ctx.store.as_ref(),
                                    &mut payload.sm_session,
                                    ctx.muc_domain.as_deref(),
                                )
                                .await;
                                drop(_persist_guard);
                                ctx.router.unregister(bare_jid, active.session_id);
                                let full_jid = payload.sm_session.owner().clone();
                                if (payload.initial_presence_sent || payload.inherited_presence)
                                    && !ctx.router.has_full_jid(&full_jid)
                                {
                                    let mut pres_state =
                                        SessionState::new(full_jid, active.session_id);
                                    pres_state.initial_presence_sent =
                                        payload.initial_presence_sent;
                                    pres_state.inherited_presence = payload.inherited_presence;
                                    presence::broadcast_unavailable(ctx, &pres_state).await;
                                }
                                return PrebindResumeOutcome::FatalError(format_fatal_sm_error(
                                    error_xml, mode,
                                ));
                            }
                        }
                    }
                }
            } else {
                // Wait for any in-flight `unregister_active_sm` -> `hibernate_session`
                // transition on `previd` so an immediate reconnect never sees a gap (Item 9 / r10).
                let _ = ctx
                    .router
                    .wait_hibernating(previd, Duration::from_millis(500))
                    .await;
                let (retry_out, retry_reg) = ctx.router.resume_session_with_epoch(
                    previd,
                    bare_jid,
                    client_h,
                    Instant::now(),
                    Some(expected_auth_epoch),
                );
                match retry_out {
                    ResumeOutcome::Resumed {
                        session,
                        replay,
                        pending,
                        pending_presence,
                        acked_offline_ids,
                        resumed_xml,
                        eviction,
                    } => {
                        dispatch_or_persist_eviction(ctx, eviction).await;
                        if !acked_offline_ids.is_empty() {
                            let _ = ctx
                                .store
                                .delete_offline_ids(bare_jid, &acked_offline_ids)
                                .await;
                        }
                        if let Some((handle, rx)) = retry_reg {
                            let full_jid = handle.jid().clone();
                            let initial_presence_sent = session.initial_presence_sent;
                            let inherited_presence = session.inherited_presence;
                            let page = load_offline_for_resume(
                                ctx, bare_jid, &replay, &pending, limits, true,
                            )
                            .await;
                            let (now_pending, held_pending) = split_pending_at_page(pending, &page);
                            let merged_pending = merge_offline_and_pending(page.msgs, now_pending);
                            return PrebindResumeOutcome::Resumed {
                                full_jid,
                                handle,
                                rx,
                                init: Box::new(ResumeInit {
                                    sm_session: *session,
                                    replay,
                                    pending: merged_pending,
                                    held_pending,
                                    pending_presence,
                                    unsent_frames: Vec::new(),
                                    resumed_xml,
                                    initial_presence_sent,
                                    inherited_presence,
                                    offline_cursor_after_id: page.next_cursor,
                                }),
                            };
                        }
                    }
                    ResumeOutcome::HandledCountTooHigh {
                        error_xml,
                        mut session,
                        eviction,
                    } => {
                        let _bytes_guard =
                            ActiveBytesGuard::new(Arc::clone(registry), session.id().to_string());
                        let _persist_guard =
                            PersistGuard::for_account(&ctx.router, bare_jid.clone());
                        let _ = persist_session_to_offline(
                            ctx.store.as_ref(),
                            &mut session,
                            ctx.muc_domain.as_deref(),
                        )
                        .await;
                        drop(_persist_guard);
                        dispatch_or_persist_eviction(ctx, eviction).await;
                        let full_jid = session.owner().clone();
                        if (session.initial_presence_sent || session.inherited_presence)
                            && !ctx.router.has_full_jid(&full_jid)
                        {
                            let mut pres_state = SessionState::new(full_jid, 0);
                            pres_state.initial_presence_sent = session.initial_presence_sent;
                            pres_state.inherited_presence = session.inherited_presence;
                            presence::broadcast_unavailable(ctx, &pres_state).await;
                        }
                        return PrebindResumeOutcome::FatalError(format_fatal_sm_error(
                            error_xml, mode,
                        ));
                    }
                    ResumeOutcome::Failed { eviction, .. } => {
                        dispatch_or_persist_eviction(ctx, eviction).await;
                    }
                }
            }
            PrebindResumeOutcome::Failed(failed_xml)
        }
    }
}

async fn load_offline_for_resume(
    ctx: &HandlerContext,
    bare_jid: &BareJid,
    replay: &[(u32, SmOutboundEntry)],
    pending: &[SmOutboundEntry],
    limits: crate::handlers::sm::SmLimits,
    should_catch_up: bool,
) -> ResumeOfflinePage {
    if !should_catch_up {
        return ResumeOfflinePage {
            msgs: Vec::new(),
            next_cursor: None,
            page_last_seq: None,
            read_failed: false,
        };
    }
    // Wait (bounded) for any in-flight persists FOR THIS ACCOUNT ONLY (Item 10).
    let deadline = Instant::now() + Duration::from_millis(500);
    while ctx.router.pending_persists_for(bare_jid) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let page_count = limits.max_unacked.max(1);
    let page_bytes = limits.max_unacked_bytes.max(1);
    let page_res = match ctx
        .store
        .list_offline_page_ordered(bare_jid, OfflinePageCursor::start(), page_count, page_bytes)
        .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(
                error = %err,
                jid = %bare_jid,
                "failed to load initial offline page on <resume>; keeping cursor for retry"
            );
            return ResumeOfflinePage {
                msgs: Vec::new(),
                next_cursor: Some(OfflinePageCursor::start()),
                page_last_seq: None,
                read_failed: true,
            };
        }
    };
    if page_res.messages.is_empty() {
        return ResumeOfflinePage {
            msgs: Vec::new(),
            next_cursor: page_res.next_cursor,
            page_last_seq: None,
            read_failed: false,
        };
    }
    let next_cursor = page_res.next_cursor;
    let page_last_seq = page_res.messages.last().map(|m| m.receive_seq);
    let mut existing_ids: HashSet<i64> = HashSet::new();
    for (_, e) in replay {
        if let Some(oid) = e.offline_id {
            existing_ids.insert(oid);
        }
    }
    for e in pending {
        if let Some(oid) = e.offline_id {
            existing_ids.insert(oid);
        }
    }
    let filtered = page_res
        .messages
        .into_iter()
        .filter(|msg| !existing_ids.contains(&msg.id))
        .map(|mut msg| {
            // Attach XEP-0203 <delay> idempotently preserving DB created_at_ms (Items 6 & 7).
            msg.stanza_xml = crate::handlers::inject_offline_delay(
                &msg.stanza_xml,
                ctx.domain.as_str(),
                msg.created_at_ms,
            );
            msg
        })
        .collect();
    ResumeOfflinePage {
        msgs: filtered,
        next_cursor,
        page_last_seq,
        read_failed: false,
    }
}

async fn persist_unsent_frames_checked(
    ctx: &HandlerContext,
    bare_jid: &BareJid,
    unsent_frames: Vec<OutboundFrame>,
) -> Result<(), String> {
    if unsent_frames.is_empty() {
        return Ok(());
    }
    let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
    let mut first_err: Option<String> = None;
    for frame in unsent_frames {
        if let Some(entry) = frame_to_sm_entry(frame, bare_jid)
            && crate::handlers::sm::is_offline_persistable(
                &entry.stanza_xml,
                ctx.muc_domain.as_deref(),
            )
            && let Err(err) = ctx
                .store
                .enqueue_offline_with_seq(
                    bare_jid,
                    &entry.sender_bare,
                    entry.stanza_xml,
                    entry.received_at_ms,
                    entry.receive_seq,
                )
                .await
            && first_err.is_none()
        {
            first_err = Some(err.to_string());
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn persist_unsent_frames(
    ctx: &HandlerContext,
    bare_jid: &BareJid,
    unsent_frames: Vec<OutboundFrame>,
) {
    let _ = persist_unsent_frames_checked(ctx, bare_jid, unsent_frames).await;
}

async fn persist_evicted_sessions(ctx: &HandlerContext, evicted: Vec<SmSession>) {
    if evicted.is_empty() {
        return;
    }
    let mut accounts: Vec<BareJid> = evicted.iter().map(|s| s.owner().to_bare()).collect();
    accounts.sort();
    accounts.dedup();
    let _persist_guards: Vec<PersistGuard<'_>> = accounts
        .into_iter()
        .map(|bare| PersistGuard::for_account(&ctx.router, bare))
        .collect();
    let offline_presence: Vec<(FullJid, bool, bool)> = evicted
        .iter()
        .map(|s| {
            (
                s.owner().clone(),
                s.initial_presence_sent,
                s.inherited_presence,
            )
        })
        .collect();
    let _ =
        persist_sessions_to_offline(ctx.store.as_ref(), evicted, ctx.muc_domain.as_deref()).await;
    drop(_persist_guards);
    for (owner_full, init_p, inh_p) in offline_presence {
        if (init_p || inh_p) && !ctx.router.has_full_jid(&owner_full) {
            let mut pres_state = SessionState::new(owner_full, 0);
            pres_state.initial_presence_sent = init_p;
            pres_state.inherited_presence = inh_p;
            presence::broadcast_unavailable(ctx, &pres_state).await;
        }
    }
}

impl Session<Bound, TlsStream<TcpStream>> {
    /// Runs the active read/write session loops until client disconnect, XML
    /// policy violation, takeover, ack timeout, or graceful `OutboundFrame::CloseStream`.
    pub async fn run(self) {
        let (read_half, write_half) = tokio::io::split(self.stream);
        run_bound_transport(
            read_half,
            write_half,
            self.reader,
            self.events,
            self.ctx,
            self.state.full_jid,
            self.state.handle,
            self.state.rx,
            self.peer_addr,
            self.state.resume_init,
            TransportMode::XmlStream,
        )
        .await;
    }
}

/// Transport-agnostic bound session engine shared by TCP TLS (`XmlStream`)
/// and RFC 7395 WebSocket (`WebSocket`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_bound_transport<R, W>(
    mut read_half: R,
    mut write_half: W,
    mut reader: StreamReader,
    mut events: std::collections::VecDeque<StreamEvent>,
    ctx: Arc<HandlerContext>,
    full_jid: FullJid,
    handle: SessionHandle,
    mut rx: mpsc::Receiver<OutboundFrame>,
    peer_addr: SocketAddr,
    resume_init: Option<ResumeInit>,
    mode: TransportMode,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let bare_jid = full_jid.to_bare();
    let evicted_persist_guard =
        EvictedPersistGuard::new(&ctx.router, bare_jid.clone(), handle.evicted_persist_flag());

    let (close_tx, mut close_rx) = mpsc::channel::<(Option<String>, bool)>(4);
    let (writer_closed_tx, mut writer_closed_rx) = oneshot::channel::<()>();
    // Dedicated bulk channel for non-SM offline catch-up, MAM, and MUC history.
    let (bulk_tx, mut bulk_rx) = mpsc::channel::<BulkBatch>(1);
    // Bounded-by-accounting outbound queue used when SM is enabled so the
    // reader loop NEVER blocks on large reply batches and can always read `<a/>`.
    let (sm_out_tx, mut sm_out_rx) = mpsc::unbounded_channel::<SmWriterItem>();
    // Dedicated queue for DB-backed offline backlog entries in SM mode (Item 1).
    // Never counted against `sm_out_bytes` and never closes the connection.
    let (backlog_tx, mut backlog_rx) = mpsc::unbounded_channel::<Vec<SmOutboundEntry>>();
    // Bounded channel for RFC 6455 Pong replies emitted strictly through the
    // writer task so control frames never interleave with text frames (Item 2).
    let (pong_tx, mut pong_rx) = mpsc::channel::<Vec<u8>>(8);
    let sm_out_bytes = Arc::new(AtomicUsize::new(0));
    let unwritten_count = Arc::new(AtomicUsize::new(0));
    let ack_wait_since: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let ack_notify = Arc::new(Notify::new());
    let space_notify = Arc::new(Notify::new());
    let abort_write = Arc::new(Notify::new());
    let early_inbound_h = Arc::new(AtomicU32::new(0));
    let sm_enable_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cap_exceeded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut sm_enabled_requested = false;
    let mut ws_frag = crate::ws::WsFragmentBuf::default();

    let (takeover_tx, mut takeover_rx) = oneshot::channel::<oneshot::Sender<TakeoverPayload>>();
    let takeover_tx_slot = Arc::new(Mutex::new(Some(takeover_tx)));

    let sm_shared: Arc<Mutex<Option<SmSession>>> = Arc::new(Mutex::new(None));
    let active_sm_id_shared: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut session_state = SessionState::new(full_jid.clone(), handle.id());
    session_state.inherited_presence = handle.has_inherited_presence();

    // If this session was created by `<resume>`, install the resumed SM state
    // and queue `<resumed/>` -> replay (no re-count!) -> pending + unsent + presence.
    let mut post_replay_queue: VecDeque<SmWriterItem> = VecDeque::new();
    let mut startup_replay: Vec<SmWriterItem> = Vec::new();
    let mut resume_queued_offline_ids: HashSet<i64> = HashSet::new();
    let mut initial_backlog: VecDeque<SmOutboundEntry> = VecDeque::new();
    let mut initial_held_pending: VecDeque<SmOutboundEntry> = VecDeque::new();
    let mut initial_held_unsent: VecDeque<SmOutboundEntry> = VecDeque::new();
    let mut initial_held_presence: VecDeque<SmOutboundEntry> = VecDeque::new();
    let mut initial_offline_cursor: Option<OfflinePageCursor> = None;
    if let Some(init) = resume_init {
        initial_offline_cursor = init.offline_cursor_after_id;
        let has_more_offline = initial_offline_cursor.is_some();
        let sm_id = init.sm_session.id().to_string();
        *active_sm_id_shared.lock() = Some(sm_id.clone());
        session_state.initial_presence_sent = init.initial_presence_sent;
        session_state.inherited_presence = init.inherited_presence;
        session_state.carbons_enabled_flag_init(init.sm_session.carbons_enabled);
        session_state
            .csi
            .set_inactive_flag(init.sm_session.csi_inactive);
        unwritten_count.store(init.sm_session.total_queued_len(), Ordering::Release);
        *sm_shared.lock() = Some(init.sm_session);

        ctx.router.register_active_sm(
            sm_id,
            Arc::new(ActiveSmHandle {
                owner: full_jid.clone(),
                session_id: handle.id(),
                abort_write: Arc::clone(&abort_write),
                takeover_tx: Mutex::new(takeover_tx_slot.lock().take()),
                unwritten_count: Arc::clone(&unwritten_count),
            }),
        );

        startup_replay.push(SmWriterItem::Nonza(init.resumed_xml));
        for (_, entry) in init.replay {
            if let Some(oid) = entry.offline_id {
                resume_queued_offline_ids.insert(oid);
            }
            startup_replay.push(SmWriterItem::Replay(entry.stanza_xml));
        }
        for entry in init.pending {
            if let Some(oid) = entry.offline_id {
                resume_queued_offline_ids.insert(oid);
            }
            // Keep ALL merged offline+pending entries together in the exact
            // chronological order produced by `merge_offline_and_pending` (Item 4).
            initial_backlog.push_back(entry);
        }
        for entry in init.held_pending {
            if let Some(oid) = entry.offline_id {
                resume_queued_offline_ids.insert(oid);
            }
            initial_held_pending.push_back(entry);
        }
        for frame in init.unsent_frames {
            if let Some(entry) = frame_to_sm_entry(frame, &bare_jid) {
                // Keep takeover unsent frames strictly AFTER `init.pending` and
                // `held_pending` when more DB pages remain (Round 6 Fix 1).
                if has_more_offline {
                    initial_held_unsent.push_back(entry);
                } else {
                    initial_backlog.push_back(entry);
                }
            }
        }
        for p_xml in init.pending_presence {
            let sender_bare = crate::handlers::parse_single_xml_element(&p_xml)
                .and_then(|el| el.attr("from").map(str::to_owned))
                .and_then(|f| crate::jid::Jid::parse(&f).ok())
                .map_or_else(|| bare_jid.clone(), |j| j.to_bare());
            let entry = SmOutboundEntry::new(p_xml, sender_bare, now_epoch_ms(), None);
            if has_more_offline {
                initial_held_presence.push_back(entry);
            } else {
                initial_backlog.push_back(entry);
            }
        }
    }

    let writer_sm = Arc::clone(&sm_shared);
    let writer_sm_id = Arc::clone(&active_sm_id_shared);
    let writer_sm_out_bytes = Arc::clone(&sm_out_bytes);
    let writer_unwritten = Arc::clone(&unwritten_count);
    let writer_ack_wait = Arc::clone(&ack_wait_since);
    let writer_ack_notify = Arc::clone(&ack_notify);
    let writer_space = Arc::clone(&space_notify);
    let writer_abort = Arc::clone(&abort_write);
    let writer_bare = bare_jid.clone();
    let writer_ctx = Arc::clone(&ctx);
    let writer_sm_enable_pending = Arc::clone(&sm_enable_pending);
    let writer_cap_exceeded = Arc::clone(&cap_exceeded);
    let writer_registry = ctx.services.sm_registry.clone();
    let writer_router = Arc::clone(&ctx.router);
    let write_timeout = ctx.write_timeout;
    let offline_cursor_shared: Arc<Mutex<Option<OfflinePageCursor>>> =
        Arc::new(Mutex::new(initial_offline_cursor));
    let writer_offline_cursor = Arc::clone(&offline_cursor_shared);
    let offline_notify = Arc::new(Notify::new());
    let writer_offline_notify = Arc::clone(&offline_notify);
    let writer_resume_queued_ids = resume_queued_offline_ids.clone();

    let writer_task = tokio::spawn(async move {
        let mut active_bulk: Option<(VecDeque<String>, oneshot::Sender<bool>)> = None;
        let mut backlog_queue: VecDeque<SmOutboundEntry> = initial_backlog;
        let mut backlog_bytes: usize = backlog_queue.iter().map(SmOutboundEntry::byte_len).sum();
        let mut non_sm_backlog: VecDeque<SmOutboundEntry> = VecDeque::new();
        let mut interactive_burst: usize = 0;
        const MAX_INTERACTIVE_BURST: usize = 4;
        let mut held_pending: VecDeque<SmOutboundEntry> = initial_held_pending;
        let mut held_unsent: VecDeque<SmOutboundEntry> = initial_held_unsent;
        let mut held_presence: VecDeque<SmOutboundEntry> = initial_held_presence;
        let mut held_bytes: usize = held_pending
            .iter()
            .chain(held_unsent.iter())
            .chain(held_presence.iter())
            .map(SmOutboundEntry::byte_len)
            .sum();
        let mut offline_retry_at: Option<Instant> = None;
        let mut offline_retry_backoff: Duration = OFFLINE_RETRY_INITIAL;
        let mut deferred_live_queue: VecDeque<SmOutboundEntry> = VecDeque::new();
        let mut deferred_live_bytes: usize = 0;
        let mut backlog_writes_since_yield: usize = 0;
        let mut waiting_for_ack_space = false;
        let mut next_r_deadline: Option<Instant> = None;
        let mut stalled_entry: Option<SmOutboundEntry> = None;
        let mut close_requested = false;
        let mut post_replay_bytes: usize = post_replay_queue
            .iter()
            .map(|item| match item {
                SmWriterItem::Stanza(e) => e.byte_len(),
                _ => 0,
            })
            .sum();

        // Phase 1: Strictly emit `<resumed/>` then all replay stanzas (no
        // live `rx` preemption, no re-counting!).
        for item in startup_replay {
            let xml = match item {
                SmWriterItem::Nonza(x) | SmWriterItem::Replay(x) => x,
                SmWriterItem::Stanza(e) => e.stanza_xml,
                SmWriterItem::Enable { enabled_xml, .. } => enabled_xml,
            };
            if write_frame_with_abort(&mut write_half, &xml, write_timeout, &writer_abort, mode)
                .await
                .is_err()
            {
                let unsent = drain_writer_queues(
                    DrainQueues {
                        stalled: None,
                        post_replay: &mut post_replay_queue,
                        backlog: &mut backlog_queue,
                        held_pending: &mut held_pending,
                        held_unsent: &mut held_unsent,
                        held_presence: &mut held_presence,
                        deferred_live: &mut deferred_live_queue,
                        sm_out_rx: &mut sm_out_rx,
                        rx: &mut rx,
                    },
                    &writer_sm,
                    &writer_bare,
                    &writer_sm_out_bytes,
                )
                .await;
                let _ = writer_closed_tx.send(());
                return (unsent, close_requested);
            }
        }

        loop {
            let (sm_active, ack_idle, ack_timeout) = {
                let reg_limits = writer_registry.as_ref().map(|r| r.limits());
                (
                    writer_sm.lock().is_some(),
                    reg_limits.map_or(Duration::from_secs(5), |l| l.ack_idle),
                    reg_limits.map_or(Duration::from_secs(60), |l| l.ack_timeout),
                )
            };
            let enable_pending = writer_sm_enable_pending.load(Ordering::Acquire);

            // Flush any queued WebSocket Pong replies promptly without interleaving (Item 2).
            if mode == TransportMode::WebSocket {
                let mut pong_err = false;
                while let Ok(payload) = pong_rx.try_recv() {
                    if crate::ws::write_pong_frame_with_timeout(
                        &mut write_half,
                        &payload,
                        write_timeout,
                    )
                    .await
                    .is_err()
                    {
                        pong_err = true;
                        break;
                    }
                }
                if pong_err {
                    break;
                }
            }

            // Drain any newly arrived DB-backed offline backlog batches ONLY after
            // `<enabled/>` has been written and installed (Item 1 / `r3`).
            if !enable_pending {
                while let Ok(batch) = backlog_rx.try_recv() {
                    backlog_bytes = backlog_bytes
                        .saturating_add(batch.iter().map(SmOutboundEntry::byte_len).sum::<usize>());
                    backlog_queue.extend(batch);
                }
            }

            // Lazy cursor-based offline paging (Item 8 / `r9`, Round 6 Fixes 1 & 3):
            // load the next bounded page from DB ONLY when `backlog_queue` is empty,
            // SM space is available, and any previous read-failure backoff has elapsed.
            if !enable_pending
                && sm_active
                && backlog_queue.is_empty()
                && offline_retry_at.is_none_or(|t| Instant::now() >= t)
            {
                let cursor_opt = *writer_offline_cursor.lock();
                if let Some(cursor) = cursor_opt {
                    let can_page = {
                        let guard = writer_sm.lock();
                        guard.as_ref().map(|s| {
                            let lim = s.limits();
                            let has_space = s.total_queued_len() < lim.max_unacked
                                && s.unacked_bytes() < lim.max_unacked_bytes;
                            (has_space, lim, s.offline_ids())
                        })
                    };
                    if let Some((true, lim, mut existing_ids)) = can_page {
                        let page_count = lim.max_unacked.max(1);
                        let page_bytes = lim.max_unacked_bytes.max(1);
                        match writer_ctx
                            .store
                            .list_offline_page_ordered(&writer_bare, cursor, page_count, page_bytes)
                            .await
                        {
                            Ok(page) if !page.messages.is_empty() => {
                                offline_retry_at = None;
                                offline_retry_backoff = OFFLINE_RETRY_INITIAL;
                                let page_last_seq = page
                                    .messages
                                    .last()
                                    .map(|m| m.receive_seq)
                                    .unwrap_or(i64::MAX);
                                *writer_offline_cursor.lock() = page.next_cursor;
                                existing_ids.extend(writer_resume_queued_ids.iter().copied());
                                let page_msgs: Vec<OfflineMessage> = page
                                    .messages
                                    .into_iter()
                                    .filter(|msg| !existing_ids.contains(&msg.id))
                                    .map(|mut msg| {
                                        msg.stanza_xml = crate::handlers::inject_offline_delay(
                                            &msg.stanza_xml,
                                            writer_ctx.domain.as_str(),
                                            msg.created_at_ms,
                                        );
                                        msg
                                    })
                                    .collect();
                                let mut ready_pending = Vec::new();
                                if page.is_first_round {
                                    let mut still_held = VecDeque::new();
                                    while let Some(entry) = held_pending.pop_front() {
                                        if entry.receive_seq <= page_last_seq {
                                            held_bytes =
                                                held_bytes.saturating_sub(entry.byte_len());
                                            ready_pending.push(entry);
                                        } else {
                                            still_held.push_back(entry);
                                        }
                                    }
                                    held_pending = still_held;
                                }
                                let merged = merge_offline_and_pending(page_msgs, ready_pending);
                                for entry in merged {
                                    backlog_bytes = backlog_bytes.saturating_add(entry.byte_len());
                                    backlog_queue.push_back(entry);
                                }
                                // Account newly loaded backlog + held bytes immediately (Item 8).
                                let ev_opt = {
                                    let guard = writer_sm.lock();
                                    guard.as_ref().and_then(|s| {
                                        let total = s
                                            .unacked_bytes()
                                            .saturating_add(
                                                writer_sm_out_bytes.load(Ordering::Acquire),
                                            )
                                            .saturating_add(post_replay_bytes)
                                            .saturating_add(backlog_bytes)
                                            .saturating_add(held_bytes)
                                            .saturating_add(deferred_live_bytes);
                                        writer_registry
                                            .as_ref()
                                            .map(|reg| reg.record_active_bytes(s.id(), total))
                                    })
                                };
                                if let Some(ev) = ev_opt {
                                    dispatch_or_persist_eviction(&writer_ctx, ev).await;
                                }
                            }
                            Ok(page) => {
                                offline_retry_at = None;
                                offline_retry_backoff = OFFLINE_RETRY_INITIAL;
                                *writer_offline_cursor.lock() = page.next_cursor;
                                // End of round 1 (or full EOF): flush remaining held entries from
                                // `<resume>` strictly before any round 2 late-arriving offline rows.
                                if page.is_first_round || page.next_cursor.is_none() {
                                    while let Some(entry) = held_pending
                                        .pop_front()
                                        .or_else(|| held_unsent.pop_front())
                                        .or_else(|| held_presence.pop_front())
                                    {
                                        let len = entry.byte_len();
                                        held_bytes = held_bytes.saturating_sub(len);
                                        backlog_bytes = backlog_bytes.saturating_add(len);
                                        backlog_queue.push_back(entry);
                                    }
                                }
                                if page.next_cursor.is_some() && backlog_queue.is_empty() {
                                    continue;
                                }
                            }
                            Err(err) => {
                                // Round 6 Fix 3: keep cursor unchanged and back off with cap.
                                tracing::error!(
                                    error = %err,
                                    jid = %writer_bare,
                                    cursor = ?cursor,
                                    backoff_ms = offline_retry_backoff.as_millis(),
                                    "failed to read offline page; keeping cursor for retry"
                                );
                                offline_retry_at = Some(Instant::now() + offline_retry_backoff);
                                offline_retry_backoff =
                                    (offline_retry_backoff * 2).min(OFFLINE_RETRY_MAX);
                            }
                        }
                    }
                }
            }

            // Non-SM paged offline catch-up (Stage B): load bounded pages via
            // `list_offline_page`, flush each message to socket BEFORE deleting
            // from DB, defer live messages behind offline, and hand off seamlessly
            // if `<enable/>` arrives mid-catch-up.
            if !enable_pending
                && !sm_active
                && non_sm_backlog.is_empty()
                && offline_retry_at.is_none_or(|t| Instant::now() >= t)
            {
                let cursor_opt = *writer_offline_cursor.lock();
                if let Some(cursor) = cursor_opt {
                    match writer_ctx
                        .store
                        .list_offline_page_ordered(
                            &writer_bare,
                            cursor,
                            BULK_BATCH_SIZE,
                            256 * 1024,
                        )
                        .await
                    {
                        Ok(page) if !page.messages.is_empty() => {
                            offline_retry_at = None;
                            offline_retry_backoff = OFFLINE_RETRY_INITIAL;
                            *writer_offline_cursor.lock() = page.next_cursor;
                            for msg in page.messages {
                                let stanza_xml = crate::handlers::inject_offline_delay(
                                    &msg.stanza_xml,
                                    writer_ctx.domain.as_str(),
                                    msg.created_at_ms,
                                );
                                non_sm_backlog.push_back(SmOutboundEntry::with_seq(
                                    stanza_xml,
                                    msg.sender_jid,
                                    msg.created_at_ms,
                                    msg.receive_seq,
                                    Some(msg.id),
                                ));
                            }
                        }
                        Ok(page) => {
                            offline_retry_at = None;
                            offline_retry_backoff = OFFLINE_RETRY_INITIAL;
                            *writer_offline_cursor.lock() = page.next_cursor;
                            if page.next_cursor.is_some() {
                                continue;
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                jid = %writer_bare,
                                cursor = ?cursor,
                                backoff_ms = offline_retry_backoff.as_millis(),
                                "failed to read non-SM offline page; keeping cursor for retry"
                            );
                            offline_retry_at = Some(Instant::now() + offline_retry_backoff);
                            offline_retry_backoff =
                                (offline_retry_backoff * 2).min(OFFLINE_RETRY_MAX);
                        }
                    }
                }
            }

            if !enable_pending
                && !sm_active
                && (!non_sm_backlog.is_empty()
                    || (writer_offline_cursor.lock().is_none() && !deferred_live_queue.is_empty()))
            {
                // 1. Honour close directives immediately even during large non-SM catch-up.
                if let Ok(directive) = close_rx.try_recv() {
                    if let Some((_, ack)) = active_bulk.take() {
                        let _ = ack.send(false);
                    }
                    if let Some(t) = directive.0 {
                        let _ = write_frame_mode(&mut write_half, &t, write_timeout, mode).await;
                    }
                    if directive.1 {
                        write_close_mode(&mut write_half, write_timeout, mode).await;
                        close_requested = true;
                    }
                    break;
                }

                // 2. Service WebSocket ping->pong frames promptly during catch-up.
                if mode == TransportMode::WebSocket {
                    let mut pong_err = false;
                    while let Ok(payload) = pong_rx.try_recv() {
                        if crate::ws::write_pong_frame_with_timeout(
                            &mut write_half,
                            &payload,
                            write_timeout,
                        )
                        .await
                        .is_err()
                        {
                            pong_err = true;
                            break;
                        }
                    }
                    if pong_err {
                        break;
                    }
                }

                // 3. Drain live router frames into bounded `deferred_live_queue` so
                //    offline messages stay strictly before live messages while
                //    preventing unbounded memory growth or router backpressure eviction.
                let mut rx_closed = false;
                let mut deferred_overflow = false;
                loop {
                    match rx.try_recv() {
                        Ok(OutboundFrame::CloseStream) => {
                            if let Some((_, ack)) = active_bulk.take() {
                                let _ = ack.send(false);
                            }
                            write_close_mode(&mut write_half, write_timeout, mode).await;
                            close_requested = true;
                            rx_closed = true;
                            break;
                        }
                        Ok(other) => {
                            if let Some(entry) = frame_to_sm_entry(other, &writer_bare) {
                                deferred_live_bytes =
                                    deferred_live_bytes.saturating_add(entry.byte_len());
                                deferred_live_queue.push_back(entry);
                                let deferred_cap = writer_registry
                                    .as_ref()
                                    .map_or(crate::handlers::sm::SM_MAX_UNACKED_BYTES, |r| {
                                        r.limits().max_unacked_bytes
                                    });
                                if deferred_live_bytes > deferred_cap {
                                    tracing::warn!(
                                        jid = %writer_bare,
                                        deferred_live_bytes,
                                        limit = deferred_cap,
                                        "non-SM deferred live queue exceeded byte cap; disconnecting to persist"
                                    );
                                    deferred_overflow = true;
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            if let Some((_, ack)) = active_bulk.take() {
                                let _ = ack.send(false);
                            }
                            rx_closed = true;
                            break;
                        }
                    }
                }
                if rx_closed || deferred_overflow {
                    break;
                }

                // 4. Fair 4:1 interleaving for interactive query replies (`bulk_rx` /
                //    `active_bulk`) during non-SM offline catch-up.
                if active_bulk.is_none()
                    && let Ok(batch) = bulk_rx.try_recv()
                {
                    active_bulk = Some((batch.frames.into(), batch.ack));
                }
                if interactive_burst < MAX_INTERACTIVE_BURST
                    && let Some((ref mut queue, _)) = active_bulk
                {
                    if let Some(xml) = queue.pop_front() {
                        if write_frame_with_abort(
                            &mut write_half,
                            &xml,
                            write_timeout,
                            &writer_abort,
                            mode,
                        )
                        .await
                        .is_err()
                        {
                            if let Some((_, ack)) = active_bulk.take() {
                                let _ = ack.send(false);
                            }
                            break;
                        }
                        if queue.is_empty()
                            && let Some((_, ack)) = active_bulk.take()
                        {
                            let _ = ack.send(true);
                        }
                        interactive_burst += 1;
                        continue;
                    } else if let Some((_, ack)) = active_bulk.take() {
                        let _ = ack.send(true);
                    }
                }

                // 5. Emit one offline message (or deferred live message once cursor
                //    is exhausted), resetting the interactive burst counter.
                interactive_burst = 0;
                if let Some(entry) = non_sm_backlog.pop_front() {
                    if write_frame_with_abort(
                        &mut write_half,
                        &entry.stanza_xml,
                        write_timeout,
                        &writer_abort,
                        mode,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    if let Some(oid) = entry.offline_id
                        && let Err(err) = writer_ctx
                            .store
                            .delete_offline_ids(&writer_bare, &[oid])
                            .await
                    {
                        tracing::error!(
                            error = %err,
                            jid = %writer_bare,
                            id = oid,
                            "failed to delete delivered non-SM offline message"
                        );
                    }
                    backlog_writes_since_yield += 1;
                    if backlog_writes_since_yield >= 16 {
                        backlog_writes_since_yield = 0;
                        tokio::task::yield_now().await;
                    }
                    continue;
                }
                if writer_offline_cursor.lock().is_none()
                    && let Some(entry) = deferred_live_queue.pop_front()
                {
                    backlog_writes_since_yield = 0;
                    deferred_live_bytes = deferred_live_bytes.saturating_sub(entry.byte_len());
                    if write_frame_with_abort(
                        &mut write_half,
                        &entry.stanza_xml,
                        write_timeout,
                        &writer_abort,
                        mode,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    continue;
                }
            }

            let ack_deadline_opt = writer_ack_wait.lock().map(|since| since + ack_timeout);
            let next_item: Option<SmWriterItem> = if let Some(item) = post_replay_queue.pop_front()
            {
                if let SmWriterItem::Stanza(ref e) = item {
                    post_replay_bytes = post_replay_bytes.saturating_sub(e.byte_len());
                }
                Some(item)
            } else if !enable_pending && !backlog_queue.is_empty() {
                // Stage B: fair 4:1 interleaving so client-initiated interactive
                // replies (e.g. roster/disco/MAM IQ) are not blocked behind a full
                // 1024-message offline page, while preventing query bursts from
                // starving offline delivery.
                let interactive_item = if interactive_burst < MAX_INTERACTIVE_BURST {
                    match sm_out_rx.try_recv() {
                        Ok(item) => {
                            if let SmWriterItem::Stanza(ref e) = item {
                                let len = e.byte_len();
                                let _ = writer_sm_out_bytes.try_update(
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                    |v| Some(v.saturating_sub(len)),
                                );
                            }
                            interactive_burst += 1;
                            Some(item)
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                if let Some(item) = interactive_item {
                    backlog_writes_since_yield = 0;
                    Some(item)
                } else if let Some(entry) = backlog_queue.pop_front() {
                    interactive_burst = 0;
                    backlog_bytes = backlog_bytes.saturating_sub(entry.byte_len());
                    backlog_writes_since_yield += 1;
                    if backlog_writes_since_yield >= 16 {
                        backlog_writes_since_yield = 0;
                        tokio::task::yield_now().await;
                    }
                    Some(SmWriterItem::Stanza(entry))
                } else {
                    backlog_writes_since_yield = 0;
                    None
                }
            } else if !enable_pending
                && offline_retry_at.is_none()
                && writer_offline_cursor.lock().is_none()
                && backlog_queue.is_empty()
                && held_pending.is_empty()
                && held_unsent.is_empty()
                && held_presence.is_empty()
                && let Some(entry) = deferred_live_queue.pop_front()
            {
                interactive_burst = 0;
                backlog_writes_since_yield = 0;
                deferred_live_bytes = deferred_live_bytes.saturating_sub(entry.byte_len());
                Some(SmWriterItem::Stanza(entry))
            } else {
                backlog_writes_since_yield = 0;
                let next_r_sleep = async {
                    if let Some(d) = next_r_deadline {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                let ack_timeout_sleep = async {
                    if let Some(d) = ack_deadline_opt {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                let offline_retry_sleep = async {
                    if let Some(d) = offline_retry_at {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    biased;
                    _ = writer_abort.notified() => {
                        break;
                    }
                    directive = close_rx.recv() => {
                        if let Some((_, ack)) = active_bulk.take() {
                            let _ = ack.send(false);
                        }
                        if let Some((tail, is_clean)) = directive {
                            if let Some(t) = tail {
                                let _ = write_frame_mode(&mut write_half, &t, write_timeout, mode).await;
                            }
                            if is_clean {
                                write_close_mode(&mut write_half, write_timeout, mode).await;
                                close_requested = true;
                            }
                        }
                        break;
                    }
                    _ = offline_retry_sleep, if offline_retry_at.is_some() => {
                        None
                    }
                    _ = writer_ack_notify.notified() => {
                        // Partial ack cleared ack_wait_since; schedule next `<r/>`
                        // independent of nonza writes (Item 3).
                        if writer_ack_wait.lock().is_none()
                            && writer_sm.lock().as_ref().is_some_and(|s| s.unacked_len() > 0)
                        {
                            next_r_deadline = Some(Instant::now() + ack_idle);
                        } else {
                            next_r_deadline = None;
                        }
                        None
                    }
                    _ = ack_timeout_sleep, if sm_active => {
                        let timed_out = {
                            let has_unacked = writer_sm
                                .lock()
                                .as_ref()
                                .is_some_and(|s| s.unacked_len() > 0);
                            if !has_unacked {
                                *writer_ack_wait.lock() = None;
                                false
                            } else if let Some(since) = *writer_ack_wait.lock() {
                                Instant::now() >= since + ack_timeout
                            } else {
                                false
                            }
                        };
                        if timed_out {
                            tracing::debug!(jid = %writer_bare, "SM ack timeout elapsed; treating as abnormal disconnect");
                            break;
                        }
                        None
                    }
                    Some(payload) = pong_rx.recv(), if mode == TransportMode::WebSocket => {
                        if crate::ws::write_pong_frame_with_timeout(
                            &mut write_half,
                            &payload,
                            write_timeout,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        None
                    }
                    _ = writer_offline_notify.notified() => None,
                    Some(batch) = backlog_rx.recv(), if !enable_pending => {
                        backlog_bytes = backlog_bytes.saturating_add(
                            batch.iter().map(SmOutboundEntry::byte_len).sum::<usize>(),
                        );
                        backlog_queue.extend(batch);
                        None
                    }
                    item = sm_out_rx.recv() => {
                        if let Some(SmWriterItem::Stanza(ref e)) = item {
                            let len = e.byte_len();
                            let _ = writer_sm_out_bytes.try_update(
                                Ordering::AcqRel,
                                Ordering::Acquire,
                                |v| Some(v.saturating_sub(len)),
                            );
                        }
                        item
                    }
                    frame = rx.recv() => {
                        match frame {
                            Some(OutboundFrame::CloseStream) => {
                                if let Some((_, ack)) = active_bulk.take() {
                                    let _ = ack.send(false);
                                }
                                write_close_mode(&mut write_half, write_timeout, mode).await;
                                close_requested = true;
                                break;
                            }
                            Some(other) => {
                                if let Some(entry) = frame_to_sm_entry(other, &writer_bare) {
                                    // A.2: defer live frames strictly behind ANY pending
                                    // offline backlog / cursor page / held queue in BOTH
                                    // SM and non-SM modes so nothing jumps ahead between pages.
                                    let defer_for_backlog = !non_sm_backlog.is_empty()
                                        || !backlog_queue.is_empty()
                                        || !held_pending.is_empty()
                                        || !held_unsent.is_empty()
                                        || !held_presence.is_empty()
                                        || !deferred_live_queue.is_empty()
                                        || writer_offline_cursor.lock().is_some();
                                    if defer_for_backlog {
                                        deferred_live_bytes =
                                            deferred_live_bytes.saturating_add(entry.byte_len());
                                        deferred_live_queue.push_back(entry);
                                        if sm_active {
                                            let cur_check = writer_sm.lock().as_ref().map(|s| {
                                                let total = s
                                                    .unacked_bytes()
                                                    .saturating_add(
                                                        writer_sm_out_bytes.load(Ordering::Acquire),
                                                    )
                                                    .saturating_add(post_replay_bytes)
                                                    .saturating_add(backlog_bytes)
                                                    .saturating_add(held_bytes)
                                                    .saturating_add(deferred_live_bytes);
                                                let cap =
                                                    s.limits().max_unacked_bytes.saturating_mul(2);
                                                (s.id().to_string(), total, cap)
                                            });
                                            if let Some((sm_id, total, cap)) = cur_check {
                                                let mut self_evicted = false;
                                                if let Some(ref reg) = writer_registry {
                                                    let ev = reg.record_active_bytes(&sm_id, total);
                                                    self_evicted = ev.active_session_id.as_deref()
                                                        == Some(sm_id.as_str());
                                                    dispatch_or_persist_eviction(&writer_ctx, ev)
                                                        .await;
                                                }
                                                if self_evicted || total > cap {
                                                    writer_cap_exceeded
                                                        .store(true, Ordering::Release);
                                                    tracing::warn!(
                                                        jid = %writer_bare,
                                                        total_bytes = total,
                                                        cap_bytes = cap,
                                                        "SM buffer cap exceeded while deferring live message behind backlog; closing session"
                                                    );
                                                    break;
                                                }
                                            }
                                        }
                                        None
                                    } else if sm_active && is_sm_countable_stanza(&entry.stanza_xml) {
                                        Some(SmWriterItem::Stanza(entry))
                                    } else {
                                        Some(SmWriterItem::Nonza(entry.stanza_xml))
                                    }
                                } else {
                                    None
                                }
                            }
                            None => {
                                if let Some((_, ack)) = active_bulk.take() {
                                    let _ = ack.send(false);
                                }
                                break;
                            }
                        }
                    }
                    Some(batch) = bulk_rx.recv(), if active_bulk.is_none() => {
                        active_bulk = Some((batch.frames.into(), batch.ack));
                        None
                    }
                    () = std::future::ready(()), if active_bulk.is_some() => {
                        None
                    }
                    _ = next_r_sleep, if sm_active => {
                        next_r_deadline = None;
                        let has_unacked = writer_sm.lock().as_ref().is_some_and(|s| s.unacked_len() > 0);
                        if has_unacked {
                            {
                                let mut wait = writer_ack_wait.lock();
                                if wait.is_none() {
                                    *wait = Some(Instant::now());
                                }
                            }
                            Some(SmWriterItem::Nonza(SmSession::build_request()))
                        } else {
                            None
                        }
                    }
                }
            };

            if let Some(item) = next_item {
                match item {
                    SmWriterItem::Enable {
                        session,
                        enabled_xml,
                        active_handle,
                        early_inbound_h,
                    } => {
                        // A.3: Install SM session and register `active_sm` BEFORE writing
                        // `<enabled/>` so a client sending `<resume/>` immediately upon
                        // receiving `<enabled/>` never gets `item-not-found`.
                        // Keep `writer_sm_enable_pending = true` until `<enabled/>` finishes
                        // writing so offline backlog stanzas still strictly follow `<enabled/>`.
                        let mut session = session;
                        let sm_id = session.id().to_string();
                        *writer_sm_id.lock() = Some(sm_id.clone());
                        {
                            let mut guard = writer_sm.lock();
                            let early = early_inbound_h.swap(0, Ordering::AcqRel);
                            for _ in 0..early {
                                session.record_inbound();
                            }
                            *guard = Some(*session);
                        }
                        // Hand off any un-emitted non-SM offline backlog entries to SM
                        // `backlog_queue` so mid-catch-up `<enable/>` has zero loss/dupes.
                        while let Some(entry) = non_sm_backlog.pop_back() {
                            backlog_bytes = backlog_bytes.saturating_add(entry.byte_len());
                            backlog_queue.push_front(entry);
                        }
                        writer_router.register_active_sm(sm_id.clone(), active_handle);

                        let write_res = write_frame_with_abort(
                            &mut write_half,
                            &enabled_xml,
                            write_timeout,
                            &writer_abort,
                            mode,
                        )
                        .await;
                        writer_sm_enable_pending.store(false, Ordering::Release);
                        if write_res.is_err() {
                            writer_router.unregister_active_sm(&sm_id);
                            break;
                        }
                    }
                    SmWriterItem::Nonza(xml) | SmWriterItem::Replay(xml) => {
                        if write_frame_with_abort(
                            &mut write_half,
                            &xml,
                            write_timeout,
                            &writer_abort,
                            mode,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    SmWriterItem::Stanza(entry) => {
                        // Hold `entry` in `stalled_entry` while waiting so any
                        // break/abort path preserves it automatically for drain.
                        let entry_len = entry.byte_len();
                        stalled_entry = Some(entry);
                        let mut aborted_while_waiting = false;
                        loop {
                            let is_full = writer_sm.lock().as_ref().is_some_and(|s| {
                                s.total_queued_len() >= s.limits().max_unacked
                                    || s.unacked_bytes().saturating_add(entry_len)
                                        > s.limits().max_unacked_bytes
                            });
                            if !is_full {
                                waiting_for_ack_space = false;
                                break;
                            }
                            if !waiting_for_ack_space {
                                waiting_for_ack_space = true;
                                {
                                    let mut wait = writer_ack_wait.lock();
                                    if wait.is_none() {
                                        *wait = Some(Instant::now());
                                    }
                                }
                                let req = SmSession::build_request();
                                if write_frame_with_abort(
                                    &mut write_half,
                                    &req,
                                    write_timeout,
                                    &writer_abort,
                                    mode,
                                )
                                .await
                                .is_err()
                                {
                                    aborted_while_waiting = true;
                                    break;
                                }
                            }
                            let wait_ack_since = *writer_ack_wait.lock();
                            let wait_ack_sleep = async {
                                if let Some(since) = wait_ack_since {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(
                                        since + ack_timeout,
                                    ))
                                    .await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            };
                            tokio::select! {
                                biased;
                                _ = writer_abort.notified() => {
                                    aborted_while_waiting = true;
                                    break;
                                }
                                directive = close_rx.recv() => {
                                    if let Some((tail, is_clean)) = directive {
                                        if let Some(t) = tail {
                                            let _ = write_frame_mode(&mut write_half, &t, write_timeout, mode).await;
                                        }
                                        if is_clean {
                                            write_close_mode(&mut write_half, write_timeout, mode).await;
                                            close_requested = true;
                                        }
                                    }
                                    aborted_while_waiting = true;
                                    break;
                                }
                                Some(payload) = pong_rx.recv(), if mode == TransportMode::WebSocket => {
                                    if crate::ws::write_pong_frame_with_timeout(
                                        &mut write_half,
                                        &payload,
                                        write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        aborted_while_waiting = true;
                                        break;
                                    }
                                }
                                frame = rx.recv() => {
                                    match frame {
                                        Some(OutboundFrame::CloseStream) => {
                                            write_close_mode(&mut write_half, write_timeout, mode).await;
                                            close_requested = true;
                                            aborted_while_waiting = true;
                                            break;
                                        }
                                        Some(other) => {
                                            if let Some(e) = frame_to_sm_entry(other, &writer_bare) {
                                                // Keep live frames arriving during space-wait
                                                // strictly AFTER `backlog_queue` (Item 5 / r1).
                                                deferred_live_bytes =
                                                    deferred_live_bytes.saturating_add(e.byte_len());
                                                deferred_live_queue.push_back(e);
                                                let cur_check = writer_sm.lock().as_ref().map(|s| {
                                                    let total = s
                                                        .unacked_bytes()
                                                        .saturating_add(writer_sm_out_bytes.load(Ordering::Acquire))
                                                        .saturating_add(post_replay_bytes)
                                                        .saturating_add(backlog_bytes)
                                                        .saturating_add(held_bytes)
                                                        .saturating_add(deferred_live_bytes)
                                                        .saturating_add(entry_len);
                                                    let cap = s.limits().max_unacked_bytes.saturating_mul(2);
                                                    (s.id().to_string(), total, cap)
                                                });
                                                if let Some((sm_id, total, cap)) = cur_check {
                                                    let mut self_evicted = false;
                                                    if let Some(ref reg) = writer_registry {
                                                        let ev = reg.record_active_bytes(&sm_id, total);
                                                        self_evicted = ev.active_session_id.as_deref() == Some(sm_id.as_str());
                                                        dispatch_or_persist_eviction(&writer_ctx, ev).await;
                                                    }
                                                    if self_evicted || total > cap {
                                                        writer_cap_exceeded.store(true, Ordering::Release);
                                                        tracing::warn!(jid = %writer_bare, total_bytes = total, cap_bytes = cap, "SM buffer cap exceeded while waiting for ack space; closing session");
                                                        aborted_while_waiting = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        None => {
                                            aborted_while_waiting = true;
                                            break;
                                        }
                                    }
                                }
                                _ = writer_ack_notify.notified() => {
                                    // Item 4 (`r2`): if a partial `<a/>` cleared `ack_wait_since`
                                    // while ack space is still insufficient, re-send `<r/>` and
                                    // restart the ack deadline instead of sleeping forever.
                                    let should_rerequest = writer_ack_wait.lock().is_none()
                                        && writer_sm
                                            .lock()
                                            .as_ref()
                                            .is_some_and(|s| s.unacked_len() > 0);
                                    if should_rerequest {
                                        waiting_for_ack_space = false;
                                    }
                                }
                                _ = wait_ack_sleep => {
                                    let timed_out = {
                                        let has_unacked = writer_sm
                                            .lock()
                                            .as_ref()
                                            .is_some_and(|s| s.unacked_len() > 0);
                                        if !has_unacked {
                                            *writer_ack_wait.lock() = None;
                                            false
                                        } else if let Some(since) = *writer_ack_wait.lock() {
                                            Instant::now() >= since + ack_timeout
                                        } else {
                                            false
                                        }
                                    };
                                    if timed_out {
                                        aborted_while_waiting = true;
                                        break;
                                    }
                                }
                                _ = writer_space.notified() => {}
                            }
                        }
                        if aborted_while_waiting {
                            break;
                        }
                        let Some(entry) = stalled_entry.take() else {
                            continue;
                        };

                        // Count and insert into `unacked` BEFORE writing to socket so
                        // an immediate client `<a/>` or mid-write abort never causes
                        // `handled-count-too-high`!
                        let bytes_to_write = entry.stanza_xml.clone();
                        let (need_req, global_ev) = {
                            let mut guard = writer_sm.lock();
                            if let Some(ref mut s) = *guard {
                                let _ = s.record_outbound_entry(entry);
                                writer_unwritten.store(s.total_queued_len(), Ordering::Release);
                                let need_r = if s.should_request_ack() {
                                    s.reset_since_last_req();
                                    true
                                } else {
                                    false
                                };
                                let total_bytes = s
                                    .unacked_bytes()
                                    .saturating_add(writer_sm_out_bytes.load(Ordering::Acquire))
                                    .saturating_add(post_replay_bytes)
                                    .saturating_add(backlog_bytes)
                                    .saturating_add(held_bytes)
                                    .saturating_add(deferred_live_bytes);
                                let ev = writer_registry
                                    .as_ref()
                                    .map(|reg| reg.record_active_bytes(s.id(), total_bytes));
                                (need_r, ev)
                            } else {
                                (false, None)
                            }
                        };
                        if let Some(ev) = global_ev {
                            dispatch_or_persist_eviction(&writer_ctx, ev).await;
                        }

                        let write_res = write_frame_with_abort(
                            &mut write_half,
                            &bytes_to_write,
                            write_timeout,
                            &writer_abort,
                            mode,
                        )
                        .await;
                        if write_res.is_err() {
                            // Already recorded in `unacked`; leave it there so it
                            // replays with the exact same `seq` if client got bytes.
                            break;
                        }

                        if need_req {
                            next_r_deadline = None;
                            {
                                let mut wait = writer_ack_wait.lock();
                                if wait.is_none() {
                                    *wait = Some(Instant::now());
                                }
                            }
                            let req = SmSession::build_request();
                            if write_frame_with_abort(
                                &mut write_half,
                                &req,
                                write_timeout,
                                &writer_abort,
                                mode,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        } else if next_r_deadline.is_none() && writer_ack_wait.lock().is_none() {
                            next_r_deadline = Some(Instant::now() + ack_idle);
                        }
                    }
                }
                continue;
            }

            // Non-SM bulk delivery turn: write one stanza per loop turn so
            // `close_rx` and live `rx` frames can always preempt.
            if let Some((ref mut queue, _)) = active_bulk {
                if let Some(xml) = queue.pop_front() {
                    if write_frame_mode(&mut write_half, &xml, write_timeout, mode)
                        .await
                        .is_err()
                    {
                        if let Some((_, ack)) = active_bulk.take() {
                            let _ = ack.send(false);
                        }
                        break;
                    }
                    if queue.is_empty()
                        && let Some((_, ack)) = active_bulk.take()
                    {
                        let _ = ack.send(true);
                    }
                } else if let Some((_, ack)) = active_bulk.take() {
                    let _ = ack.send(true);
                }
            }
        }

        if let Some((_, ack)) = active_bulk.take() {
            let _ = ack.send(false);
        }
        let unsent_frames = drain_writer_queues(
            DrainQueues {
                stalled: stalled_entry,
                post_replay: &mut post_replay_queue,
                backlog: &mut backlog_queue,
                held_pending: &mut held_pending,
                held_unsent: &mut held_unsent,
                held_presence: &mut held_presence,
                deferred_live: &mut deferred_live_queue,
                sm_out_rx: &mut sm_out_rx,
                rx: &mut rx,
            },
            &writer_sm,
            &writer_bare,
            &writer_sm_out_bytes,
        )
        .await;
        let _ = writer_closed_tx.send(());
        (unsent_frames, close_requested)
    });

    let evicted = handle.eviction_notifier();
    let mut clean_close = false;
    let mut takeover_reply: Option<oneshot::Sender<TakeoverPayload>> = None;
    let rebind_done_tx = ctx
        .router
        .register_rebind_waiter(full_jid.clone(), session_state.session_id);

    loop {
        let next = tokio::select! {
            biased;
            res = &mut takeover_rx, if takeover_reply.is_none() => {
                if let Ok(reply_tx) = res {
                    takeover_reply = Some(reply_tx);
                    abort_write.notify_one();
                }
                break;
            }
            _ = &mut writer_closed_rx => break,
            _ = evicted.notified() => {
                tracing::debug!(peer = %peer_addr, jid = %full_jid, "closing evicted slow-consumer session");
                let _ = close_tx.try_send((None, false));
                break;
            }
            ev = read_next_event_mode(&mut read_half, &mut reader, &mut events, &mut ws_frag, &pong_tx, mode) => ev,
        };
        match next {
            Ok(Some(StreamEvent::Stanza(stanza))) if stanza.namespace == NS_SM => {
                match stanza.name.as_str() {
                    "enable" => {
                        let Some(ref registry) = ctx.services.sm_registry else {
                            let fail = SmSession::build_failed("feature-not-implemented", None);
                            let _ = sm_out_tx.send(SmWriterItem::Nonza(fail));
                            continue;
                        };
                        if sm_enabled_requested
                            || sm_shared.lock().is_some()
                            || active_sm_id_shared.lock().is_some()
                        {
                            let fail = SmSession::build_failed("unexpected-request", None);
                            let _ = sm_out_tx.send(SmWriterItem::Nonza(fail));
                            continue;
                        }
                        let resume = stanza
                            .attr("resume")
                            .is_some_and(|v| v == "true" || v == "1");
                        match SmSession::enable_with_limits(
                            full_jid.clone(),
                            resume,
                            registry.limits(),
                        ) {
                            Ok((mut sess, enabled_xml)) => {
                                sess.initial_presence_sent = session_state.initial_presence_sent;
                                sess.inherited_presence = session_state.inherited_presence;
                                sm_enabled_requested = true;
                                sm_enable_pending.store(true, Ordering::Release);
                                early_inbound_h.store(0, Ordering::Release);
                                let active_handle = Arc::new(ActiveSmHandle {
                                    owner: full_jid.clone(),
                                    session_id: handle.id(),
                                    abort_write: Arc::clone(&abort_write),
                                    takeover_tx: Mutex::new(takeover_tx_slot.lock().take()),
                                    unwritten_count: Arc::clone(&unwritten_count),
                                });
                                let _ = sm_out_tx.send(SmWriterItem::Enable {
                                    session: Box::new(sess),
                                    enabled_xml,
                                    active_handle,
                                    early_inbound_h: Arc::clone(&early_inbound_h),
                                });
                            }
                            Err(_) => {
                                let fail = SmSession::build_failed("unexpected-request", None);
                                let _ = sm_out_tx.send(SmWriterItem::Nonza(fail));
                            }
                        }
                    }
                    "r" => {
                        let ack_xml = {
                            let guard = sm_shared.lock();
                            if let Some(s) = guard.as_ref() {
                                Some(s.build_ack())
                            } else if sm_enabled_requested {
                                Some(format!(
                                    "<a xmlns='{NS_SM}' h='{}'/>",
                                    early_inbound_h.load(Ordering::Acquire)
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(xml) = ack_xml {
                            let _ = sm_out_tx.send(SmWriterItem::Nonza(xml));
                        }
                    }
                    "a" => {
                        let Some(h) = stanza.attr("h").and_then(|v| v.parse::<u32>().ok()) else {
                            continue;
                        };
                        let ack_res = {
                            let mut guard = sm_shared.lock();
                            guard.as_mut().map(|s| {
                                let old_len = s.total_queued_len();
                                let old_bytes = s.unacked_bytes();
                                let r = s.handle_ack_checked(h);
                                let bytes = s.unacked_bytes();
                                let id = s.id().to_string();
                                let total_len = s.total_queued_len();
                                let progressed = total_len < old_len || bytes < old_bytes;
                                (r, id, bytes, total_len, s.unacked_len() == 0, progressed)
                            })
                        };
                        if let Some((res, sm_id, bytes, total_len, empty, progressed)) = ack_res {
                            match res {
                                Ok(acked_offline_ids) => {
                                    unwritten_count.store(total_len, Ordering::Release);
                                    if empty {
                                        *ack_wait_since.lock() = None;
                                        ack_notify.notify_one();
                                    } else if progressed {
                                        // Item 3: partial ack clears ack_wait_since;
                                        // writer schedules a fresh next_r_deadline.
                                        *ack_wait_since.lock() = None;
                                        ack_notify.notify_one();
                                    }
                                    if let Some(ref reg) = ctx.services.sm_registry {
                                        let ev = reg.record_active_bytes(&sm_id, bytes);
                                        dispatch_or_persist_eviction(&ctx, ev).await;
                                    }
                                    space_notify.notify_one();
                                    if !acked_offline_ids.is_empty()
                                        && let Err(err) = ctx
                                            .store
                                            .delete_offline_ids(&bare_jid, &acked_offline_ids)
                                            .await
                                    {
                                        tracing::error!(
                                            error = %err,
                                            jid = %full_jid,
                                            count = acked_offline_ids.len(),
                                            "failed to delete SM-acknowledged offline messages"
                                        );
                                    }
                                }
                                Err(error_xml) => {
                                    let _ = close_tx.try_send((
                                        Some(format_fatal_sm_error(error_xml, mode)),
                                        true,
                                    ));
                                    clean_close = true;
                                    break;
                                }
                            }
                        }
                    }
                    "resume" => {
                        let fail = SmSession::build_failed("unexpected-request", None);
                        let _ = sm_out_tx.send(SmWriterItem::Nonza(fail));
                    }
                    _ => {}
                }
            }
            Ok(Some(StreamEvent::Stanza(stanza))) => {
                session_state.defer_offline_catchup = true;
                let replies = match CatchUnwind(Box::pin(dispatch_stanza(
                    &ctx,
                    &mut session_state,
                    &stanza,
                )))
                .await
                {
                    Ok(replies) => replies,
                    Err(_) => {
                        tracing::error!(
                            peer = %peer_addr,
                            jid = %full_jid,
                            stanza = %stanza.name,
                            "panic while dispatching stanza; terminating session with clean persistence"
                        );
                        clean_close = true;
                        let _ = close_tx.try_send((None, false));
                        break;
                    }
                };
                if session_state.offline_catchup_requested {
                    session_state.offline_catchup_requested = false;
                    let mut cursor = offline_cursor_shared.lock();
                    if cursor.is_none() {
                        *cursor = Some(OfflinePageCursor::start());
                    }
                    drop(cursor);
                    offline_notify.notify_one();
                }
                let pending_ids = std::mem::take(&mut session_state.pending_offline_ids);
                let sm_limits_opt = {
                    let mut guard = sm_shared.lock();
                    if let Some(ref mut s) = *guard {
                        s.record_inbound();
                        s.initial_presence_sent = session_state.initial_presence_sent;
                        s.inherited_presence = session_state.inherited_presence;
                        s.carbons_enabled = ctx
                            .router
                            .is_carbons_enabled(&bare_jid, session_state.session_id);
                        s.csi_inactive = session_state.csi.is_inactive();
                        Some(s.limits())
                    } else if sm_enabled_requested {
                        early_inbound_h.fetch_add(1, Ordering::AcqRel);
                        ctx.services.sm_registry.as_ref().map(|reg| reg.limits())
                    } else {
                        None
                    }
                };
                if let Some(limits) = sm_limits_opt {
                    let non_offline_count = replies.len().saturating_sub(pending_ids.len());
                    let mut reply_iter = replies.into_iter();
                    let mut id_iter = pending_ids.into_iter();
                    let max_pending_bytes = limits.max_unacked_bytes.saturating_mul(2);
                    let mut exceeded = false;
                    for xml in reply_iter.by_ref().take(non_offline_count) {
                        let entry =
                            SmOutboundEntry::new(xml, bare_jid.clone(), now_epoch_ms(), None);
                        let cur = sm_out_bytes.fetch_add(entry.byte_len(), Ordering::AcqRel)
                            + entry.byte_len();
                        if cur > max_pending_bytes {
                            exceeded = true;
                        }
                        let _ = sm_out_tx.send(SmWriterItem::Stanza(entry));
                    }
                    let existing_offline_ids = {
                        let guard = sm_shared.lock();
                        guard
                            .as_ref()
                            .map(SmSession::offline_ids)
                            .unwrap_or_default()
                    };
                    let mut offline_batch = Vec::new();
                    for xml in reply_iter {
                        let oid = id_iter.next();
                        if let Some(id) = oid
                            && (existing_offline_ids.contains(&id)
                                || resume_queued_offline_ids.contains(&id))
                        {
                            continue;
                        }
                        let entry =
                            SmOutboundEntry::new(xml, bare_jid.clone(), now_epoch_ms(), oid);
                        if oid.is_some() {
                            // Item 1: DB-backed offline backlog drains via dedicated
                            // queue without inflating `sm_out_bytes` or closing connection.
                            offline_batch.push(entry);
                        } else {
                            let cur = sm_out_bytes.fetch_add(entry.byte_len(), Ordering::AcqRel)
                                + entry.byte_len();
                            if cur > max_pending_bytes {
                                exceeded = true;
                            }
                            let _ = sm_out_tx.send(SmWriterItem::Stanza(entry));
                        }
                    }
                    if !offline_batch.is_empty() {
                        let _ = backlog_tx.send(offline_batch);
                    }
                    if exceeded {
                        tracing::warn!(jid = %full_jid, "SM outbound pending buffer exceeded cap; closing session to persist");
                        let _ = close_tx.try_send((None, false));
                        break;
                    }
                } else if !send_bulk_replies(
                    &ctx,
                    &bare_jid,
                    &bulk_tx,
                    &evicted,
                    &mut writer_closed_rx,
                    replies,
                    pending_ids,
                )
                .await
                {
                    let _ = close_tx.try_send((None, false));
                    break;
                }
            }
            Ok(Some(StreamEvent::StreamOpen)) => {
                let stream_id = random_hex_id();
                let header = match mode {
                    TransportMode::XmlStream => {
                        build_stream_open_with_features(ctx.domain.as_str(), &stream_id, "")
                    }
                    TransportMode::WebSocket => format!(
                        "<open xmlns=\"{}\" from=\"{}\" id=\"{stream_id}\" version=\"1.0\"/>",
                        crate::ws::NS_FRAMING,
                        ctx.domain.as_str()
                    ),
                };
                if sm_shared.lock().is_some() {
                    let _ = sm_out_tx.send(SmWriterItem::Nonza(header));
                } else if !send_bulk_replies(
                    &ctx,
                    &bare_jid,
                    &bulk_tx,
                    &evicted,
                    &mut writer_closed_rx,
                    vec![header],
                    Vec::new(),
                )
                .await
                {
                    let _ = close_tx.try_send((None, false));
                    break;
                }
            }
            Ok(Some(StreamEvent::StreamClose)) => {
                clean_close = true;
                let _ = close_tx.try_send((None, true));
                break;
            }
            Ok(None) => {
                let _ = close_tx.try_send((None, false));
                break;
            }
            Err(SessionReadError::Xml(err)) => {
                let cond = match err {
                    XmlError::PolicyViolation(_) => "policy-violation",
                    XmlError::MalformedXml(_) => "not-well-formed",
                };
                let err_xml = match mode {
                    TransportMode::XmlStream => {
                        format!("<stream:error><{cond} xmlns=\"{NS_STREAMS_ERR}\"/></stream:error>")
                    }
                    TransportMode::WebSocket => crate::ws::ws_stream_error_xml(cond),
                };
                let _ = close_tx.try_send((Some(err_xml), true));
                break;
            }
            Err(SessionReadError::Io(err)) => {
                tracing::debug!(peer = %peer_addr, jid = %full_jid, error = %err, "session read error");
                let _ = close_tx.try_send((None, false));
                break;
            }
        }
    }

    let active_sm_id = active_sm_id_shared.lock().take();
    // Hold hibernating transition waiter across `unregister_active_sm` -> `hibernate_session`
    // so an immediate `<resume/>` never hits a visible gap (Item 9 / r10).
    let _hib_guard = active_sm_id.as_deref().map(|sm_id| {
        ctx.router.begin_hibernating(sm_id);
        HibernatingGuard {
            router: &ctx.router,
            sm_id: sm_id.to_owned(),
        }
    });
    if let Some(ref sm_id) = active_sm_id {
        ctx.router.unregister_active_sm(sm_id);
    }
    let replaced_by_bind = handle.was_replaced_by_bind();
    let eviction_done_tx = handle.eviction_done_sender();
    let notify_eviction_done = |res: Result<(), String>| {
        if let Some(tx) = eviction_done_tx.lock().take() {
            let _ = tx.send(res);
        }
    };
    drop(handle);
    let (unsent_frames, writer_closed_clean) = writer_task.await.unwrap_or_default();
    if writer_closed_clean {
        clean_close = true;
    }

    // Check if takeover arrived right as we exited the loop.
    if takeover_reply.is_none()
        && let Ok(reply_tx) = takeover_rx.try_recv()
    {
        takeover_reply = Some(reply_tx);
    }

    if let Some(reply_tx) = takeover_reply {
        let taken_sm = sm_shared.lock().take();
        let mut persist_res: Result<(), String> = Ok(());
        if let Some(mut sm_sess) = taken_sm {
            let carbons_on = ctx
                .router
                .is_carbons_enabled(&bare_jid, session_state.session_id);
            sm_sess.carbons_enabled = carbons_on;
            sm_sess.csi_inactive = session_state.csi.is_inactive();
            sm_sess.initial_presence_sent = session_state.initial_presence_sent;
            sm_sess.inherited_presence = session_state.inherited_presence;
            let payload = TakeoverPayload {
                sm_session: sm_sess,
                unsent_frames,
                initial_presence_sent: session_state.initial_presence_sent,
                inherited_presence: session_state.inherited_presence,
                carbons_enabled: carbons_on,
            };
            if let Err(mut returned) = reply_tx.send(payload) {
                // New connection timed out waiting for takeover: recover session
                // instead of dropping it!
                for frame in returned.unsent_frames {
                    if let Some(e) = frame_to_sm_entry(frame, &bare_jid) {
                        returned.sm_session.force_push_pending(e);
                    }
                }
                if returned.sm_session.resume_enabled()
                    && !returned.sm_session.is_overflowed()
                    && !cap_exceeded.load(Ordering::Acquire)
                {
                    let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
                    let ev = ctx.router.hibernate_session(
                        &bare_jid,
                        session_state.session_id,
                        returned.sm_session,
                        Instant::now(),
                    );
                    if !ev.is_empty() {
                        persist_evicted_sessions(&ctx, ev).await;
                    }
                    drop(_persist_guard);
                } else {
                    let _bytes_guard = ctx.services.sm_registry.as_ref().map(|reg| {
                        ActiveBytesGuard::new(Arc::clone(reg), returned.sm_session.id().to_string())
                    });
                    let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
                    persist_res = persist_session_to_offline(
                        ctx.store.as_ref(),
                        &mut returned.sm_session,
                        ctx.muc_domain.as_deref(),
                    )
                    .await
                    .map(|_| ())
                    .map_err(|err| err.to_string());
                    drop(_persist_guard);
                    ctx.router.unregister(&bare_jid, session_state.session_id);
                    if (returned.initial_presence_sent || returned.inherited_presence)
                        && !ctx.router.has_full_jid(&full_jid)
                    {
                        let mut pres_state =
                            SessionState::new(full_jid.clone(), session_state.session_id);
                        pres_state.initial_presence_sent = returned.initial_presence_sent;
                        pres_state.inherited_presence = returned.inherited_presence;
                        presence::broadcast_unavailable(&ctx, &pres_state).await;
                    }
                }
            }
        } else {
            persist_res = persist_unsent_frames_checked(&ctx, &bare_jid, unsent_frames).await;
            ctx.router.unregister(&bare_jid, session_state.session_id);
        }
        ctx.router
            .remove_rebind_waiter(&full_jid, session_state.session_id);
        drop(evicted_persist_guard);
        let _ = rebind_done_tx.send(());
        notify_eviction_done(persist_res);
        return;
    }

    let maybe_sm = sm_shared.lock().take();
    if let Some(mut sm_sess) = maybe_sm {
        sm_sess.carbons_enabled = ctx
            .router
            .is_carbons_enabled(&bare_jid, session_state.session_id);
        sm_sess.csi_inactive = session_state.csi.is_inactive();
        sm_sess.initial_presence_sent = session_state.initial_presence_sent;
        sm_sess.inherited_presence = session_state.inherited_presence;
        // Lossless fold of any remaining unsent frames.
        for frame in unsent_frames {
            if let Some(e) = frame_to_sm_entry(frame, &bare_jid) {
                sm_sess.force_push_pending(e);
            }
        }
        let must_persist_directly = clean_close
            || replaced_by_bind
            || !sm_sess.resume_enabled()
            || sm_sess.is_overflowed()
            || cap_exceeded.load(Ordering::Acquire);
        if must_persist_directly {
            let _bytes_guard = ctx
                .services
                .sm_registry
                .as_ref()
                .map(|reg| ActiveBytesGuard::new(Arc::clone(reg), sm_sess.id().to_string()));
            let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
            let persist_res = persist_session_to_offline(
                ctx.store.as_ref(),
                &mut sm_sess,
                ctx.muc_domain.as_deref(),
            )
            .await
            .map(|_| ())
            .map_err(|err| err.to_string());
            drop(_persist_guard);
            ctx.router.unregister(&bare_jid, session_state.session_id);
            ctx.router
                .remove_rebind_waiter(&full_jid, session_state.session_id);
            drop(evicted_persist_guard);
            let _ = rebind_done_tx.send(());
            notify_eviction_done(persist_res);
            if !ctx.router.has_full_jid(&full_jid) {
                presence::broadcast_unavailable(&ctx, &session_state).await;
            }
        } else {
            // Atomic router removal + hibernation under router lock (zero gap).
            let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
            let evicted_sessions = ctx.router.hibernate_session(
                &bare_jid,
                session_state.session_id,
                sm_sess,
                Instant::now(),
            );
            if !evicted_sessions.is_empty() {
                persist_evicted_sessions(&ctx, evicted_sessions).await;
            }
            drop(_persist_guard);
            ctx.router
                .remove_rebind_waiter(&full_jid, session_state.session_id);
            drop(evicted_persist_guard);
            let _ = rebind_done_tx.send(());
            notify_eviction_done(Ok(()));
        }
    } else {
        let _persist_guard = PersistGuard::for_account(&ctx.router, bare_jid.clone());
        let persist_res = persist_unsent_frames_checked(&ctx, &bare_jid, unsent_frames).await;
        drop(_persist_guard);
        ctx.router.unregister(&bare_jid, session_state.session_id);
        ctx.router
            .remove_rebind_waiter(&full_jid, session_state.session_id);
        drop(evicted_persist_guard);
        let _ = rebind_done_tx.send(());
        notify_eviction_done(persist_res);
        if !ctx.router.has_full_jid(&full_jid) {
            presence::broadcast_unavailable(&ctx, &session_state).await;
        }
    }
}

/// Top-level handler for a STARTTLS listener connection (port 5222).
pub async fn handle_starttls_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    tls_live: Live<Arc<rustls::ServerConfig>>,
    ctx: Arc<HandlerContext>,
) {
    let open = Session::new_open(stream, peer_addr, ctx);
    let Some(tls) = open.negotiate_starttls(&tls_live).await else {
        return;
    };
    let Some(auth) = tls.authenticate().await else {
        return;
    };
    let Some(bound) = auth.bind().await else {
        return;
    };
    bound.run().await;
}

/// Top-level handler for a Direct TLS listener connection (port 5223).
pub async fn handle_direct_tls_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    tls_live: Live<Arc<rustls::ServerConfig>>,
    ctx: Arc<HandlerContext>,
) {
    let acceptor = TlsAcceptor::from(Arc::clone(&*tls_live.get()));
    let tls_stream = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            tracing::debug!(peer = %peer_addr, error = %err, "Direct TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer_addr, "Direct TLS handshake timed out");
            return;
        }
    };
    let tls = Session::new_tls(tls_stream, peer_addr, ctx);
    let Some(auth) = tls.authenticate().await else {
        return;
    };
    let Some(bound) = auth.bind().await else {
        return;
    };
    bound.run().await;
}

fn build_stream_open_with_features(domain: &str, id: &str, features_inner: &str) -> String {
    let mut out = format!(
        "<?xml version='1.0'?><stream:stream from=\"{domain}\" id=\"{id}\" \
         version=\"1.0\" xmlns=\"{NS_JABBER_CLIENT}\" xmlns:stream=\"{NS_STREAM}\">"
    );
    if !features_inner.is_empty() {
        out.push_str("<stream:features>");
        out.push_str(features_inner);
        out.push_str("</stream:features>");
    }
    out
}

fn extract_tls_exporter(stream: &TlsStream<TcpStream>) -> Option<Vec<u8>> {
    let conn = stream.get_ref().1;
    let mut out = vec![0_u8; 32];
    conn.export_keying_material(&mut out, b"EXPORTER-Channel-Binding", None)
        .ok()?;
    let _ = TLS_EXPORTER_CB_NAME;
    Some(out)
}

fn random_hex_id() -> String {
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

const BULK_BATCH_SIZE: usize = 8;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

struct BulkBatch {
    frames: Vec<String>,
    ack: tokio::sync::oneshot::Sender<bool>,
}

/// Sends `replies` in small batches on the dedicated bulk channel, waiting for
/// the writer task to flush each batch to the socket before deleting any
/// corresponding offline message IDs from the store.
async fn send_bulk_replies(
    ctx: &HandlerContext,
    bare_jid: &crate::jid::BareJid,
    bulk_tx: &mpsc::Sender<BulkBatch>,
    evicted: &tokio::sync::Notify,
    writer_closed_rx: &mut tokio::sync::oneshot::Receiver<()>,
    replies: Vec<String>,
    pending_offline_ids: Vec<i64>,
) -> bool {
    if replies.is_empty() {
        return true;
    }
    let non_offline_count = replies.len().saturating_sub(pending_offline_ids.len());
    let mut reply_iter = replies.into_iter();
    let mut offline_id_iter = pending_offline_ids.into_iter();

    // First send any non-offline prefix (e.g. contact presences) without deleting IDs.
    let mut non_offline: Vec<String> = reply_iter.by_ref().take(non_offline_count).collect();
    while !non_offline.is_empty() {
        let split_at = non_offline.len().min(BULK_BATCH_SIZE);
        let tail = non_offline.split_off(split_at);
        let batch = std::mem::replace(&mut non_offline, tail);
        if !send_one_bulk_batch(bulk_tx, evicted, writer_closed_rx, batch).await {
            return false;
        }
    }

    // Then send offline messages in small batches; delete each batch ONLY after flush ack.
    let remaining_replies: Vec<String> = reply_iter.collect();
    let remaining_ids: Vec<i64> = offline_id_iter.by_ref().collect();
    let mut idx = 0_usize;
    while idx < remaining_replies.len() {
        let end = (idx + BULK_BATCH_SIZE).min(remaining_replies.len());
        let batch_frames = remaining_replies[idx..end].to_vec();
        let id_end = end.min(remaining_ids.len());
        let batch_ids = if idx < remaining_ids.len() {
            remaining_ids[idx..id_end].to_vec()
        } else {
            Vec::new()
        };
        if !send_one_bulk_batch(bulk_tx, evicted, writer_closed_rx, batch_frames).await {
            return false;
        }
        if !batch_ids.is_empty()
            && let Err(err) = ctx.store.delete_offline_ids(bare_jid, &batch_ids).await
        {
            tracing::error!(
                error = %err,
                jid = %bare_jid,
                count = batch_ids.len(),
                "failed to delete delivered offline messages"
            );
        }
        idx = end;
    }
    true
}

async fn send_one_bulk_batch(
    bulk_tx: &mpsc::Sender<BulkBatch>,
    evicted: &tokio::sync::Notify,
    writer_closed_rx: &mut tokio::sync::oneshot::Receiver<()>,
    frames: Vec<String>,
) -> bool {
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<bool>();
    let batch = BulkBatch {
        frames,
        ack: ack_tx,
    };
    tokio::select! {
        biased;
        _ = &mut *writer_closed_rx => return false,
        _ = evicted.notified() => return false,
        sent = bulk_tx.send(batch) => {
            if sent.is_err() {
                return false;
            }
        }
    }
    tokio::select! {
        biased;
        _ = &mut *writer_closed_rx => false,
        _ = evicted.notified() => false,
        acked = ack_rx => matches!(acked, Ok(true)),
    }
}

async fn shutdown_write_half<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), std::io::Error> {
    match timeout(SHUTDOWN_TIMEOUT, writer.shutdown()).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "socket shutdown timed out",
        )),
    }
}

async fn write_all_flush_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    write_timeout: Duration,
) -> Result<(), std::io::Error> {
    match timeout(write_timeout, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "socket write timed out",
        )),
    }
}

async fn write_all_flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), std::io::Error> {
    write_all_flush_with_timeout(writer, bytes, crate::handlers::DEFAULT_WRITE_TIMEOUT).await
}

async fn write_all_flush_default<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), std::io::Error> {
    write_all_flush_with_timeout(writer, bytes, crate::handlers::DEFAULT_WRITE_TIMEOUT).await
}

async fn send_sasl_not_authorized<W: AsyncWrite + Unpin>(writer: &mut W) {
    let fail = format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>");
    let _ = write_all_flush_default(writer, fail.as_bytes()).await;
}

async fn send_xml_stream_error<W: AsyncWrite + Unpin>(writer: &mut W, err: &XmlError) {
    let cond = match err {
        XmlError::PolicyViolation(_) => "policy-violation",
        XmlError::MalformedXml(_) => "not-well-formed",
    };
    send_stream_error(writer, cond).await;
}

async fn send_stream_error<W: AsyncWrite + Unpin>(writer: &mut W, condition: &str) {
    let msg = format!(
        "<stream:error><{condition} xmlns=\"{NS_STREAMS_ERR}\"/></stream:error></stream:stream>"
    );
    let _ = write_all_flush_default(writer, msg.as_bytes()).await;
    let _ = shutdown_write_half(writer).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn stream_reader_emits_self_closing_starttls_and_presence() -> Result<(), String> {
        let mut reader = StreamReader::new();
        let evs1 = reader
            .feed(b"<stream:stream to=\"example.com\" xmlns=\"jabber:client\" xmlns:stream=\"http://etherx.jabber.org/streams\" version=\"1.0\">")
            .must()?;
        assert_eq!(evs1.len(), 1);
        assert!(matches!(evs1[0], StreamEvent::StreamOpen));

        let evs2 = reader
            .feed(b"<starttls xmlns=\"urn:ietf:params:xml:ns:xmpp-tls\"/>")
            .must()?;
        assert_eq!(evs2.len(), 1);
        match &evs2[0] {
            StreamEvent::Stanza(el) => {
                assert_eq!(el.name, "starttls");
                assert_eq!(el.namespace, NS_TLS);
            }
            _ => return Err("expected starttls stanza".to_string()),
        }

        let evs3 = reader
            .feed(b"<presence to=\"bob@example.com\" type=\"subscribe\"/>")
            .must()?;
        assert_eq!(evs3.len(), 1);
        match &evs3[0] {
            StreamEvent::Stanza(el) => {
                assert_eq!(el.name, "presence");
                assert_eq!(el.attr("to"), Some("bob@example.com"));
                assert_eq!(el.attr("type"), Some("subscribe"));
            }
            _ => return Err("expected presence stanza".to_string()),
        }
        Ok(())
    }
}
