//! Typestate C2S session engine enforcing `Open -> TlsEstablished -> Authenticated -> Bound`.
//!
//! Unauthenticated or unbound sessions cannot obtain a `Router` handle at compile time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rxml::Event;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::handlers::{
    HandlerContext, NS_BIND, NS_JABBER_CLIENT, NS_SASL, NS_STREAM, NS_STREAMS_ERR, NS_TLS,
    SessionState, XmlElement, XmlNode, dispatch_stanza, iq_error, presence,
};
use crate::jid::{BareJid, FullJid};
use crate::router::{OutboundFrame, SessionHandle};
use crate::sasl::{self, Mechanism, ScramServer, TLS_EXPORTER_CB_NAME};
use crate::shutdown::Live;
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
}

/// Typestate marker: bound active session holding a [`SessionHandle`] in the router.
pub struct Bound {
    full_jid: FullJid,
    handle: SessionHandle,
    rx: mpsc::Receiver<OutboundFrame>,
}

/// Streaming frame emitted by [`StreamReader`].
enum StreamEvent {
    StreamOpen,
    StreamClose,
    Stanza(XmlElement),
}

/// Wraps [`XmlReader`] to extract XMPP `<stream:stream>` boundaries and
/// complete top-level stanzas (`iq`, `presence`, `message`, `starttls`, `auth`, `response`).
struct StreamReader {
    inner: XmlReader,
    stream_opened: bool,
    stack: Vec<XmlElement>,
    pending_buf: Vec<u8>,
}

impl StreamReader {
    fn new() -> Self {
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
                    let attr_pairs: Vec<(String, String)> = attrs
                        .into_iter()
                        .map(|((_, local), val)| (local.as_str().to_owned(), val))
                        .collect();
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
        let mut scram_in_progress: Option<(ScramServer, BareJid)> = None;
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

                    let account = match self.ctx.store.get_account(&bare_jid).await {
                        Ok(Some(acc)) => acc,
                        _ => {
                            send_sasl_not_authorized(&mut self.stream).await;
                            continue;
                        }
                    };

                    let cb_slice = match mechanism {
                        Mechanism::ScramSha256Plus => self.state.channel_binding.as_deref(),
                        Mechanism::ScramSha256 => None,
                    };

                    let (server, server_first) = match ScramServer::start(
                        mechanism,
                        &client_first,
                        &account.credential,
                        cb_slice,
                    ) {
                        Ok(pair) => pair,
                        Err(_) => {
                            send_sasl_not_authorized(&mut self.stream).await;
                            continue;
                        }
                    };

                    scram_in_progress = Some((server, bare_jid));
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
                    let Some((mut server, bare_jid)) = scram_in_progress.take() else {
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
                        state: Authenticated { bare_jid },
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

                        let (handle, rx) = self.ctx.router.register(full_jid.clone());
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
                            self.ctx
                                .router
                                .unregister(&self.state.bare_jid, handle.id());
                            return None;
                        };
                        if write_all_flush(&mut self.stream, reply_xml.as_bytes())
                            .await
                            .is_err()
                        {
                            self.ctx
                                .router
                                .unregister(&self.state.bare_jid, handle.id());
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

impl Session<Bound, TlsStream<TcpStream>> {
    /// Runs the active read/write session loops until client disconnect, XML
    /// policy violation, or graceful `OutboundFrame::CloseStream`.
    pub async fn run(self) {
        let (mut read_half, mut write_half) = tokio::io::split(self.stream);
        let mut reader = self.reader;
        let mut events = self.events;
        let ctx = self.ctx;
        let full_jid = self.state.full_jid;
        let bare_jid = full_jid.to_bare();
        let handle = self.state.handle;
        let mut rx = self.state.rx;
        let peer_addr = self.peer_addr;

        let (close_tx, mut close_rx) = mpsc::channel::<Option<String>>(4);
        let (writer_closed_tx, mut writer_closed_rx) = tokio::sync::oneshot::channel::<()>();

        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    directive = close_rx.recv() => {
                        if let Some(Some(tail)) = directive {
                            let _ = write_all_flush(&mut write_half, tail.as_bytes()).await;
                        }
                        let _ = write_all_flush(&mut write_half, b"</stream:stream>").await;
                        let _ = write_half.shutdown().await;
                        break;
                    }
                    frame = rx.recv() => {
                        match frame {
                            Some(OutboundFrame::Stanza(xml)) => {
                                if write_all_flush(&mut write_half, xml.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            Some(OutboundFrame::CloseStream) => {
                                let _ = write_all_flush(&mut write_half, b"</stream:stream>").await;
                                let _ = write_half.shutdown().await;
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
            let _ = writer_closed_tx.send(());
        });

        let evicted = handle.eviction_notifier();
        let mut session_state = SessionState::new(full_jid.clone(), handle.id());

        loop {
            let next = tokio::select! {
                biased;
                _ = &mut writer_closed_rx => break,
                _ = evicted.notified() => {
                    tracing::debug!(peer = %peer_addr, jid = %full_jid, "closing evicted slow-consumer session");
                    let _ = close_tx.try_send(None);
                    break;
                }
                ev = reader.next_event(&mut read_half, &mut events) => ev,
            };
            match next {
                Ok(Some(StreamEvent::Stanza(stanza))) => {
                    let replies = dispatch_stanza(&ctx, &mut session_state, &stanza).await;
                    for reply in replies {
                        if handle.try_send(OutboundFrame::Stanza(reply)).is_err() {
                            break;
                        }
                    }
                }
                Ok(Some(StreamEvent::StreamOpen)) => {
                    let stream_id = random_hex_id();
                    let header =
                        build_stream_open_with_features(ctx.domain.as_str(), &stream_id, "");
                    if handle.try_send(OutboundFrame::Stanza(header)).is_err() {
                        break;
                    }
                }
                Ok(Some(StreamEvent::StreamClose)) | Ok(None) => {
                    let _ = close_tx.try_send(None);
                    break;
                }
                Err(SessionReadError::Xml(err)) => {
                    let cond = match err {
                        XmlError::PolicyViolation(_) => "policy-violation",
                        XmlError::MalformedXml(_) => "not-well-formed",
                    };
                    let err_xml = format!(
                        "<stream:error><{cond} xmlns=\"{NS_STREAMS_ERR}\"/></stream:error>"
                    );
                    let _ = close_tx.try_send(Some(err_xml));
                    break;
                }
                Err(SessionReadError::Io(err)) => {
                    tracing::debug!(peer = %peer_addr, jid = %full_jid, error = %err, "session read error");
                    let _ = close_tx.try_send(None);
                    break;
                }
            }
        }

        ctx.router.unregister(&bare_jid, handle.id());
        if let (Some(registry), Some(sm_sess)) = (
            ctx.services.sm_registry.as_ref(),
            session_state.sm_session.take(),
        ) {
            registry.hibernate(sm_sess, std::time::Instant::now());
        }
        presence::broadcast_unavailable(&ctx, &session_state).await;
        drop(handle);
        let _ = writer_task.await;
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

async fn write_all_flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), std::io::Error> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

async fn send_sasl_not_authorized<W: AsyncWrite + Unpin>(writer: &mut W) {
    let fail = format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>");
    let _ = write_all_flush(writer, fail.as_bytes()).await;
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
    let _ = write_all_flush(writer, msg.as_bytes()).await;
    let _ = writer.shutdown().await;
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
