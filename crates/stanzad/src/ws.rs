//! Minimal RFC 7395 XMPP over WebSocket (`/xmpp-websocket`, subprotocol `xmpp`)
//! adapter reusing the bounded `XmlReader`, SCRAM-SHA-256, and `Router`.

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::handlers::{HandlerContext, NS_BIND, NS_SASL, SessionState, dispatch_stanza};
use crate::jid::BareJid;
use crate::router::OutboundFrame;
use crate::sasl::{self, Mechanism, ScramServer};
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
    if req.path != expected_path || !req.has_xmpp_subprotocol {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("path or xmpp subprotocol mismatch");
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

/// Writes an unmasked RFC 6455 text frame (server -> client).
pub async fn write_text_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    text: &str,
) -> Result<(), std::io::Error> {
    let payload = text.as_bytes();
    let mut header = Vec::with_capacity(10);
    header.push(0x81); // FIN + text frame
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
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Reads a single RFC 6455 text frame (client -> server), rejecting frames over
/// [`MAX_STANZA_BYTES`]. Returns `Ok(None)` on Close frame or EOF.
pub async fn read_text_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, XmlError> {
    let mut hdr = [0_u8; 2];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(XmlError::MalformedXml(err.to_string())),
    }

    let opcode = hdr[0] & 0x0F;
    if opcode == 0x8 {
        return Ok(None); // Close frame
    }
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7F;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0_u8; 2];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| XmlError::MalformedXml(e.to_string()))?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0_u8; 8];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| XmlError::MalformedXml(e.to_string()))?;
            usize::try_from(u64::from_be_bytes(ext)).unwrap_or(usize::MAX)
        }
        _ => return Err(XmlError::MalformedXml("invalid ws length".to_string())),
    };

    if payload_len > MAX_STANZA_BYTES {
        return Err(XmlError::PolicyViolation("websocket frame exceeds limit"));
    }

    let mut mask = [0_u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|e| XmlError::MalformedXml(e.to_string()))?;
    }

    let mut data = vec![0_u8; payload_len];
    reader
        .read_exact(&mut data)
        .await
        .map_err(|e| XmlError::MalformedXml(e.to_string()))?;
    if masked {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }

    String::from_utf8(data)
        .map(Some)
        .map_err(|_| XmlError::MalformedXml("non-utf8 websocket frame".to_string()))
}

/// Handles an RFC 7395 XMPP-over-WebSocket connection through `Open -> SASL -> Bind -> Bound`.
pub async fn handle_ws_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    expected_path: &str,
    ctx: Arc<HandlerContext>,
) {
    if accept_upgrade(&mut stream, expected_path).await.is_err() {
        return;
    }

    let mut scram_in_progress: Option<(ScramServer, BareJid)> = None;
    let mut authed_bare: Option<BareJid> = None;

    // Pre-bind loop: <open/>, SCRAM-SHA-256 auth, Resource Bind.
    let (full_jid, handle, mut rx) = loop {
        let frame = match timeout(WS_HANDSHAKE_TIMEOUT, read_text_frame(&mut stream)).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) | Err(_) => return,
            Ok(Err(XmlError::PolicyViolation(_))) => {
                let _ = write_text_frame(
                    &mut stream,
                    "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>",
                )
                .await;
                return;
            }
            Ok(Err(_)) => return,
        };

        let Ok(el) = parse_standalone_element(&frame) else {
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
                    format!(
                        "<stream:features xmlns:stream=\"http://etherx.jabber.org/streams\">\
                         <bind xmlns=\"{NS_BIND}\"/></stream:features>"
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
                let Ok(Some(account)) = ctx.store.get_account(&bare).await else {
                    let _ = write_text_frame(
                        &mut stream,
                        &format!("<failure xmlns=\"{NS_SASL}\"><not-authorized/></failure>"),
                    )
                    .await;
                    continue;
                };
                let Ok((server, server_first)) =
                    ScramServer::start(Mechanism::ScramSha256, &cf, &account.credential, None)
                else {
                    continue;
                };
                scram_in_progress = Some((server, bare));
                let ch = format!(
                    "<challenge xmlns=\"{NS_SASL}\">{}</challenge>",
                    BASE64.encode(server_first.as_bytes())
                );
                if write_text_frame(&mut stream, &ch).await.is_err() {
                    return;
                }
            }
            ("response", NS_SASL) if authed_bare.is_none() => {
                let Some((mut server, bare)) = scram_in_progress.take() else {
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
                let ok = format!(
                    "<success xmlns=\"{NS_SASL}\">{}</success>",
                    BASE64.encode(server_final.as_bytes())
                );
                if write_text_frame(&mut stream, &ok).await.is_err() {
                    return;
                }
                authed_bare = Some(bare);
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
                    let (handle, rx) = ctx.router.register(full.clone());
                    let id = el.attr("id").unwrap_or("bind-1");
                    let mut w = XmlWriter::new();
                    let built = (|| -> Result<String, XmlError> {
                        w.start_element("iq", &[("type", "result"), ("id", id)])?;
                        w.start_element("bind", &[("xmlns", NS_BIND)])?;
                        w.start_element("jid", &[])?;
                        w.text(full.as_str())?;
                        w.end_element()?;
                        w.end_element()?;
                        w.end_element()?;
                        w.finish()
                    })();
                    let Ok(reply) = built else {
                        ctx.router.unregister(bare, handle.id());
                        return;
                    };
                    if write_text_frame(&mut stream, &reply).await.is_err() {
                        ctx.router.unregister(bare, handle.id());
                        return;
                    }
                    break (full, handle, rx);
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

    let bare_jid = full_jid.to_bare();
    let evicted = handle.eviction_notifier();
    let mut state = SessionState {
        full_jid: full_jid.clone(),
        session_id: handle.id(),
        initial_presence_sent: false,
    };

    loop {
        tokio::select! {
            biased;
            _ = evicted.notified() => {
                let _ = write_text_frame(&mut stream, &format!("<close xmlns=\"{NS_FRAMING}\"/>")).await;
                break;
            }
            frame = rx.recv() => {
                match frame {
                    Some(OutboundFrame::Stanza(xml)) => {
                        if write_text_frame(&mut stream, &xml).await.is_err() {
                            break;
                        }
                    }
                    Some(OutboundFrame::CloseStream) => {
                        let _ = write_text_frame(&mut stream, &format!("<close xmlns=\"{NS_FRAMING}\"/>")).await;
                        break;
                    }
                    None => break,
                }
            }
            incoming = read_text_frame(&mut stream) => {
                match incoming {
                    Ok(Some(text)) => {
                        let Ok(el) = parse_standalone_element(&text) else {
                            break;
                        };
                        if el.name == "close" && el.namespace == NS_FRAMING {
                            let _ = write_text_frame(&mut stream, &format!("<close xmlns=\"{NS_FRAMING}\"/>")).await;
                            break;
                        }
                        let replies = dispatch_stanza(&ctx, &mut state, &el).await;
                        for r in replies {
                            if handle.try_send(OutboundFrame::Stanza(r)).is_err() {
                                break;
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    ctx.router.unregister(&bare_jid, handle.id());
}

fn parse_standalone_element(xml: &str) -> Result<crate::handlers::XmlElement, XmlError> {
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
                    attrs: attrs
                        .into_iter()
                        .map(|((_, k), v)| (k.as_str().to_owned(), v))
                        .collect(),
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
        let ctx = Arc::new(HandlerContext {
            domain: BareJid::parse("example.com").must()?,
            store,
            router: Arc::clone(&router),
        });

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
