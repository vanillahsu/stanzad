#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName};
use stanzad::handlers::HandlerContext;
use stanzad::jid::BareJid;
use stanzad::proxy_proto::{self, TrustedProxies, V2_HEADER_LEN, V2_SIGNATURE};
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::session;
use stanzad::store::{MemoryStore, Store, now_epoch_ms};
use stanzad::test_support::Must;
use stanzad::tls::{ALPN_XMPP_CLIENT, TlsAcceptorSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

fn make_cert_and_client_cfg(alpn: &[&[u8]]) -> Result<(TlsAcceptorSet, Arc<ClientConfig>), String> {
    let certified = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).must()?;
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.signing_key.serialize_pem().into_bytes();
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let acceptors = TlsAcceptorSet::from_pem(&cert_pem, &key_pem).must()?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).must()?;
    let mut client_cfg =
        ClientConfig::builder_with_provider(rustls_aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .must()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_cfg.alpn_protocols = alpn.iter().map(|p| (*p).to_vec()).collect();
    Ok((acceptors, Arc::new(client_cfg)))
}

async fn read_until_contains<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut String,
    needle: &str,
) -> Result<(), String> {
    let mut tmp = [0_u8; 4096];
    timeout(Duration::from_secs(5), async {
        while !buf.contains(needle) {
            let n = stream.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!(
                    "EOF before seeing {needle:?}; buffer so far: {buf:?}"
                ));
            }
            let chunk = std::str::from_utf8(&tmp[..n]).must()?;
            buf.push_str(chunk);
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| format!("timeout waiting for {needle:?}; buffer so far: {buf:?}"))?
}

async fn send_all<W: AsyncWrite + Unpin>(stream: &mut W, data: &str) -> Result<(), String> {
    stream.write_all(data.as_bytes()).await.must()?;
    stream.flush().await.must()?;
    Ok(())
}

fn scram_client_final(
    password: &[u8],
    client_first_bare: &str,
    server_first: &str,
) -> Result<String, String> {
    let mut nonce = None;
    let mut salt_b64 = None;
    let mut iterations = None;

    for field in server_first.split(',') {
        if let Some(v) = field.strip_prefix("r=") {
            nonce = Some(v);
        } else if let Some(v) = field.strip_prefix("s=") {
            salt_b64 = Some(v);
        } else if let Some(v) = field.strip_prefix("i=") {
            iterations = Some(v.parse::<u32>().must()?);
        }
    }
    let nonce = nonce.must()?;
    let salt = BASE64.decode(salt_b64.must()?).must()?;
    let iter = NonZeroU32::new(iterations.must()?).must()?;

    let mut salted = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        password,
        &mut *salted,
    );

    let client_key = {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*salted);
        let mut out = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        hmac::sign_to_buffer(&key, b"Client Key", &mut *out).must()?;
        out
    };
    let stored_key = digest(&SHA256, &*client_key);

    let without_proof = format!("c=biws,r={nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{without_proof}");
    let client_sig = {
        let key = hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
        let mut out = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        hmac::sign_to_buffer(&key, auth_msg.as_bytes(), &mut *out).must()?;
        out
    };
    let mut proof = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    for i in 0..SHA256_OUTPUT_LEN {
        proof[i] = client_key[i] ^ client_sig[i];
    }

    Ok(format!("{without_proof},p={}", BASE64.encode(*proof)))
}

fn extract_tag_text(xml: &str, open_prefix: &str, close_tag: &str) -> Result<String, String> {
    let start_idx = xml
        .find(open_prefix)
        .ok_or_else(|| format!("missing {open_prefix} in {xml}"))?;
    let after_open = xml[start_idx..]
        .find('>')
        .ok_or_else(|| format!("unclosed {open_prefix} in {xml}"))?;
    let content_start = start_idx + after_open + 1;
    let end_rel = xml[content_start..]
        .find(close_tag)
        .ok_or_else(|| format!("missing {close_tag} in {xml}"))?;
    Ok(xml[content_start..content_start + end_rel].to_string())
}

async fn login_over_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    username: &str,
    password: &str,
    resource: &str,
) -> Result<String, String> {
    let mut buf = String::new();
    send_all(
        stream,
        "<stream:stream to=\"example.com\" xmlns=\"jabber:client\" xmlns:stream=\"http://etherx.jabber.org/streams\" version=\"1.0\">",
    )
    .await?;
    read_until_contains(stream, &mut buf, "SCRAM-SHA-256").await?;
    buf.clear();

    let client_first_bare = format!("n={username},r=clientNonce_{username}");
    let client_first = format!("n,,{client_first_bare}");
    send_all(
        stream,
        &format!(
            "<auth xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\" mechanism=\"SCRAM-SHA-256\">{}</auth>",
            BASE64.encode(client_first.as_bytes())
        ),
    )
    .await?;
    read_until_contains(stream, &mut buf, "</challenge>").await?;
    let challenge_b64 = extract_tag_text(&buf, "<challenge", "</challenge>")?;
    let server_first_bytes = BASE64.decode(challenge_b64.trim()).must()?;
    let server_first = std::str::from_utf8(&server_first_bytes).must()?;
    buf.clear();

    let client_final = scram_client_final(password.as_bytes(), &client_first_bare, server_first)?;
    send_all(
        stream,
        &format!(
            "<response xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">{}</response>",
            BASE64.encode(client_final.as_bytes())
        ),
    )
    .await?;
    read_until_contains(stream, &mut buf, "</success>").await?;
    buf.clear();

    // Restart stream after SASL success.
    send_all(
        stream,
        "<stream:stream to=\"example.com\" xmlns=\"jabber:client\" xmlns:stream=\"http://etherx.jabber.org/streams\" version=\"1.0\">",
    )
    .await?;
    read_until_contains(stream, &mut buf, "urn:ietf:params:xml:ns:xmpp-bind").await?;
    buf.clear();

    send_all(
        stream,
        &format!(
            "<iq type=\"set\" id=\"bind-1\"><bind xmlns=\"urn:ietf:params:xml:ns:xmpp-bind\"><resource>{resource}</resource></bind></iq>"
        ),
    )
    .await?;
    read_until_contains(stream, &mut buf, "</iq>").await?;
    Ok(buf)
}

async fn setup_ctx() -> Result<Arc<HandlerContext>, String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice_cred = sasl::generate_credential(b"alice-pw", sasl::DEFAULT_ITERATIONS).must()?;
    let bob_cred = sasl::generate_credential(b"bob-pw", sasl::DEFAULT_ITERATIONS).must()?;
    store
        .create_account(&alice, alice_cred, now_epoch_ms())
        .await
        .must()?;
    store
        .create_account(&bob, bob_cred, now_epoch_ms())
        .await
        .must()?;

    Ok(Arc::new(HandlerContext::new(
        BareJid::parse("example.com").must()?,
        store,
        Arc::new(Router::new()),
    )))
}

#[tokio::test]
async fn premature_sasl_before_tls_is_rejected() -> Result<(), String> {
    let (acceptors, _) = make_cert_and_client_cfg(&[])?;
    let ctx = setup_ctx().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;

    let tls_live = acceptors.starttls.clone();
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.must()?;
        session::handle_starttls_connection(stream, peer, tls_live, ctx).await;
        Ok::<(), String>(())
    });

    let mut client = TcpStream::connect(addr).await.must()?;
    let mut buf = String::new();
    send_all(
        &mut client,
        "<stream:stream to=\"example.com\" xmlns=\"jabber:client\" xmlns:stream=\"http://etherx.jabber.org/streams\" version=\"1.0\">",
    )
    .await?;
    read_until_contains(&mut client, &mut buf, "xmpp-tls").await?;
    buf.clear();

    // Attempt <auth> before STARTTLS.
    send_all(
        &mut client,
        "<auth xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\" mechanism=\"SCRAM-SHA-256\">bjwsbj1hbGljZSxyPTEyMw==</auth>",
    )
    .await?;
    read_until_contains(&mut client, &mut buf, "policy-violation").await?;
    assert!(buf.contains("</stream:stream>"));

    server.await.must()??;
    Ok(())
}

#[tokio::test]
async fn direct_tls_alpn_starttls_ping_disco_and_policy_violation() -> Result<(), String> {
    let (acceptors, client_cfg) = make_cert_and_client_cfg(&[ALPN_XMPP_CLIENT])?;
    let ctx = setup_ctx().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;

    let tls_live = acceptors.direct_tls.clone();
    let ctx_server = Arc::clone(&ctx);
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.must()?;
        session::handle_direct_tls_connection(stream, peer, tls_live, ctx_server).await;
        Ok::<(), String>(())
    });

    let connector = TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(addr).await.must()?;
    let server_name = ServerName::try_from("example.com").must()?;
    let mut tls = connector.connect(server_name, tcp).await.must()?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_XMPP_CLIENT));

    let bind_reply = login_over_tls(&mut tls, "alice", "alice-pw", "phone").await?;
    assert!(bind_reply.contains("alice@example.com/phone"));

    // XEP-0199 ping.
    let mut buf = String::new();
    send_all(
        &mut tls,
        "<iq type=\"get\" id=\"p1\" to=\"example.com\"><ping xmlns=\"urn:xmpp:ping\"/></iq>",
    )
    .await?;
    read_until_contains(&mut tls, &mut buf, "id=\"p1\"").await?;
    assert!(buf.contains("type=\"result\""));
    buf.clear();

    // XEP-0030 disco#info.
    send_all(
        &mut tls,
        "<iq type=\"get\" id=\"d1\" to=\"example.com\"><query xmlns=\"http://jabber.org/protocol/disco#info\"/></iq>",
    )
    .await?;
    read_until_contains(&mut tls, &mut buf, "</iq>").await?;
    assert!(buf.contains("http://jabber.org/protocol/disco#info"));
    assert!(buf.contains("urn:xmpp:ping"));
    assert!(buf.contains("jabber:iq:roster"));
    buf.clear();

    // XML policy violation (> 64 KiB stanza) emits <policy-violation/>.
    let huge_body = "x".repeat(70_000);
    send_all(
        &mut tls,
        &format!("<message to=\"bob@example.com\"><body>{huge_body}</body></message>"),
    )
    .await?;
    read_until_contains(&mut tls, &mut buf, "policy-violation").await?;
    read_until_contains(&mut tls, &mut buf, "</stream:stream>").await?;

    server.await.must()??;
    Ok(())
}

#[tokio::test]
async fn starttls_upgrade_works_end_to_end() -> Result<(), String> {
    let (acceptors, client_cfg) = make_cert_and_client_cfg(&[])?;
    let ctx = setup_ctx().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;

    let tls_live = acceptors.starttls.clone();
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.must()?;
        session::handle_starttls_connection(stream, peer, tls_live, ctx).await;
        Ok::<(), String>(())
    });

    let mut tcp = TcpStream::connect(addr).await.must()?;
    let mut buf = String::new();
    send_all(
        &mut tcp,
        "<stream:stream to=\"example.com\" xmlns=\"jabber:client\" xmlns:stream=\"http://etherx.jabber.org/streams\" version=\"1.0\">",
    )
    .await?;
    read_until_contains(&mut tcp, &mut buf, "xmpp-tls").await?;
    buf.clear();

    send_all(
        &mut tcp,
        "<starttls xmlns=\"urn:ietf:params:xml:ns:xmpp-tls\"/>",
    )
    .await?;
    read_until_contains(&mut tcp, &mut buf, "<proceed").await?;

    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from("example.com").must()?;
    let mut tls = connector.connect(server_name, tcp).await.must()?;
    let bind_reply = login_over_tls(&mut tls, "bob", "bob-pw", "laptop").await?;
    assert!(bind_reply.contains("bob@example.com/laptop"));

    send_all(&mut tls, "</stream:stream>").await?;
    let mut tail = String::new();
    read_until_contains(&mut tls, &mut tail, "</stream:stream>").await?;

    server.await.must()??;
    Ok(())
}

#[tokio::test]
async fn untrusted_proxy_protocol_v2_is_rejected() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;

    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.must()?;
        let mut pkt = Vec::with_capacity(V2_HEADER_LEN + 12);
        pkt.extend_from_slice(&V2_SIGNATURE);
        pkt.push(0x21);
        pkt.push(0x11);
        pkt.extend_from_slice(&12_u16.to_be_bytes());
        pkt.extend_from_slice(&[203, 0, 113, 99]); // spoofed IP
        pkt.extend_from_slice(&[127, 0, 0, 1]);
        pkt.extend_from_slice(&5555_u16.to_be_bytes());
        pkt.extend_from_slice(&5223_u16.to_be_bytes());
        s.write_all(&pkt).await.must()?;
        s.flush().await.must()?;
        let mut buf = [0_u8; 16];
        let res = s.read(&mut buf).await;
        Ok::<bool, String>(match res {
            Ok(0) => true,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                true
            }
            _ => false,
        })
    });

    let trusted = TrustedProxies::parse(&["10.0.0.0/8".to_string()]).must()?;
    let (mut stream, peer) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .must()?
        .must()?;
    let res =
        proxy_proto::resolve_client_addr(&mut stream, peer, true, &trusted, Duration::from_secs(2))
            .await;
    assert!(res.is_err());
    drop(stream);

    let rejected = client.await.must()??;
    assert!(rejected);
    Ok(())
}

#[tokio::test]
async fn roster_presence_messaging_offline_catchup_and_graceful_shutdown() -> Result<(), String> {
    let (acceptors, client_cfg) = make_cert_and_client_cfg(&[ALPN_XMPP_CLIENT])?;
    let ctx = setup_ctx().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr: SocketAddr = listener.local_addr().must()?;

    let accept_ctx = Arc::clone(&ctx);
    let accept_tls = acceptors.direct_tls.clone();
    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let (stream, peer) = listener.accept().await.must()?;
            let c = Arc::clone(&accept_ctx);
            let t = accept_tls.clone();
            tasks.push(tokio::spawn(async move {
                session::handle_direct_tls_connection(stream, peer, t, c).await;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        Ok::<(), String>(())
    });

    let connector = TlsConnector::from(client_cfg);
    let sn1 = ServerName::try_from("example.com").must()?;
    let mut alice = connector
        .connect(sn1, TcpStream::connect(addr).await.must()?)
        .await
        .must()?;
    let _ = login_over_tls(&mut alice, "alice", "alice-pw", "a1").await?;

    let sn2 = ServerName::try_from("example.com").must()?;
    let mut bob = connector
        .connect(sn2, TcpStream::connect(addr).await.must()?)
        .await
        .must()?;
    let _ = login_over_tls(&mut bob, "bob", "bob-pw", "b1").await?;

    // Both send initial presence.
    send_all(&mut alice, "<presence/>").await?;
    send_all(&mut bob, "<presence/>").await?;

    // Alice adds Bob to roster and subscribes; Bob approves.
    let mut abuf = String::new();
    let mut bbuf = String::new();
    send_all(
        &mut alice,
        "<iq type=\"set\" id=\"r1\"><query xmlns=\"jabber:iq:roster\"><item jid=\"bob@example.com\" name=\"Bob\"/></query></iq>",
    )
    .await?;
    read_until_contains(&mut alice, &mut abuf, "id=\"r1\"").await?;
    abuf.clear();

    send_all(
        &mut alice,
        "<presence to=\"bob@example.com\" type=\"subscribe\"/>",
    )
    .await?;
    read_until_contains(&mut bob, &mut bbuf, "type=\"subscribe\"").await?;
    bbuf.clear();

    send_all(
        &mut bob,
        "<presence to=\"alice@example.com\" type=\"subscribed\"/>",
    )
    .await?;
    read_until_contains(&mut alice, &mut abuf, "type=\"subscribed\"").await?;
    abuf.clear();

    // Online 1-on-1 message from Alice to Bob.
    send_all(
        &mut alice,
        "<message to=\"bob@example.com\" type=\"chat\"><body>hello online</body></message>",
    )
    .await?;
    read_until_contains(&mut bob, &mut bbuf, "hello online").await?;
    bbuf.clear();

    // Bob goes offline cleanly.
    send_all(&mut bob, "</stream:stream>").await?;
    read_until_contains(&mut bob, &mut bbuf, "</stream:stream>").await?;
    drop(bob);

    // Wait for Alice to receive Bob's unavailable presence.
    read_until_contains(&mut alice, &mut abuf, "type=\"unavailable\"").await?;
    abuf.clear();

    // Alice sends two offline messages in order.
    send_all(
        &mut alice,
        "<message to=\"bob@example.com\" type=\"chat\"><body>offline-1</body></message>",
    )
    .await?;
    send_all(
        &mut alice,
        "<message to=\"bob@example.com\" type=\"chat\"><body>offline-2</body></message>",
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Bob reconnects and sends initial presence -> receives offline messages in FIFO order.
    let sn3 = ServerName::try_from("example.com").must()?;
    let mut bob2 = connector
        .connect(sn3, TcpStream::connect(addr).await.must()?)
        .await
        .must()?;
    let _ = login_over_tls(&mut bob2, "bob", "bob-pw", "b2").await?;
    let mut b2buf = String::new();
    send_all(&mut bob2, "<presence/>").await?;
    read_until_contains(&mut bob2, &mut b2buf, "offline-2").await?;
    let pos1 = b2buf.find("offline-1").must()?;
    let pos2 = b2buf.find("offline-2").must()?;
    assert!(
        pos1 < pos2,
        "offline messages must be delivered in FIFO order"
    );

    // Simulate graceful shutdown broadcast of </stream:stream>.
    let notified = ctx.router.broadcast_close_stream();
    assert_eq!(notified, 2);
    read_until_contains(&mut alice, &mut abuf, "</stream:stream>").await?;
    read_until_contains(&mut bob2, &mut b2buf, "</stream:stream>").await?;

    server.await.must()??;
    Ok(())
}
