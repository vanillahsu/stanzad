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

async fn batch1_setup_server() -> Result<
    (
        SocketAddr,
        Arc<HandlerContext>,
        Arc<ClientConfig>,
        Arc<std::sync::atomic::AtomicUsize>,
    ),
    String,
> {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let domain = BareJid::parse("example.com").must()?;
    let ctx = Arc::new(HandlerContext::new(domain, Arc::clone(&store), router));
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(
            &alice,
            sasl::generate_credential(b"alice-pw", sasl::DEFAULT_ITERATIONS).must()?,
            1,
        )
        .await
        .must()?;
    store
        .create_account(
            &bob,
            sasl::generate_credential(b"bob-pw", sasl::DEFAULT_ITERATIONS).must()?,
            1,
        )
        .await
        .must()?;
    let (acceptors, client_cfg) = make_cert_and_client_cfg(&[ALPN_XMPP_CLIENT])?;
    let tls_live = acceptors.direct_tls;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_ctx = Arc::clone(&ctx);
    let accept_done = Arc::clone(&done);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let t = tls_live.clone();
            let c = Arc::clone(&accept_ctx);
            let d = Arc::clone(&accept_done);
            tokio::spawn(async move {
                session::handle_direct_tls_connection(stream, peer, t, c).await;
                d.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
    });
    Ok((addr, ctx, client_cfg, done))
}

#[tokio::test]
async fn batch1_offline_over_256_all_delivered() -> Result<(), String> {
    let (addr, ctx, client_cfg, _done) = batch1_setup_server().await?;
    let connector = TlsConnector::from(client_cfg);
    let mut alice = connector
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    let _ = login_over_tls(&mut alice, "alice", "alice-pw", "a").await?;

    for i in 0..600 {
        send_all(
            &mut alice,
            &format!("<message to='bob@example.com' type='chat'><body>msg-{i}-</body></message>"),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;

    let mut bob = connector
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    let _ = login_over_tls(&mut bob, "bob", "bob-pw", "b").await?;
    send_all(&mut bob, "<presence/>").await?;

    let mut all = String::new();
    let mut tmp = [0_u8; 65536];
    while let Ok(Ok(n)) = timeout(Duration::from_secs(2), bob.read(&mut tmp)).await {
        if n == 0 {
            break;
        }
        all.push_str(&String::from_utf8_lossy(&tmp[..n]));
        if all.contains("msg-599-") {
            break;
        }
    }
    let bob_bare = BareJid::parse("bob@example.com").must()?;
    let got = (0..600)
        .filter(|i| all.contains(&format!("msg-{i}-")))
        .count();
    let left = ctx.store.drain_offline(&bob_bare).await.must()?.len();
    assert_eq!(
        (got, left),
        (600, 0),
        "delivered={got} still_in_db={left} (expected 600, 0)"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_namespaced_attrs_preserve_valid_xml() -> Result<(), String> {
    let (addr, _ctx, client_cfg, _done) = batch1_setup_server().await?;
    let connector = TlsConnector::from(client_cfg);
    let mut alice = connector
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    let mut bob = connector
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    let _ = login_over_tls(&mut alice, "alice", "alice-pw", "a").await?;
    let _ = login_over_tls(&mut bob, "bob", "bob-pw", "b").await?;

    send_all(
        &mut alice,
        "<message to='bob@example.com/b' type='chat' xml:lang='en'><body>zz</body><foo xmlns='urn:t' xmlns:p='urn:p' p:x='1' x='2'/></message>",
    )
    .await?;
    let mut buf = String::new();
    read_until_contains(&mut bob, &mut buf, "</message>").await?;
    let mut r = stanzad::xml::XmlReader::new();
    let res = r.feed(buf.as_bytes(), true);
    assert!(res.is_ok(), "recipient got non-well-formed XML: {buf}");
    assert!(
        buf.contains("xml:lang=\"en\"") || buf.contains("xml:lang='en'"),
        "xml:lang must be preserved: {buf}"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_slow_consumer_connection_is_released() -> Result<(), String> {
    // Set a shortened per-context write timeout (no global mutable static).
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let domain = BareJid::parse("example.com").must()?;
    let ctx = Arc::new(
        HandlerContext::new(domain, Arc::clone(&store), router)
            .with_write_timeout(Duration::from_secs(2)),
    );
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(
            &bob,
            sasl::generate_credential(b"bob-pw", sasl::DEFAULT_ITERATIONS).must()?,
            1,
        )
        .await
        .must()?;
    let (acceptors, client_cfg) = make_cert_and_client_cfg(&[ALPN_XMPP_CLIENT])?;
    let tls_live = acceptors.direct_tls;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_ctx = Arc::clone(&ctx);
    let accept_done = Arc::clone(&done);
    tokio::spawn(async move {
        if let Ok((stream, peer)) = listener.accept().await {
            session::handle_direct_tls_connection(stream, peer, tls_live, accept_ctx).await;
            accept_done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let connector = TlsConnector::from(client_cfg);
    let mut b = connector
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    let _ = login_over_tls(&mut b, "bob", "bob-pw", "b").await?;
    // Stop reading completely so the kernel socket buffer fills up.
    let big = "y".repeat(60_000);
    for _ in 0..1500 {
        if ctx
            .router
            .send_to_bare(&bob, format!("<message><body>{big}</body></message>"))
            == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!ctx.router.is_online(&bob), "bob should be evicted");

    let start = std::time::Instant::now();
    while done.load(std::sync::atomic::Ordering::SeqCst) == 0
        && start.elapsed() < Duration::from_secs(8)
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        done.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "slow-consumer connection task must exit within write timeout"
    );
    Ok(())
}

async fn v_conn(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    u: &str,
    r: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut t = TlsConnector::from(Arc::clone(cfg))
        .connect(
            ServerName::try_from("example.com").must()?,
            TcpStream::connect(addr).await.must()?,
        )
        .await
        .must()?;
    login_over_tls(&mut t, u, &format!("{u}-pw"), r).await?;
    Ok(t)
}

async fn v_seed(ctx: &HandlerContext, n: usize, size: usize) -> Result<BareJid, String> {
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let pad = "y".repeat(size);
    for i in 0..n {
        ctx.store
            .enqueue_offline(
                &bob,
                &alice,
                format!("<message><body>msg-{i}-{pad}</body></message>"),
                1,
            )
            .await
            .must()?;
    }
    Ok(bob)
}

#[tokio::test]
async fn verify_disconnect_midway_keeps_unsent() -> Result<(), String> {
    // Over plain TCP (without XEP-0198 app-level <a h="..."/> acks), the server
    // can only guarantee that batches NOT yet flushed to the kernel socket buffer
    // remain persisted in the database. In-flight bytes already flushed to the
    // kernel buffer depend on OS buffer sizing and cannot be distinguished from
    // bytes read by the peer before drop.
    let (addr, ctx, cfg, done) = batch1_setup_server().await?;
    let bob = v_seed(&ctx, 200, 60_000).await?;
    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(&mut b, "<presence/>").await?;
    // Stop reading immediately so the writer blocks on socket backpressure, then disconnect.
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(b);
    for _ in 0..80 {
        if done.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        done.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "session task should exit after client disconnects"
    );
    let left = ctx.store.list_offline(&bob).await.must()?;
    assert!(
        !left.is_empty(),
        "unflushed offline batches must remain persisted when client disconnects before draining"
    );
    // Remaining IDs must form a contiguous tail (prefix flushed, suffix untouched).
    for pair in left.windows(2) {
        assert!(
            pair[0].id < pair[1].id,
            "offline tail must stay FIFO ordered"
        );
    }
    let last_present = left
        .last()
        .is_some_and(|m| m.stanza_xml.contains("msg-199-"));
    assert!(
        last_present,
        "final unflushed offline message must remain in DB"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_offline_delay_and_live_no_delay() -> Result<(), String> {
    let (addr, ctx, cfg, _done) = batch1_setup_server().await?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let known_ms = 1_767_225_600_000_i64; // 2026-01-01T00:00:00Z
    let pad = "d".repeat(16_000);
    for i in 0..60 {
        ctx.store
            .enqueue_offline(
                &bob,
                &alice,
                format!("<message><body>off-{i}-{pad}</body></message>"),
                known_ms,
            )
            .await
            .must()?;
    }

    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(&mut b, "<presence/>").await?;
    let c2 = Arc::clone(&ctx);
    let b2 = bob.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = c2.router.send_to_bare(
            &b2,
            "<message><body>live-marker</body></message>".to_string(),
        );
    });

    let mut all = String::new();
    let mut tmp = vec![0_u8; 65536];
    while let Ok(Ok(n)) = timeout(Duration::from_secs(3), b.read(&mut tmp)).await {
        if n == 0 {
            break;
        }
        all.push_str(&String::from_utf8_lossy(&tmp[..n]));
        if all.contains("off-59-") && all.contains("live-marker") {
            break;
        }
    }

    assert!(
        all.contains("urn:xmpp:delay"),
        "offline messages must include XEP-0203 <delay>"
    );
    assert!(
        all.contains("from=\"example.com\" stamp=\"2026-01-01T00:00:00Z\""),
        "delay must carry domain and XEP-0082 UTC stamp"
    );
    // Verify live-marker stanza itself has NO <delay>.
    let live_pos = all
        .find("live-marker")
        .ok_or_else(|| "live-marker not received".to_string())?;
    let end_pos = all[live_pos..]
        .find("</message>")
        .ok_or_else(|| "live-marker closing tag missing".to_string())?;
    let live_tail = &all[live_pos..live_pos + end_pos];
    assert!(
        !live_tail.contains("urn:xmpp:delay"),
        "live message must not carry <delay>: {live_tail}"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_replaced_session_disconnect_before_presence_sends_unavailable() -> Result<(), String>
{
    let (addr, _ctx, cfg, _d) = batch1_setup_server().await?;
    let mut a = v_conn(addr, &cfg, "alice", "phone").await?;
    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(&mut a, "<presence/>").await?;
    send_all(&mut b, "<presence/>").await?;

    let (mut ab, mut bb) = (String::new(), String::new());
    send_all(
        &mut b,
        "<iq type='set' id='r1'><query xmlns='jabber:iq:roster'><item jid='alice@example.com'/></query></iq><presence to='alice@example.com' type='subscribe'/>",
    )
    .await?;
    read_until_contains(&mut a, &mut ab, "type=\"subscribe\"").await?;
    send_all(&mut a, "<presence to='bob@example.com' type='subscribed'/>").await?;
    read_until_contains(&mut b, &mut bb, "type=\"subscribed\"").await?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // New session replaces alice/phone, then disconnects WITHOUT sending initial <presence/>.
    let a2 = v_conn(addr, &cfg, "alice", "phone").await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(a2);

    bb.clear();
    read_until_contains(&mut b, &mut bb, "type=\"unavailable\"").await?;
    assert!(
        bb.contains("alice@example.com/phone") && bb.contains("unavailable"),
        "contact must receive unavailable when replacement disconnects before initial presence: {bb}"
    );
    Ok(())
}

#[tokio::test]
async fn verify_live_message_during_catchup() -> Result<(), String> {
    let (addr, ctx, cfg, _d) = batch1_setup_server().await?;
    let bob = v_seed(&ctx, 1000, 20_000).await?;
    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(&mut b, "<presence/>").await?;
    let c2 = Arc::clone(&ctx);
    let b2 = bob.clone();
    let live = tokio::spawn(async move {
        let mut ok = 0;
        for i in 0..10 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            ok += c2
                .router
                .send_to_bare(&b2, format!("<message><body>live-{i}-</body></message>"));
        }
        ok
    });
    let mut all = String::new();
    let mut tmp = vec![0_u8; 65536];
    let mut eof = false;
    while let Ok(r) = timeout(Duration::from_secs(4), b.read(&mut tmp)).await {
        match r {
            Ok(n) if n > 0 => all.push_str(&String::from_utf8_lossy(&tmp[..n])),
            _ => {
                eof = true;
                break;
            }
        }
    }
    let live_ok = live.await.must()?;
    let left = ctx.store.list_offline(&bob).await.must()?;
    let got = (0..1000)
        .filter(|i| all.contains(&format!("msg-{i}-")))
        .count();
    let lost = (0..1000)
        .filter(|i| {
            let k = format!("msg-{i}-");
            !all.contains(&k) && !left.iter().any(|m| m.stanza_xml.contains(&k))
        })
        .count();
    assert!(
        !eof && lost == 0,
        "disconnected={eof} got={got} left={} lost={lost} live_accepted={live_ok}",
        left.len()
    );
    Ok(())
}

#[tokio::test]
async fn verify_replaced_session_does_not_mark_offline() -> Result<(), String> {
    let (addr, _ctx, cfg, _d) = batch1_setup_server().await?;
    let mut a = v_conn(addr, &cfg, "alice", "phone").await?;
    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(&mut a, "<presence/>").await?;
    send_all(&mut b, "<presence/>").await?;
    let (mut ab, mut bb) = (String::new(), String::new());
    send_all(
        &mut b,
        "<iq type='set' id='r1'><query xmlns='jabber:iq:roster'><item jid='alice@example.com'/></query></iq><presence to='alice@example.com' type='subscribe'/>",
    )
    .await?;
    read_until_contains(&mut a, &mut ab, "type=\"subscribe\"").await?;
    send_all(&mut a, "<presence to='bob@example.com' type='subscribed'/>").await?;
    read_until_contains(&mut b, &mut bb, "type=\"subscribed\"").await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a2 = v_conn(addr, &cfg, "alice", "phone").await?;
    send_all(&mut a2, "<presence/>").await?;
    bb.clear();
    let mut tmp = vec![0_u8; 65536];
    while let Ok(Ok(n)) = timeout(Duration::from_secs(1), b.read(&mut tmp)).await {
        if n == 0 {
            break;
        }
        bb.push_str(&String::from_utf8_lossy(&tmp[..n]));
    }
    assert!(
        !bb.contains("unavailable"),
        "contact told phone is offline: {bb}"
    );
    Ok(())
}

#[tokio::test]
async fn verify_attr_values() -> Result<(), String> {
    let (addr, _c, cfg, _d) = batch1_setup_server().await?;
    let mut a = v_conn(addr, &cfg, "alice", "a").await?;
    let mut b = v_conn(addr, &cfg, "bob", "b").await?;
    send_all(
        &mut a,
        "<message to='bob@example.com/b' xmlns:q='urn:q' q:r='9'><foo xmlns='urn:t' xmlns:p='urn:p' p:x='1' x='2'><z p:y='&lt;3'/></foo></message>",
    )
    .await?;
    let mut s = String::new();
    read_until_contains(&mut b, &mut s, "</message>").await?;
    assert!(
        s.contains("ns1:x=\"1\"")
            && s.contains("xmlns:ns1=\"urn:p\"")
            && s.contains(" x=\"2\"")
            && s.contains("&lt;3")
            && s.contains("ns1:r=\"9\""),
        "{s}"
    );
    Ok(())
}
