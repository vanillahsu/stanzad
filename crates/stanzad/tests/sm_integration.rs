#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName};
use stanzad::handlers::push::{PushDispatcher, PushEvent};
use stanzad::handlers::sm::{
    SmLimits, SmRegistry, persist_sessions_to_offline, spawn_sm_maintenance,
};
use stanzad::handlers::{HandlerContext, RuntimeServices};
use stanzad::jid::BareJid;
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::session;
use stanzad::store::{
    MemoryStore, OfflineEnqueueItem, RosterItem, RosterSubscription, Store, now_epoch_ms,
};
use stanzad::test_support::Must;
use stanzad::tls::{ALPN_XMPP_CLIENT, TlsAcceptorSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

fn make_cert_and_client_cfg() -> Result<(TlsAcceptorSet, Arc<ClientConfig>), String> {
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
    client_cfg.alpn_protocols = vec![ALPN_XMPP_CLIENT.to_vec()];
    Ok((acceptors, Arc::new(client_cfg)))
}

async fn read_until_contains<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut String,
    needle: &str,
) -> Result<(), String> {
    read_until_contains_timeout(stream, buf, needle, Duration::from_secs(10)).await
}

async fn read_until_contains_timeout<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut String,
    needle: &str,
    dur: Duration,
) -> Result<(), String> {
    let mut tmp = [0_u8; 8192];
    timeout(dur, async {
        while !buf.contains(needle) {
            let n = stream.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!(
                    "EOF before seeing {needle:?}; buffer tail: {:?}",
                    buf.chars()
                        .rev()
                        .take(300)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                ));
            }
            let chunk = std::str::from_utf8(&tmp[..n]).must()?;
            buf.push_str(chunk);
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| format!("timeout waiting for {needle:?}; buffer len={}", buf.len()))?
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

    let mut salted = [0_u8; SHA256_OUTPUT_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        password,
        &mut salted,
    );

    let ck_key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
    let client_key = hmac::sign(&ck_key, b"Client Key");
    let stored_key = digest(&SHA256, client_key.as_ref());

    let client_final_without_proof = format!("c=biws,r={nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let sig_key = hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
    let client_sig = hmac::sign(&sig_key, auth_msg.as_bytes());
    let mut proof = [0_u8; SHA256_OUTPUT_LEN];
    for (i, byte) in proof.iter_mut().enumerate().take(SHA256_OUTPUT_LEN) {
        *byte = client_key.as_ref()[i] ^ client_sig.as_ref()[i];
    }
    Ok(format!(
        "{client_final_without_proof},p={}",
        BASE64.encode(proof)
    ))
}

fn extract_attr(xml: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let pat = format!("{name}={quote}");
        if let Some(pos) = xml.find(&pat) {
            let rest = &xml[pos + pat.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

struct SmServer {
    ctx: Arc<HandlerContext>,
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    store: Arc<MemoryStore>,
    sm_registry: Arc<SmRegistry>,
    push_rx: Option<mpsc::Receiver<PushEvent>>,
    push_disp: Option<Arc<PushDispatcher>>,
    _maint_stop_tx: tokio::sync::watch::Sender<bool>,
}

async fn setup_sm_server(limits: SmLimits, with_push: bool) -> Result<SmServer, String> {
    let domain = BareJid::parse("example.com").must()?;
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice_cred = sasl::derive_credential(
        &Zeroizing::new(b"alice-pass".to_vec()),
        b"0123456789abcdef",
        4096,
    )
    .must()?;
    let bob_cred = sasl::derive_credential(
        &Zeroizing::new(b"bob-pass".to_vec()),
        b"fedcba9876543210",
        4096,
    )
    .must()?;
    let now = now_epoch_ms();
    store.create_account(&alice, alice_cred, now).await.must()?;
    store.create_account(&bob, bob_cred, now).await.must()?;

    store
        .upsert_roster_item(
            &alice,
            RosterItem {
                jid: bob.clone(),
                name: Some("Bob".into()),
                subscription: RosterSubscription::Both,
                groups: Vec::new(),
                updated_at_ms: now,
            },
        )
        .await
        .must()?;
    store
        .upsert_roster_item(
            &bob,
            RosterItem {
                jid: alice.clone(),
                name: Some("Alice".into()),
                subscription: RosterSubscription::Both,
                groups: Vec::new(),
                updated_at_ms: now,
            },
        )
        .await
        .must()?;

    let sm_registry = Arc::new(SmRegistry::with_limits(limits));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_registry));

    let (push, push_rx) = if with_push {
        let (disp, rx) = PushDispatcher::new(64);
        (Some(Arc::new(disp)), Some(rx))
    } else {
        (None, None)
    };

    let push_disp = push.clone();
    let mut ctx = HandlerContext::new(domain, Arc::clone(&store) as Arc<dyn Store>, router);
    ctx.muc_domain = Some("conference.example.com".to_string());
    ctx.services = RuntimeServices {
        sm_registry: Some(Arc::clone(&sm_registry)),
        push,
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(ctx);
    let (maint_stop_tx, maint_stop_rx) = tokio::sync::watch::channel(false);
    let _maint_handle = spawn_sm_maintenance(Arc::clone(&ctx), maint_stop_rx);

    let (acceptors, client_cfg) = make_cert_and_client_cfg()?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;

    let accept_tls = acceptors.direct_tls.clone();
    let ctx_loop = Arc::clone(&ctx);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let c = Arc::clone(&ctx_loop);
            let t = accept_tls.clone();
            tokio::spawn(async move {
                session::handle_direct_tls_connection(stream, peer, t, c).await;
            });
        }
    });

    Ok(SmServer {
        ctx,
        addr,
        client_cfg,
        store,
        sm_registry,
        push_rx,
        push_disp,
        _maint_stop_tx: maint_stop_tx,
    })
}

async fn connect_and_auth(
    addr: SocketAddr,
    client_cfg: &Arc<ClientConfig>,
    user: &str,
    pass: &str,
) -> Result<(TlsStream<TcpStream>, String), String> {
    let tcp = TcpStream::connect(addr).await.must()?;
    let sni = ServerName::try_from("example.com".to_string()).must()?;
    let mut tls = TlsConnector::from(Arc::clone(client_cfg))
        .connect(sni, tcp)
        .await
        .must()?;

    send_all(
        &mut tls,
        "<stream:stream to='example.com' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
    )
    .await?;
    let mut buf = String::new();
    read_until_contains(&mut tls, &mut buf, "</stream:features>").await?;

    let cfb = format!("n={user},r=nonce123");
    let cf_b64 = BASE64.encode(format!("n,,{cfb}"));
    send_all(
        &mut tls,
        &format!("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{cf_b64}</auth>"),
    )
    .await?;
    buf.clear();
    read_until_contains(&mut tls, &mut buf, "</challenge>").await?;
    let start = buf.find('>').must()? + 1;
    let end = buf.find("</challenge>").must()?;
    let sf_bytes = BASE64.decode(&buf[start..end]).must()?;
    let sf = std::str::from_utf8(&sf_bytes).must()?;
    let cf = scram_client_final(pass.as_bytes(), &cfb, sf)?;
    send_all(
        &mut tls,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(cf)
        ),
    )
    .await?;
    buf.clear();
    read_until_contains(&mut tls, &mut buf, "<success").await?;

    send_all(
        &mut tls,
        "<stream:stream to='example.com' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
    )
    .await?;
    buf.clear();
    read_until_contains(&mut tls, &mut buf, "</stream:features>").await?;
    Ok((tls, buf))
}

async fn bind_and_enable_sm(
    tls: &mut TlsStream<TcpStream>,
    resource: &str,
    resume: bool,
) -> Result<(String, String), String> {
    send_all(
        tls,
        &format!("<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>{resource}</resource></bind></iq>"),
    )
    .await?;
    let mut buf = String::new();
    read_until_contains(tls, &mut buf, "</iq>").await?;
    let jid_start = buf.find("<jid>").must()? + 5;
    let jid_end = buf.find("</jid>").must()?;
    let full_jid = buf[jid_start..jid_end].to_string();

    let enable_xml = if resume {
        "<enable xmlns='urn:xmpp:sm:3' resume='true'/>"
    } else {
        "<enable xmlns='urn:xmpp:sm:3'/>"
    };
    send_all(tls, enable_xml).await?;
    buf.clear();
    read_until_contains(tls, &mut buf, "/>").await?;
    let sm_id = extract_attr(&buf, "id").unwrap_or_default();
    Ok((full_jid, sm_id))
}

#[tokio::test]
async fn sm_bulk_3000_offline_concurrent_ack_no_deadlock() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let mut items = Vec::with_capacity(3000);
    for i in 0..3000_i64 {
        items.push(OfflineEnqueueItem {
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/desk' to='alice@example.com' type='chat'><body>msg-{i}</body></message>"
            ),
            created_at_ms: 1_700_000_000_000 + i,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;

    let (mut tls, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_full, _sm_id) = bind_and_enable_sm(&mut tls, "phone", true).await?;
    send_all(&mut tls, "<presence/>").await?;

    let mut seen = BTreeSet::new();
    let mut h_count = 0_u32;
    let mut buf = String::new();
    let mut tmp = [0_u8; 16384];
    timeout(Duration::from_secs(20), async {
        while seen.len() < 3000 {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!("EOF early at {}/3000", seen.len()));
            }
            buf.push_str(std::str::from_utf8(&tmp[..n]).must()?);
            // Count every completed <message>...</message> stanza and ack periodically.
            while let Some(end_pos) = buf.find("</message>") {
                let frame = buf[..end_pos + 10].to_string();
                buf.drain(..end_pos + 10);
                if let Some(b_start) = frame.find("<body>msg-") {
                    let rest = &frame[b_start + 10..];
                    if let Some(b_end) = rest.find("</body>") {
                        let idx = rest[..b_end].parse::<usize>().must()?;
                        seen.insert(idx);
                    }
                }
                h_count = h_count.wrapping_add(1);
                if h_count.is_multiple_of(16) {
                    send_all(
                        &mut tls,
                        &format!("<a xmlns='urn:xmpp:sm:3' h='{h_count}'/>"),
                    )
                    .await?;
                }
            }
            if buf.contains("<r ") || buf.contains("<r>") {
                buf = buf
                    .replace("<r xmlns='urn:xmpp:sm:3'/>", "")
                    .replace("<r xmlns=\"urn:xmpp:sm:3\"/>", "");
                send_all(
                    &mut tls,
                    &format!("<a xmlns='urn:xmpp:sm:3' h='{h_count}'/>"),
                )
                .await?;
            }
        }
        send_all(
            &mut tls,
            &format!("<a xmlns='urn:xmpp:sm:3' h='{h_count}'/>"),
        )
        .await?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| {
        format!(
            "timeout waiting for 3000 offline messages (got {})",
            seen.len()
        )
    })??;

    // Give server a moment to process the final ack deletion.
    for _ in 0..50 {
        if srv.store.list_offline(&alice).await.must()?.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.len(), 3000);
    assert!(srv.store.list_offline(&alice).await.must()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sm_1000_unread_disconnect_and_resume_delivers_all() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let mut items = Vec::with_capacity(1000);
    for i in 0..1000_i64 {
        items.push(OfflineEnqueueItem {
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/desk' to='alice@example.com' type='chat'><body>u-{i}</body></message>"
            ),
            created_at_ms: 1_700_000_100_000 + i,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;

    let (mut tls1, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_full, sm_id) = bind_and_enable_sm(&mut tls1, "phone", true).await?;
    send_all(&mut tls1, "<presence/>").await?;
    // Allow server to enqueue and write messages WITHOUT client reading a single byte.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(tls1);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Reconnect and resume BEFORE bind.
    let (mut tls2, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut tls2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let mut buf = String::new();
    read_until_contains(&mut tls2, &mut buf, "<resumed").await?;

    let mut seen = BTreeSet::new();
    let mut h_count = 0_u32;
    let mut tmp = [0_u8; 16384];
    timeout(Duration::from_secs(15), async {
        while seen.len() < 1000 {
            while let Some(end_pos) = buf.find("</message>") {
                let frame = buf[..end_pos + 10].to_string();
                buf.drain(..end_pos + 10);
                if let Some(b_start) = frame.find("<body>u-") {
                    let rest = &frame[b_start + 8..];
                    if let Some(b_end) = rest.find("</body>") {
                        let idx = rest[..b_end].parse::<usize>().must()?;
                        seen.insert(idx);
                    }
                }
                h_count = h_count.wrapping_add(1);
                if h_count.is_multiple_of(16) {
                    send_all(
                        &mut tls2,
                        &format!("<a xmlns='urn:xmpp:sm:3' h='{h_count}'/>"),
                    )
                    .await?;
                }
            }
            if seen.len() >= 1000 {
                break;
            }
            let n = tls2.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!("EOF early at {}/1000", seen.len()));
            }
            buf.push_str(std::str::from_utf8(&tmp[..n]).must()?);
        }
        send_all(
            &mut tls2,
            &format!("<a xmlns='urn:xmpp:sm:3' h='{h_count}'/>"),
        )
        .await?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| {
        format!(
            "timeout waiting for 1000 resumed messages (got {})",
            seen.len()
        )
    })??;

    for _ in 0..50 {
        if srv.store.list_offline(&alice).await.must()?.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.len(), 1000);
    assert!(srv.store.list_offline(&alice).await.must()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sm_live_takeover_aborts_stalled_write_under_2s() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut alice_old, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_alice_full, sm_id) = bind_and_enable_sm(&mut alice_old, "phone", true).await?;

    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bob_full, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;

    // Fill Alice's socket buffer completely while she refuses to read.
    let big_body = "Z".repeat(48 * 1024);
    for i in 0..40 {
        send_all(
            &mut bob,
            &format!("<message to='alice@example.com/phone' type='chat'><body>st-{i}-{big_body}</body></message>"),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    // WITHOUT closing alice_old, open alice_new and send <resume>.
    let start = Instant::now();
    let (mut alice_new, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice_new,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let mut buf = String::new();
    read_until_contains_timeout(&mut alice_new, &mut buf, "<resumed", Duration::from_secs(2))
        .await?;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "live takeover took {elapsed:?} (must be < 2s)"
    );
    Ok(())
}

#[tokio::test]
async fn sm_hibernated_receives_pending_message_and_triggers_push_and_presence()
-> Result<(), String> {
    let mut srv = setup_sm_server(SmLimits::default(), true).await?;
    let mut push_rx = srv.push_rx.take().must()?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;
    if let Some(ref disp) = srv.push_disp {
        disp.enable(
            alice_bare.clone(),
            BareJid::parse("push.example.com").must()?,
            "alice-node-1".to_string(),
        );
    }

    let (mut alice1, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_alice_full, sm_id) = bind_and_enable_sm(&mut alice1, "phone", true).await?;
    send_all(&mut alice1, "<presence/>").await?;

    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bob_full, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;
    send_all(&mut bob, "<presence/>").await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Alice drops abnormally -> enters hibernation.
    drop(alice1);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.sm_registry.hibernated_count(), 1);

    // Bob sends a chat message and updates presence while Alice is hibernated.
    send_all(
        &mut bob,
        "<message to='alice@example.com/phone' type='chat'><body>while-asleep</body></message>",
    )
    .await?;
    send_all(
        &mut bob,
        "<presence><show>away</show><status>coffee</status></presence>",
    )
    .await?;

    // Push notification MUST fire even though Alice is hibernated.
    let notif = timeout(Duration::from_secs(2), push_rx.recv())
        .await
        .map_err(|_| "expected push wake-up during hibernation")?
        .must()?;
    assert_eq!(notif.recipient, alice_bare);
    // Message is in pending, NOT duplicated into offline DB.
    assert!(srv.store.list_offline(&alice_bare).await.must()?.is_empty());

    // Alice resumes WITHOUT re-sending initial <presence/>.
    let (mut alice2, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let mut buf = String::new();
    read_until_contains(&mut alice2, &mut buf, "<resumed").await?;
    read_until_contains(&mut alice2, &mut buf, "while-asleep").await?;
    read_until_contains(&mut alice2, &mut buf, "coffee").await?;
    Ok(())
}

#[tokio::test]
async fn sm_consecutive_resumes_do_not_recount_replay() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut alice1, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_full, sm_id) = bind_and_enable_sm(&mut alice1, "phone", true).await?;

    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;
    for i in 1..=3 {
        send_all(
            &mut bob,
            &format!(
                "<message to='alice@example.com/phone' type='chat'><body>r{i}</body></message>"
            ),
        )
        .await?;
    }
    let mut b1 = String::new();
    read_until_contains(&mut alice1, &mut b1, "r3").await?;
    drop(alice1);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Resume #1 with h=0 without acking -> drop again.
    let (mut alice2, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let mut b2 = String::new();
    read_until_contains(&mut alice2, &mut b2, "r3").await?;
    drop(alice2);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Resume #2 with h=1 -> ONLY r2 and r3 should replay (NOT r1, and no recount).
    let (mut alice3, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice3,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='1'/>"),
    )
    .await?;
    let mut b3 = String::new();
    read_until_contains(&mut alice3, &mut b3, "r3").await?;
    assert!(!b3.contains("<body>r1</body>"));
    assert!(b3.contains("<body>r2</body>"));
    assert!(b3.contains("<body>r3</body>"));
    Ok(())
}

#[tokio::test]
async fn sm_clean_stream_close_does_not_hibernate_and_broadcasts_unavailable() -> Result<(), String>
{
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;

    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;
    send_all(&mut bob, "<presence/>").await?;

    let (mut alice1, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af, sm_id) = bind_and_enable_sm(&mut alice1, "phone", true).await?;
    send_all(&mut alice1, "<presence/>").await?;
    let mut bob_buf = String::new();
    read_until_contains(&mut bob, &mut bob_buf, "alice@example.com/phone").await?;

    // Send a message to Alice without her acking it.
    send_all(
        &mut bob,
        "<message to='alice@example.com/phone' type='chat'><body>logout-keep</body></message>",
    )
    .await?;
    let mut a_buf = String::new();
    read_until_contains(&mut alice1, &mut a_buf, "logout-keep").await?;

    // Explicit clean close `</stream:stream>`.
    send_all(&mut alice1, "</stream:stream>").await?;
    read_until_contains(&mut bob, &mut bob_buf, "type=\"unavailable\"").await?;
    assert_eq!(srv.sm_registry.hibernated_count(), 0);

    // Unacked message must already be in offline DB.
    let offline = srv.store.list_offline(&alice_bare).await.must()?;
    assert!(offline.iter().any(|m| m.stanza_xml.contains("logout-keep")));

    // Attempting <resume> after clean close MUST fail.
    let (mut alice2, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let mut a2_buf = String::new();
    read_until_contains(&mut alice2, &mut a2_buf, "item-not-found").await?;
    Ok(())
}

#[tokio::test]
async fn sm_handled_count_too_high_on_ack_and_resume() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;

    // Case 1: <a h='99'/> on active session.
    let (mut alice1, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af, _) = bind_and_enable_sm(&mut alice1, "phone", true).await?;
    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;
    send_all(
        &mut bob,
        "<message to='alice@example.com/phone' type='chat'><body>keep-a</body></message>",
    )
    .await?;
    let mut b = String::new();
    read_until_contains(&mut alice1, &mut b, "keep-a").await?;
    send_all(&mut alice1, "<a xmlns='urn:xmpp:sm:3' h='99'/>").await?;
    read_until_contains(&mut alice1, &mut b, "handled-count-too-high").await?;
    assert!(b.contains("undefined-condition"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        srv.store
            .list_offline(&alice_bare)
            .await
            .must()?
            .iter()
            .any(|m| m.stanza_xml.contains("keep-a"))
    );

    // Case 2: <resume h='99'/> on hibernated session.
    let (mut alice2, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af2, sm_id2) = bind_and_enable_sm(&mut alice2, "tablet", true).await?;
    send_all(
        &mut bob,
        "<message to='alice@example.com/tablet' type='chat'><body>keep-r</body></message>",
    )
    .await?;
    let mut b2 = String::new();
    read_until_contains(&mut alice2, &mut b2, "keep-r").await?;
    drop(alice2);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (mut alice3, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut alice3,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id2}' h='99'/>"),
    )
    .await?;
    let mut b3 = String::new();
    read_until_contains(&mut alice3, &mut b3, "handled-count-too-high").await?;
    assert!(b3.contains("undefined-condition"));
    assert!(
        srv.store
            .list_offline(&alice_bare)
            .await
            .must()?
            .iter()
            .any(|m| m.stanza_xml.contains("keep-r"))
    );
    Ok(())
}

#[tokio::test]
async fn sm_rebind_same_full_jid_persists_before_bind_ok() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut alice1, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af, _) = bind_and_enable_sm(&mut alice1, "phone", true).await?;
    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;

    send_all(
        &mut bob,
        "<message to='alice@example.com/phone' type='chat'><body>rebind-keep</body></message>",
    )
    .await?;
    let mut b1 = String::new();
    read_until_contains(&mut alice1, &mut b1, "rebind-keep").await?;
    drop(alice1);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Re-bind the exact same full JID and immediately fetch offline via <presence/>.
    let (mut alice2, _) =
        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af2, _) = bind_and_enable_sm(&mut alice2, "phone", false).await?;
    send_all(&mut alice2, "<presence/>").await?;
    let mut b2 = String::new();
    read_until_contains(&mut alice2, &mut b2, "rebind-keep").await?;
    Ok(())
}

#[tokio::test]
async fn sm_shutdown_persists_hibernated_sessions() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;
    let (mut alice, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af, _) = bind_and_enable_sm(&mut alice, "phone", true).await?;
    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;

    send_all(
        &mut bob,
        "<message to='alice@example.com/phone' type='chat'><body>shutdown-keep</body></message>",
    )
    .await?;
    let mut b = String::new();
    read_until_contains(&mut alice, &mut b, "shutdown-keep").await?;
    drop(alice);
    for _ in 0..50 {
        if srv.sm_registry.hibernated_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let hib = srv.sm_registry.drain_all_hibernated();
    assert_eq!(hib.len(), 1);
    let (saved, failed) = persist_sessions_to_offline(srv.store.as_ref(), hib, None).await;
    assert_eq!(saved, 1);
    assert!(failed.is_empty());
    let rows = srv.store.list_offline(&alice_bare).await.must()?;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].stanza_xml.contains("shutdown-keep"));
    Ok(())
}

#[tokio::test]
async fn sm_concurrent_disconnect_resume_under_continuous_messages() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut bob, _) = connect_and_auth(srv.addr, &srv.client_cfg, "bob", "bob-pass").await?;
    let (_bf, _) = bind_and_enable_sm(&mut bob, "desk", false).await?;

    let (mut alice, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let (_af, sm_id) = bind_and_enable_sm(&mut alice, "phone", true).await?;

    const TOTAL: usize = 60;
    let sender_task = tokio::spawn(async move {
        for i in 0..TOTAL {
            send_all(
                &mut bob,
                &format!(
                    "<message to='alice@example.com/phone' type='chat'><body>c-{i}</body></message>"
                ),
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok::<(), String>(())
    });

    let mut seen = BTreeSet::new();
    let mut h_ack = 0_u32;
    let mut buf = String::new();
    let mut current = Some(alice);
    for round in 0..3 {
        let mut s = match current.take() {
            Some(c) => c,
            None => {
                let (mut c, _) =
                    connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
                send_all(
                    &mut c,
                    &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='{h_ack}'/>"),
                )
                .await?;
                buf.clear();
                read_until_contains(&mut c, &mut buf, "<resumed").await?;
                c
            }
        };
        let target = if round < 2 { (round + 1) * 15 } else { TOTAL };
        let mut tmp = [0_u8; 8192];
        timeout(Duration::from_secs(10), async {
            while seen.len() < target {
                while let Some(end_pos) = buf.find("</message>") {
                    let frame = buf[..end_pos + 10].to_string();
                    buf.drain(..end_pos + 10);
                    if let Some(b_start) = frame.find("<body>c-") {
                        let rest = &frame[b_start + 8..];
                        if let Some(b_end) = rest.find("</body>") {
                            let idx = rest[..b_end].parse::<usize>().must()?;
                            seen.insert(idx);
                        }
                    }
                    h_ack = h_ack.wrapping_add(1);
                }
                if seen.len() >= target {
                    break;
                }
                let n = s.read(&mut tmp).await.must()?;
                if n == 0 {
                    return Err(format!("EOF in round {round} at {}", seen.len()));
                }
                buf.push_str(std::str::from_utf8(&tmp[..n]).must()?);
            }
            send_all(&mut s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h_ack}'/>")).await?;
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| format!("timeout in round {round} (got {}/{target})", seen.len()))??;

        drop(s);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    sender_task.await.must()??;
    assert_eq!(seen.len(), TOTAL);
    Ok(())
}

// ---------------------------------------------------------------------------
// Ported probe regression tests (strict assertions) + 20-seed stress test
// ---------------------------------------------------------------------------

fn probe_lim(n: usize) -> SmLimits {
    SmLimits {
        max_unacked: n,
        request_every: 2.min(u32::try_from(n).unwrap_or(1)),
        ..SmLimits::default()
    }
}

fn probe_ids(raw: &str) -> Vec<usize> {
    raw.split("<body>m-")
        .skip(1)
        .filter_map(|p| p.split("</body>").next()?.parse().ok())
        .collect()
}

async fn probe_collect(s: &mut TlsStream<TcpStream>, dur: Duration, h: Option<u32>) -> String {
    let mut raw: Vec<u8> = Vec::new();
    let mut tmp = vec![0_u8; 65536];
    let h0 = h.unwrap_or(0);
    let end = Instant::now() + dur;
    let mut last = 0_usize;
    while Instant::now() < end {
        match timeout(Duration::from_millis(200), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&tmp[..n]),
            Ok(_) => break,
            Err(_) => {}
        }
        if h.is_some() {
            let c = String::from_utf8_lossy(&raw).matches("</message>").count();
            if c != last {
                last = c;
                let _ = send_all(
                    s,
                    &format!(
                        "<a xmlns='urn:xmpp:sm:3' h='{}'/>",
                        h0.wrapping_add(u32::try_from(c).unwrap_or(0))
                    ),
                )
                .await;
            }
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

async fn probe_login(
    srv: &SmServer,
    u: &str,
    r: &str,
    resume: bool,
) -> Result<(TlsStream<TcpStream>, String), String> {
    let pass = format!("{u}-pass");
    let (mut s, _) = connect_and_auth(srv.addr, &srv.client_cfg, u, &pass).await?;
    let (_, id) = bind_and_enable_sm(&mut s, r, resume).await?;
    Ok((s, id))
}

async fn probe_resume(srv: &SmServer, id: &str, h: u32) -> Result<TlsStream<TcpStream>, String> {
    let (mut s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut s,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='{h}'/>"),
    )
    .await?;
    Ok(s)
}

async fn probe_send_msgs(
    b: &mut TlsStream<TcpStream>,
    to: &str,
    r: std::ops::Range<usize>,
    gap_us: u64,
) -> Result<(), String> {
    for i in r {
        send_all(
            b,
            &format!("<message to='{to}' type='chat'><body>m-{i}</body></message>"),
        )
        .await?;
        if gap_us > 0 {
            tokio::time::sleep(Duration::from_micros(gap_us)).await;
        }
    }
    Ok(())
}

async fn probe_wait_hib(srv: &SmServer, n: usize) {
    for _ in 0..200 {
        if srv.sm_registry.hibernated_count() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn probe_db(srv: &SmServer) -> Result<Vec<stanzad::store::OfflineMessage>, String> {
    let alice = BareJid::parse("alice@example.com").must()?;
    srv.store.list_offline(&alice).await.must()
}

fn assert_zero_loss(
    name: &str,
    total: usize,
    got: &BTreeSet<usize>,
    db_rows: &[stanzad::store::OfflineMessage],
) {
    let dbs: BTreeSet<usize> = db_rows
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .collect();
    let missing: Vec<usize> = (0..total)
        .filter(|i| !got.contains(i) && !dbs.contains(i))
        .collect();
    assert!(
        missing.is_empty(),
        "{name}: lost {} / {total} messages (first missing: {:?}); got={} db={}",
        missing.len(),
        &missing[..missing.len().min(10)],
        got.len(),
        dbs.len()
    );
}

const ALICE_PHONE: &str = "alice@example.com/phone";

async fn probe_full_case(
    name: &str,
    limit: usize,
    total: usize,
    close_first: bool,
) -> Result<(), String> {
    let limits = if limit == 1024 {
        SmLimits::default()
    } else {
        probe_lim(limit)
    };
    let srv = setup_sm_server(limits, false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;

    let rd = tokio::spawn(async move {
        let r = probe_collect(&mut a, Duration::from_millis(1200), None).await;
        (a, r)
    });
    probe_send_msgs(&mut b, ALICE_PHONE, 0..total, 200).await?;
    let (a, r) = rd.await.must()?;
    let mut got: BTreeSet<usize> = probe_ids(&r).into_iter().collect();
    let h = u32::try_from(got.len()).unwrap_or(0);

    let mut keep = None;
    if close_first {
        drop(a);
        // Either hibernated (if under limit) or persisted directly (if overflowed).
        tokio::time::sleep(Duration::from_millis(150)).await;
    } else {
        keep = Some(a);
    }

    let mut a2 = probe_resume(&srv, &id, h).await?;
    let r2 = probe_collect(&mut a2, Duration::from_secs(2), Some(h)).await;
    got.extend(probe_ids(&r2));
    // If session overflowed and persisted to DB instead of resuming, verify DB holds all remaining.
    if !r2.contains("<resumed") {
        let (mut a3, _) = probe_login(&srv, "alice", "phone", false).await?;
        send_all(&mut a3, "<presence/>").await?;
        let r3 = probe_collect(&mut a3, Duration::from_secs(2), None).await;
        got.extend(probe_ids(&r3));
    }
    let db_rows = probe_db(&srv).await?;
    assert_zero_loss(name, total, &got, &db_rows);
    drop(keep);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_queue_full_drop_resume_no_loss() -> Result<(), String> {
    probe_full_case("queue full (4), drop+resume", 4, 20, true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_queue_full_takeover_no_loss() -> Result<(), String> {
    probe_full_case("queue full (4), takeover", 4, 20, false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_default_1024_1200_unacked_no_loss() -> Result<(), String> {
    probe_full_case("default 1024, 1200 unacked, drop+resume", 1024, 1200, true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_8_takeovers_during_live_traffic() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let sender = tokio::spawn(async move {
        probe_send_msgs(&mut b, ALICE_PHONE, 0..2000, 300).await?;
        Ok::<_, String>(b)
    });

    let mut got = BTreeSet::new();
    let mut h = 0_u32;
    let mut old = Vec::new();
    for _ in 0..8 {
        let r = probe_collect(&mut a, Duration::from_millis(250), None).await;
        let msg_count = u32::try_from(r.matches("</message>").count()).unwrap_or(0);
        h = h.wrapping_add(msg_count);
        assert!(
            !r.contains("handled-count-too-high"),
            "unexpected handled-count-too-high during takeover"
        );
        got.extend(probe_ids(&r));
        let n = probe_resume(&srv, &id, h).await?;
        old.push(std::mem::replace(&mut a, n));
    }
    let r = probe_collect(&mut a, Duration::from_secs(3), Some(h)).await;
    got.extend(probe_ids(&r));
    let _ = sender.await.must()??;
    assert_zero_loss(
        "8 takeovers during live traffic",
        2000,
        &got,
        &probe_db(&srv).await?,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_rebind_while_old_conn_alive_persists_before_bind_ok() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..3, 200).await?;
    let _ = probe_collect(&mut a, Duration::from_millis(300), None).await;

    let (mut a2, _) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(&mut a2, "<presence/>").await?;
    let r = probe_collect(&mut a2, Duration::from_secs(1), None).await;
    let got: BTreeSet<usize> = probe_ids(&r).into_iter().collect();
    assert_eq!(
        got,
        [0, 1, 2].into_iter().collect(),
        "new conn must receive all 3 unacked"
    );
    assert_eq!(srv.sm_registry.hibernated_count(), 0);
    drop(a);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_persisted_sender_jid_is_original_sender() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..1, 200).await?;
    let _ = probe_collect(&mut a, Duration::from_millis(300), None).await;
    send_all(&mut a, "</stream:stream>").await?;
    let _ = probe_collect(&mut a, Duration::from_millis(500), None).await;
    for _ in 0..50 {
        if srv.ctx.router.active_sessions() <= 1 && srv.ctx.router.pending_persists() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let rows = probe_db(&srv).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sender_jid.as_str(), "bob@example.com");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_resume_before_first_presence_fetches_offline() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    drop(a);
    probe_wait_hib(&srv, 1).await;

    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    srv.store
        .enqueue_offline(&al, &bo, "<message><body>m-0</body></message>".into(), 1)
        .await
        .must()?;

    let mut a2 = probe_resume(&srv, &id, 0).await?;
    send_all(&mut a2, "<presence/>").await?;
    let r = probe_collect(&mut a2, Duration::from_secs(1), None).await;
    assert_eq!(
        probe_ids(&r),
        vec![0],
        "offline msg must be delivered after first presence on resumed session"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_ttl_expiry_prunes_broadcasts_unavailable_and_delivers_to_new_login()
-> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            ttl: Duration::from_secs(1),
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    send_all(&mut b, "<presence/>").await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(&mut a, "<presence/>").await?;
    let _ = probe_collect(&mut a, Duration::from_millis(300), None).await;
    drop(a);
    probe_wait_hib(&srv, 1).await;

    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert_eq!(
        srv.sm_registry.hibernated_count(),
        0,
        "TTL pruner must expire session"
    );
    probe_send_msgs(&mut b, "alice@example.com", 0..1, 200).await?;
    let r = probe_collect(&mut b, Duration::from_secs(1), None).await;
    assert!(
        r.contains("unavailable"),
        "contact must receive unavailable when hibernated session expires"
    );

    let (mut l, _) = probe_login(&srv, "alice", "laptop", false).await?;
    send_all(&mut l, "<presence/>").await?;
    let g = probe_collect(&mut l, Duration::from_secs(1), None).await;
    assert_eq!(
        probe_ids(&g),
        vec![0],
        "msg sent after expiry must reach new login"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_immediate_acks_no_handled_count_too_high() -> Result<(), String> {
    for run in 0..6 {
        let srv = setup_sm_server(SmLimits::default(), false).await?;
        let al = BareJid::parse("alice@example.com").must()?;
        let bo = BareJid::parse("bob@example.com").must()?;
        let mut items = Vec::with_capacity(2000);
        for i in 0..2000_i64 {
            items.push(OfflineEnqueueItem {
                recipient_jid: al.clone(),
                sender_jid: bo.clone(),
                stanza_xml: format!("<message><body>m-{i}</body></message>"),
                created_at_ms: 1000 + i,
                receive_seq: stanzad::store::next_receive_seq(),
            });
        }
        srv.store.enqueue_offline_batch(&items).await.must()?;

        let (a, _) = probe_login(&srv, "alice", "phone", true).await?;
        let (mut rd, mut wr) = tokio::io::split(a);
        send_all(&mut wr, "<presence/>").await?;

        let mut c = 0_u32;
        let mut buf = String::new();
        let mut tmp = vec![0_u8; 512];
        let mut base = 0_u32;
        let start = Instant::now();
        while c < 2000 && start.elapsed() < Duration::from_secs(10) {
            let Ok(Ok(n)) = timeout(Duration::from_secs(1), rd.read(&mut tmp)).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
            assert!(
                !buf.contains("handled-count-too-high"),
                "run {run}: unexpected handled-count-too-high at c={c}"
            );
            let mut k = 0;
            while let Some(p) = buf.find("</message>") {
                let f: String = buf.drain(..p + 10).collect();
                base += u32::try_from(f.matches("<presence").count() + f.matches("<iq").count())
                    .unwrap_or(0);
                c += 1;
                k += 1;
            }
            if k > 0 {
                let _ = send_all(
                    &mut wr,
                    &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c + base),
                )
                .await;
            }
        }
        assert_eq!(c, 2000, "run {run}: expected all 2000 messages");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_eviction_on_live_delivery_persists_hibernated_phone() -> Result<(), String> {
    let srv = setup_sm_server(probe_lim(4), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, _) = probe_login(&srv, "alice", "phone", true).await?;
    drop(a);
    probe_wait_hib(&srv, 1).await;

    probe_send_msgs(&mut b, "alice@example.com", 0..3, 200).await?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut l, _) = probe_login(&srv, "alice", "laptop", false).await?;
    send_all(&mut l, "<presence/>").await?;
    probe_send_msgs(&mut b, "alice@example.com", 3..8, 200).await?;
    let g: BTreeSet<usize> =
        probe_ids(&probe_collect(&mut l, Duration::from_secs(1), Some(0)).await)
            .into_iter()
            .collect();
    // Wait briefly for background eviction worker to finish DB write.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_zero_loss(
        "phone hibernated + laptop online, phone overflows",
        8,
        &g,
        &probe_db(&srv).await?,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_shutdown_with_full_queue_exits_promptly() -> Result<(), String> {
    let srv = setup_sm_server(probe_lim(4), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..10, 200).await?;
    let _ = probe_collect(&mut a, Duration::from_millis(400), None).await;
    drop(b);

    let start = Instant::now();
    srv.ctx.router.broadcast_close_stream();
    let r = probe_collect(&mut a, Duration::from_secs(2), None).await;
    let elapsed = start.elapsed();
    for _ in 0..50 {
        if srv.ctx.router.active_sessions() == 0 && srv.ctx.router.pending_persists() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        r.contains("</stream:stream>"),
        "must receive </stream:stream>"
    );
    assert_eq!(
        srv.ctx.router.active_sessions(),
        0,
        "active_sessions must drop to 0 promptly"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown took {elapsed:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_sub_and_carbon_delivered_after_hibernation() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(
        &mut a,
        "<presence/><iq type='set' id='c1'><enable xmlns='urn:xmpp:carbons:2'/></iq>",
    )
    .await?;
    let r = probe_collect(&mut a, Duration::from_millis(400), None).await;
    let h = u32::try_from(r.matches("<iq").count() + r.matches("<presence").count()).unwrap_or(0);
    drop(a);
    probe_wait_hib(&srv, 1).await;

    let (mut l, _) = probe_login(&srv, "alice", "laptop", false).await?;
    probe_send_msgs(&mut l, "bob@example.com", 7..8, 200).await?;
    send_all(
        &mut b,
        "<presence type='unsubscribed' to='alice@example.com'/>",
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut a2 = probe_resume(&srv, &id, h).await?;
    let r = probe_collect(&mut a2, Duration::from_secs(1), None).await;
    assert!(r.contains("<resumed"), "expected <resumed/>");
    assert!(
        r.contains("carbons:2"),
        "sent carbon must be delivered after hibernation"
    );
    assert!(
        r.contains("unsubscribed"),
        "unsubscribed with bare from JID must be delivered"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sm_random_stress_20_seeds_zero_loss() -> Result<(), String> {
    fn next_rand(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    for seed in 1_u64..=20 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
        let max_q = 4 + usize::try_from(next_rand(&mut rng) % 5).unwrap_or(0);
        let srv = setup_sm_server(probe_lim(max_q), false).await?;
        let (mut bob, _) = probe_login(&srv, "bob", "desk", false).await?;
        let (mut alice, mut sm_id) = probe_login(&srv, "alice", "phone", true).await?;

        let mut got = BTreeSet::new();
        let mut h = 0_u32;
        let mut next_msg = 0_usize;
        let total = 30_usize;

        while next_msg < total {
            let burst = 1 + usize::try_from(next_rand(&mut rng) % 6).unwrap_or(1);
            let end = (next_msg + burst).min(total);
            probe_send_msgs(&mut bob, ALICE_PHONE, next_msg..end, 100).await?;
            next_msg = end;

            let action = next_rand(&mut rng) % 4;
            let r = probe_collect(&mut alice, Duration::from_millis(80), None).await;
            let got_here = probe_ids(&r);
            let c = u32::try_from(got_here.len()).unwrap_or(0);
            got.extend(got_here);
            h = h.wrapping_add(c);

            match action {
                0 => {
                    // Delayed ack while staying connected.
                    let _ =
                        send_all(&mut alice, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
                }
                1 => {
                    // Abrupt drop + resume.
                    drop(alice);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let mut n = probe_resume(&srv, &sm_id, h).await?;
                    let rn = probe_collect(&mut n, Duration::from_millis(120), Some(h)).await;
                    if rn.contains("<resumed") {
                        got.extend(probe_ids(&rn));
                        alice = n;
                    } else {
                        let (fresh, new_id) = probe_login(&srv, "alice", "phone", true).await?;
                        sm_id = new_id;
                        alice = fresh;
                        send_all(&mut alice, "<presence/>").await?;
                        h = 0;
                    }
                }
                2 => {
                    // Live takeover without closing old socket.
                    let old_alice = alice;
                    let mut n = probe_resume(&srv, &sm_id, h).await?;
                    let rn = probe_collect(&mut n, Duration::from_millis(120), Some(h)).await;
                    drop(old_alice);
                    if rn.contains("<resumed") {
                        got.extend(probe_ids(&rn));
                        alice = n;
                    } else {
                        let (fresh, new_id) = probe_login(&srv, "alice", "phone", true).await?;
                        sm_id = new_id;
                        alice = fresh;
                        send_all(&mut alice, "<presence/>").await?;
                        h = 0;
                    }
                }
                _ => {
                    // Re-bind exact same full JID.
                    let old_alice = alice;
                    let (mut fresh, new_id) = probe_login(&srv, "alice", "phone", true).await?;
                    drop(old_alice);
                    send_all(&mut fresh, "<presence/>").await?;
                    let rf = probe_collect(&mut fresh, Duration::from_millis(120), None).await;
                    got.extend(probe_ids(&rf));
                    sm_id = new_id;
                    h = u32::try_from(rf.matches("</message>").count()).unwrap_or(0);
                    alice = fresh;
                }
            }
        }

        // Final drain via clean login + presence.
        drop(alice);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (mut fin, _) = probe_login(&srv, "alice", "phone", false).await?;
        send_all(&mut fin, "<presence/>").await?;
        let rf = probe_collect(&mut fin, Duration::from_millis(500), None).await;
        got.extend(probe_ids(&rf));
        let db_rows = probe_db(&srv).await?;
        assert_zero_loss(
            &format!("stress seed={seed} max_q={max_q}"),
            total,
            &got,
            &db_rows,
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 2 Round 3 regression tests (strict assertions, ported from sm_probe3)
// ---------------------------------------------------------------------------

struct ProbeClient {
    s: TlsStream<TcpStream>,
    raw: String,
    pos: usize,
    h: u32,
    on: bool,
}

impl ProbeClient {
    fn scan(&mut self, got: &mut BTreeSet<usize>) {
        loop {
            let r = &self.raw[self.pos..];
            let Some(o) = r.find('<') else { return };
            let r = &r[o..];
            let Some(gt) = r.find('>') else { return };
            let name: String = r[1..].chars().take_while(|c| c.is_alphanumeric()).collect();
            let end = if r[..gt].ends_with('/')
                || !matches!(name.as_str(), "message" | "presence" | "iq")
            {
                gt + 1
            } else {
                let close_tag = format!("</{name}>");
                match r.find(&close_tag) {
                    Some(e) => e + close_tag.len(),
                    None => return,
                }
            };
            let frame = &r[..end];
            if name == "enabled" || name == "resumed" {
                self.on = true;
            } else if matches!(name.as_str(), "message" | "presence" | "iq") {
                if self.on {
                    self.h = self.h.wrapping_add(1);
                }
                for i in probe_ids(frame) {
                    got.insert(i);
                }
            }
            self.pos += o + end;
        }
    }

    async fn read(&mut self, d: Duration, got: &mut BTreeSet<usize>) -> bool {
        let end = tokio::time::Instant::now() + d;
        let mut tmp = vec![0_u8; 16384];
        loop {
            match tokio::time::timeout_at(end, self.s.read(&mut tmp)).await {
                Err(_) => return true,
                Ok(Ok(n)) if n > 0 => {
                    self.raw.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    self.scan(got);
                }
                Ok(_) => return false,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn n1_idle_acked_client() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            ack_idle: Duration::from_millis(300),
            ack_timeout: Duration::from_secs(2),
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..1, 100).await?;

    let mut buf = String::new();
    read_until_contains(&mut a, &mut buf, "<r ").await?;
    send_all(&mut a, "<a xmlns='urn:xmpp:sm:3' h='1'/>").await?;

    let mut tmp = [0_u8; 100];
    let started = Instant::now();
    let res = timeout(Duration::from_secs(3), a.read(&mut tmp)).await;
    assert!(
        res.is_err(),
        "idle client that acked everything (ack_timeout=2s) was disconnected after {:?}",
        started.elapsed()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn n2_busy_acking_client() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            ack_timeout: Duration::from_secs(2),
            request_every: 4,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, _) = probe_login(&srv, "alice", "phone", true).await?;

    let sender = tokio::spawn(async move {
        probe_send_msgs(&mut b, ALICE_PHONE, 0..1500, 2000).await?;
        Ok::<_, String>(b)
    });

    let mut c = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut got = BTreeSet::new();
    let started = Instant::now();
    let mut dead = None;
    while started.elapsed() < Duration::from_secs(6) && !sender.is_finished() {
        if !c.read(Duration::from_millis(20), &mut got).await {
            dead = Some(started.elapsed());
            break;
        }
        if c.h > 1 {
            let h = c.h - 1;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
    }
    sender.abort();
    assert!(
        dead.is_none(),
        "busy client acking every 20ms (one behind, ack_timeout=2s) disconnected at {dead:?} (got={})",
        got.len()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn n3_pipelined_enable() -> Result<(), String> {
    let mut hs = Vec::with_capacity(10);
    for _ in 0..10 {
        let srv = setup_sm_server(SmLimits::default(), false).await?;
        let (mut s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
        send_all(
            &mut s,
            "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
        )
        .await?;
        let mut b = String::new();
        read_until_contains(&mut s, &mut b, "</iq>").await?;
        send_all(
            &mut s,
            "<enable xmlns='urn:xmpp:sm:3' resume='true'/><iq type='get' id='q1'><query xmlns='jabber:iq:roster'/></iq><presence/><iq type='get' id='q2'><query xmlns='jabber:iq:roster'/></iq>",
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        send_all(&mut s, "<r xmlns='urn:xmpp:sm:3'/>").await?;
        let r = probe_collect(&mut s, Duration::from_millis(500), None).await;
        let h = r
            .rfind("<a ")
            .and_then(|p| extract_attr(&r[p..], "h"))
            .unwrap_or_else(|| "none".to_string());
        hs.push(h);
    }
    assert!(
        hs.iter().all(|h| h == "3"),
        "3 stanzas pipelined after <enable/>: expected all 10 runs to return h='3', got {hs:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn n4_takeover_too_high() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let mut n = probe_resume(&srv, &id, 999).await?;
    let r = probe_collect(&mut n, Duration::from_secs(1), None).await;
    drop(n);
    drop(a);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        r.contains("handled-count-too-high"),
        "expected handled-count-too-high on takeover with h=999, got {r:?}"
    );
    assert_eq!(
        srv.ctx.router.active_sessions(),
        0,
        "active_sessions must be 0 after handled-count-too-high takeover and both sockets closed"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn n5_nonacking_memory() -> Result<(), String> {
    let max_global_bytes = 2 << 20;
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 4,
            max_unacked_bytes: 1 << 20,
            max_global_bytes,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    let pad = "x".repeat(20_000);
    let rd = tokio::spawn(async move {
        let _ = probe_collect(&mut a, Duration::from_secs(9), None).await;
        a
    });
    for i in 0..3000 {
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
            ),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let accounted = srv.sm_registry.total_bytes();
    let in_db = probe_db(&srv).await?.len();
    let still_active = srv
        .ctx
        .router
        .has_full_jid(&stanzad::jid::FullJid::parse(ALICE_PHONE).must()?);
    let _ = rd.await;
    assert!(
        !still_active,
        "non-acking session exceeding byte cap must be closed (accounted_bytes={accounted}, in_db={in_db})"
    );
    assert!(
        in_db > 0,
        "closed non-acking session must persist unacked messages to offline DB (accounted_bytes={accounted})"
    );
    assert!(
        accounted <= max_global_bytes,
        "accounted_bytes={accounted} exceeded max_global_bytes={max_global_bytes}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn n6_slow_socket() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let pad = "x".repeat(9_000);
    for i in 0..900 {
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
            ),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut n = probe_resume(&srv, &id, 0).await?;
    let r = probe_collect(&mut n, Duration::from_secs(5), Some(0)).await;
    let got: BTreeSet<usize> = probe_ids(&r).into_iter().collect();
    let db_rows = probe_db(&srv).await?;
    let dbs: BTreeSet<usize> = db_rows
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .collect();
    let lost = (0..900)
        .filter(|i| !got.contains(i) && !dbs.contains(i))
        .count();
    let stuck_in_db = dbs.iter().filter(|i| !got.contains(i)).count();
    assert!(
        r.contains("<resumed"),
        "expected <resumed/> on slow socket resume"
    );
    assert_eq!(
        lost,
        0,
        "n6_slow_socket: lost {lost}/900 messages (got={}, db={})",
        got.len(),
        dbs.len()
    );
    assert_eq!(
        stuck_in_db,
        0,
        "n6_slow_socket: {stuck_in_db} messages stuck in DB while online (got={}, db={})",
        got.len(),
        dbs.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Rewritten concurrent stress tests (s1/s2, 60 seeds each) + 3 gap tests
// ---------------------------------------------------------------------------

async fn probe_fresh_session(
    srv: &SmServer,
    got: &mut BTreeSet<usize>,
) -> Result<(ProbeClient, String), String> {
    let (s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
    let mut c = ProbeClient {
        s,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: false,
    };
    send_all(
        &mut c.s,
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await?;
    for _ in 0..200 {
        if c.raw.contains("<jid>") {
            break;
        }
        if !c.read(Duration::from_millis(30), got).await {
            break;
        }
    }
    let _ = send_all(&mut c.s, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await;
    for _ in 0..200 {
        if c.on {
            break;
        }
        if !c.read(Duration::from_millis(30), got).await {
            break;
        }
    }
    let id = c
        .raw
        .find("<enabled")
        .and_then(|p| extract_attr(&c.raw[p..], "id"))
        .unwrap_or_default();
    let _ = send_all(&mut c.s, "<presence/>").await;
    Ok((c, id))
}

fn xorshift64(s: &mut u64, modulo: u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s % modulo
}

fn describe_order_inversions(first_order: &[usize]) -> Vec<String> {
    let mut details = Vec::new();
    for i in 1..first_order.len() {
        if first_order[i] < first_order[i - 1] {
            let start = i.saturating_sub(4);
            let end = (i + 5).min(first_order.len());
            details.push(format!(
                "at idx {i} ({} -> {}): window={:?}",
                first_order[i - 1],
                first_order[i],
                &first_order[start..end]
            ));
        }
    }
    details
}

async fn run_storm_seed(
    seed: u64,
    allow_rebind: bool,
    q: usize,
    total: usize,
) -> Result<(usize, usize, usize, usize, Vec<String>), String> {
    let mut r = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: q,
            request_every: 4.min(u32::try_from(q).unwrap_or(1)),
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut got = BTreeSet::new();
    let mut first_order: Vec<usize> = Vec::new();
    let mut seen_order: BTreeSet<usize> = BTreeSet::new();
    let record_order = |raw: &str, seen: &mut BTreeSet<usize>, order: &mut Vec<usize>| {
        for id in probe_ids(raw) {
            if seen.insert(id) {
                order.push(id);
            }
        }
    };
    let (mut c, mut id) = probe_fresh_session(&srv, &mut got).await?;
    record_order(&c.raw, &mut seen_order, &mut first_order);
    let gap = 150 + xorshift64(&mut r, 800);
    let sender = tokio::spawn(async move {
        probe_send_msgs(&mut b, ALICE_PHONE, 0..total, gap).await?;
        Ok::<_, String>(b)
    });

    let mut old: Vec<ProbeClient> = Vec::new();
    let mut failed_resumes = 0_usize;
    while !sender.is_finished() {
        let pos_before = c.raw.len();
        let alive = c
            .read(Duration::from_millis(5 + xorshift64(&mut r, 45)), &mut got)
            .await;
        record_order(&c.raw[pos_before..], &mut seen_order, &mut first_order);
        let action = xorshift64(&mut r, if allow_rebind { 8 } else { 7 });
        if alive && action < 4 {
            if c.on {
                let h = c.h;
                let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
            }
            continue;
        }
        if action == 7 {
            let (n, new_id) = probe_fresh_session(&srv, &mut got).await?;
            record_order(&n.raw, &mut seen_order, &mut first_order);
            id = new_id;
            old.push(std::mem::replace(&mut c, n));
            continue;
        }
        let h_prev = c.h;
        if action == 4 || !alive {
            let (s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
            drop(std::mem::replace(
                &mut c,
                ProbeClient {
                    s,
                    raw: String::new(),
                    pos: 0,
                    h: h_prev,
                    on: false,
                },
            ));
        } else {
            let (s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
            let p0 = c.raw.len();
            c.read(Duration::from_millis(1), &mut got).await;
            record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
            let h_now = c.h;
            old.push(std::mem::replace(
                &mut c,
                ProbeClient {
                    s,
                    raw: String::new(),
                    pos: 0,
                    h: h_now,
                    on: false,
                },
            ));
        }
        let h_resume = c.h;
        let _ = send_all(
            &mut c.s,
            &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='{h_resume}'/>"),
        )
        .await;
        for _ in 0..150 {
            if c.on || c.raw.contains("<failed") || c.raw.contains("too-high") {
                break;
            }
            let p0 = c.raw.len();
            if !c.read(Duration::from_millis(20), &mut got).await {
                record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
                break;
            }
            record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
        }
        if !c.on {
            failed_resumes += 1;
            let (n, new_id) = probe_fresh_session(&srv, &mut got).await?;
            record_order(&n.raw, &mut seen_order, &mut first_order);
            c = n;
            id = new_id;
        }
    }

    let mut b = sender.await.must()??;
    let mut quiet = 0_u32;
    let mut last_len = got.len();
    let started = Instant::now();
    while quiet < 6 && started.elapsed() < Duration::from_secs(15) {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(80), &mut got).await;
        record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
        if c.on {
            let h = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
        if got.len() == last_len {
            quiet += 1;
        } else {
            quiet = 0;
            last_len = got.len();
        }
    }

    let stuck_in_db_while_online = probe_db(&srv)
        .await?
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .filter(|i| !got.contains(i))
        .count();

    let _ = send_all(&mut c.s, "</stream:stream>").await;
    let p0 = c.raw.len();
    c.read(Duration::from_millis(300), &mut got).await;
    record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
    drop(c);
    old.clear();
    // Close sender Bob cleanly AFTER draining receiver so Linux does not emit
    // a TCP RST while unread tail stanzas are still in flight (C.1).
    let _ = send_all(&mut b, "</stream:stream>").await;
    let _ = probe_collect(&mut b, Duration::from_millis(300), None).await;
    drop(b);
    for _ in 0..200 {
        if srv.ctx.router.active_sessions() <= 1
            && srv.ctx.router.pending_persists() == 0
            && srv.sm_registry.hibernated_count() == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let dbs: BTreeSet<usize> = probe_db(&srv)
        .await?
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .collect();
    let lost = (0..total)
        .filter(|i| !got.contains(i) && !dbs.contains(i))
        .count();
    let inv_details = describe_order_inversions(&first_order);
    let inversions = inv_details.len();
    Ok((
        lost,
        stuck_in_db_while_online,
        inversions,
        failed_resumes,
        inv_details,
    ))
}

async fn run_storm_suite(
    name: &str,
    allow_rebind: bool,
    q: usize,
    base_seed: u64,
    seed_count: u64,
) -> Result<(), String> {
    let workers = 6_u64;
    let per_worker = seed_count / workers;
    let mut handles = Vec::new();
    for k in 0..workers {
        handles.push(tokio::spawn(async move {
            let mut res = Vec::new();
            for i in 0..per_worker {
                let seed = base_seed + k * per_worker + i;
                res.push((seed, run_storm_seed(seed, allow_rebind, q, 250).await?));
            }
            Ok::<_, String>(res)
        }));
    }

    let mut lost_seeds = Vec::new();
    let mut stuck_seeds = Vec::new();
    let mut inv_seeds = Vec::new();
    for h in handles {
        for (seed, (lost, stuck, inv, failed_resumes, inv_details)) in h.await.must()?? {
            if lost > 0 {
                lost_seeds.push((seed, lost));
            }
            if stuck > 0 {
                stuck_seeds.push((seed, stuck));
            }
            if !allow_rebind && failed_resumes == 0 && inv > 0 {
                inv_seeds.push((seed, inv, inv_details));
            }
        }
    }
    assert!(
        lost_seeds.is_empty(),
        "{name}: lost messages on seeds {lost_seeds:?}"
    );
    assert!(
        stuck_seeds.is_empty(),
        "{name}: messages stuck in DB while online on seeds {stuck_seeds:?}"
    );
    assert!(
        inv_seeds.is_empty(),
        "{name}: non-monotonic first-received order inversions on seeds {inv_seeds:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn s1_stress_resume_takeover_q1024_60_seeds() -> Result<(), String> {
    run_storm_suite("s1 resume/takeover q=1024", false, 1024, 1000, 60).await
}

#[tokio::test(flavor = "multi_thread")]
async fn s2_stress_with_rebind_q16_60_seeds() -> Result<(), String> {
    run_storm_suite("s2 with rebind q=16", true, 16, 2000, 60).await
}

#[tokio::test(flavor = "multi_thread")]
async fn ack_timeout_hibernates_unresponsive_client() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            ack_idle: Duration::from_millis(100),
            ack_timeout: Duration::from_millis(400),
            request_every: 1,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;

    probe_send_msgs(&mut b, ALICE_PHONE, 0..1, 100).await?;
    // Client reads message & <r/>, then refuses to send <a/>.
    let mut buf = String::new();
    read_until_contains(&mut a, &mut buf, "<r ").await?;

    let mut tmp = [0_u8; 64];
    let res = timeout(Duration::from_secs(3), async {
        loop {
            match a.read(&mut tmp).await {
                Ok(0) => return Ok::<(), String>(()),
                Ok(_) => continue,
                Err(_) => return Ok(()),
            }
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "unresponsive client must be disconnected after ack_timeout"
    );

    probe_wait_hib(&srv, 1).await;
    assert_eq!(
        srv.sm_registry.hibernated_count(),
        1,
        "unresponsive client disconnected by ack_timeout must hibernate"
    );

    let mut a2 = probe_resume(&srv, &id, 0).await?;
    let r2 = probe_collect(&mut a2, Duration::from_millis(800), Some(0)).await;
    assert!(
        r2.contains("<resumed"),
        "expected <resumed/> after ack_timeout hibernate"
    );
    assert!(r2.contains("m-0"), "unacked message must replay on resume");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sm_out_bytes_cap_closes_and_persists() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 1024,
            max_unacked_bytes: 64 * 1024,
            max_global_bytes: 128 * 1024,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, _) = probe_login(&srv, "alice", "phone", true).await?;
    let pad = "p".repeat(16 * 1024);

    // Client never reads and never acks; push ~320 KiB of stanzas through sm_out / post_replay.
    for i in 0..20 {
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
            ),
        )
        .await?;
    }
    let full = stanzad::jid::FullJid::parse(ALICE_PHONE).must()?;
    for _ in 0..100 {
        if !srv.ctx.router.has_full_jid(&full) && srv.ctx.router.pending_persists() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let in_db = probe_db(&srv).await?.len();
    assert!(
        !srv.ctx.router.has_full_jid(&full),
        "session exceeding sm_out_bytes cap must be closed"
    );
    assert!(
        in_db > 0,
        "closed session exceeding sm_out_bytes cap must persist messages to offline DB"
    );
    drop(a);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sm_cap_exceeded_persists_directly_and_refuses_resume() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 1024,
            max_unacked_bytes: 64 * 1024,
            max_global_bytes: 128 * 1024,
            ack_timeout: Duration::from_secs(60),
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, sm_id) = probe_login(&srv, "alice", "phone", true).await?;
    let pad = "p".repeat(16 * 1024);

    // Push ~320 KiB while alice never reads or acks so writer_task hits the
    // `self_evicted || total > cap` branch and sets `cap_exceeded`.
    for i in 0..20 {
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>cap-{i}</body><p>{pad}</p></message>"
            ),
        )
        .await?;
    }

    let full = stanzad::jid::FullJid::parse(ALICE_PHONE).must()?;
    for _ in 0..250 {
        if !srv.ctx.router.has_full_jid(&full) && srv.ctx.router.pending_persists() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        !srv.ctx.router.has_full_jid(&full),
        "cap-exceeded session must be closed and removed from router"
    );
    assert_eq!(
        srv.ctx.router.pending_persists(),
        0,
        "offline persistence must be complete"
    );
    let hib = srv
        .ctx
        .services
        .sm_registry
        .as_ref()
        .must()?
        .hibernated_count();
    assert_eq!(
        hib, 0,
        "cap-exceeded session must persist directly instead of hibernating"
    );

    let in_db = probe_db(&srv).await?.len();
    assert!(
        in_db > 0,
        "cap-exceeded session must persist buffered messages to offline DB"
    );

    // Attempting `<resume>` with the evicted stream ID must fail with item-not-found.
    let mut r_conn = probe_resume(&srv, &sm_id, 0).await?;
    let mut resp = String::new();
    read_until_contains(&mut r_conn, &mut resp, "</failed>").await?;
    assert!(
        resp.contains("<failed") && resp.contains("item-not-found"),
        "expected <failed><item-not-found/> for cap-exceeded session, got: {resp}"
    );
    drop(a);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rebind_persist_waiters_drains_to_zero_after_random_resource_disconnect()
-> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    for i in 0..10 {
        let resource = format!("rand-res-{i}");
        let (mut a, _) = probe_login(&srv, "alice", &resource, true).await?;
        let _ = send_all(&mut a, "</stream:stream>").await;
        drop(a);
    }
    for _ in 0..100 {
        if srv.ctx.router.active_sessions() == 0 && srv.ctx.router.pending_persists() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        srv.ctx.router.rebind_persist_waiters_len(),
        0,
        "rebind_persist_waiters must drain to 0 after random-resource disconnects"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Round 4 regression tests (strict assertions, ported from sm_probe4)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn q1_takeover_too_high_accounting() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let pad = "x".repeat(20_000);
    for round in 0..5 {
        let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
        for i in 0..20 {
            send_all(
                &mut b,
                &format!(
                    "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
                ),
            )
            .await?;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut n = probe_resume(&srv, &id, 99_999).await?;
        let _ = probe_collect(&mut n, Duration::from_millis(300), None).await;
        drop(n);
        drop(a);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            srv.sm_registry.total_bytes(),
            0,
            "q1 round {round}: total_bytes leaked after handled-count-too-high takeover"
        );
        assert_eq!(
            srv.sm_registry.hibernated_count(),
            0,
            "q1 round {round}: hibernated_count must be 0 after handled-count-too-high takeover"
        );
    }
    drop(b);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        srv.ctx.router.active_sessions(),
        0,
        "q1: active_sessions must be 0 after all sockets closed"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn w1_leak_hurts_others() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked_bytes: 1 << 20,
            max_global_bytes: 1_215_000,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let pad = "x".repeat(20_000);
    for _ in 0..5 {
        let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
        for i in 0..20 {
            send_all(
                &mut b,
                &format!(
                    "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
                ),
            )
            .await?;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut n = probe_resume(&srv, &id, 99_999).await?;
        let _ = probe_collect(&mut n, Duration::from_millis(300), None).await;
        drop(n);
        drop(a);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    let (a, id) = probe_login(&srv, "alice", "tablet", true).await?;
    send_all(
        &mut b,
        &format!(
            "<message to='alice@example.com/tablet' type='chat'><body>m-1</body><p>{pad}</p></message>"
        ),
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut n = probe_resume(&srv, &id, 0).await?;
    let r = probe_collect(&mut n, Duration::from_millis(500), None).await;
    assert!(
        r.contains("<resumed"),
        "w1: innocent tablet must still be able to hibernate & resume after bad-h takeovers (total_bytes={})",
        srv.sm_registry.total_bytes()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn q2_order_after_resume() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let pad = "x".repeat(9_000);
    for i in 0..900 {
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
            ),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(a);
    probe_wait_hib(&srv, 1).await;
    probe_send_msgs(&mut b, ALICE_PHONE, 900..920, 100).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut n = probe_resume(&srv, &id, 0).await?;
    let r = probe_collect(&mut n, Duration::from_secs(5), Some(0)).await;
    let g = probe_ids(&r);
    let inv: Vec<(usize, usize)> = g
        .windows(2)
        .filter(|w| w[1] < w[0])
        .map(|w| (w[0], w[1]))
        .collect();
    assert!(
        inv.is_empty(),
        "q2: resume order has inversions for same sender: {:?} (received={})",
        &inv[..inv.len().min(10)],
        g.len()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn q3_timeout_without_request() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            ack_idle: Duration::from_millis(500),
            ack_timeout: Duration::from_secs(2),
            request_every: 2,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..3, 0).await?;

    let mut raw = String::new();
    let mut tmp = vec![0_u8; 8192];
    let t0 = Instant::now();
    while !raw.contains("m-2</body>") && t0.elapsed() < Duration::from_secs(2) {
        if let Ok(Ok(n)) = timeout(Duration::from_millis(100), a.read(&mut tmp)).await {
            raw.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
    }
    send_all(&mut a, "<a xmlns='urn:xmpp:sm:3' h='2'/>").await?;

    let t = Instant::now();
    let mut later = String::new();
    let mut dead = None;
    while t.elapsed() < Duration::from_secs(5) {
        let _ = send_all(&mut a, "<r xmlns='urn:xmpp:sm:3'/>").await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        while let Ok(x) = tokio::time::timeout_at(deadline, a.read(&mut tmp)).await {
            match x {
                Ok(n) if n > 0 => {
                    let chunk = String::from_utf8_lossy(&tmp[..n]);
                    later.push_str(&chunk);
                    if chunk.contains("<r ") {
                        // Answer every server <r/> promptly.
                        let _ = send_all(&mut a, "<a xmlns='urn:xmpp:sm:3' h='3'/>").await;
                    }
                }
                _ => {
                    dead = Some(t.elapsed());
                    break;
                }
            }
        }
        if dead.is_some() {
            break;
        }
    }
    assert!(
        dead.is_none(),
        "q3: client answering every <r/> and sending <r/> every 200ms disconnected at {dead:?} (later_reqs={})",
        later.matches("<r ").count()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn q4_big_backlog_login() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let pad = "x".repeat(60_000);
    let total = 700_usize;
    for i in 0..total {
        srv.store
            .enqueue_offline(
                &al,
                &bo,
                format!(
                    "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
                ),
                1,
            )
            .await
            .must()?;
    }

    let (a, _) = probe_login(&srv, "alice", "phone", true).await?;
    let mut c = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut got = BTreeSet::new();
    send_all(&mut c.s, "<presence/>").await?;
    let started = Instant::now();
    let mut alive = true;
    while started.elapsed() < Duration::from_secs(12) && got.len() < total {
        alive = c.read(Duration::from_millis(50), &mut got).await;
        if !alive {
            break;
        }
        if c.on {
            let h = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
    }
    if alive && c.on {
        let h = c.h;
        let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
    }
    for _ in 0..50 {
        if probe_db(&srv).await?.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let left_in_db = probe_db(&srv).await?.len();
    assert!(
        alive,
        "q4: SM login disconnected while draining 700x60KB backlog (got={}/{total}, left_in_db={left_in_db})",
        got.len()
    );
    assert_eq!(
        got.len(),
        total,
        "q4: expected all {total} backlog messages delivered (left_in_db={left_in_db})"
    );
    assert_eq!(
        left_in_db, 0,
        "q4: offline DB must be empty after acking all {total} backlog messages"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn w3_expired_during_resume_no_unavailable() -> Result<(), String> {
    let mut handles = Vec::new();
    for k in 0..6_u64 {
        handles.push(tokio::spawn(async move {
            let srv = setup_sm_server(
                SmLimits {
                    ttl: Duration::from_secs(3),
                    ..SmLimits::default()
                },
                false,
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(k * 150)).await;
            let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
            send_all(&mut b, "<presence/>").await?;
            let (mut p, _) = probe_login(&srv, "alice", "phone", true).await?;
            send_all(&mut p, "<presence/>").await?;
            let (mut t, tid) = probe_login(&srv, "alice", "tablet", true).await?;
            send_all(&mut t, "<presence/>").await?;
            let tr = probe_collect(&mut t, Duration::from_millis(300), None).await;
            let h = u32::try_from(tr.matches("<presence").count() + tr.matches("<iq").count())
                .unwrap_or(0);
            drop(p);
            probe_wait_hib(&srv, 1).await;
            let t0 = Instant::now();
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(t);
            probe_wait_hib(&srv, 2).await;
            tokio::time::sleep(Duration::from_millis(3015).saturating_sub(t0.elapsed())).await;
            let mut n = probe_resume(&srv, &tid, h.min(1)).await?;
            let nr = probe_collect(&mut n, Duration::from_millis(300), None).await;
            let r = probe_collect(&mut b, Duration::from_secs(2), None).await;
            let saw_phone_unavailable = r.split("<presence").any(|x| {
                x.split('>').next().unwrap_or("").contains(ALICE_PHONE) && x.contains("unavailable")
            });
            Ok::<_, String>((nr.contains("<resumed"), saw_phone_unavailable))
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.must()??);
    }
    assert!(
        results.iter().all(|(_, unavail)| *unavail),
        "w3: Bob must see phone unavailable on every run when phone expires during tablet resume: {results:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 3: WebSocket XEP-0198 parity + cross-transport TCP <-> WS tests
// ---------------------------------------------------------------------------

async fn ws_write_masked(stream: &mut TcpStream, text: &str) -> Result<(), String> {
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    let payload = text.as_bytes();
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x81);
    if payload.len() <= 125 {
        out.push(0x80 | u8::try_from(payload.len()).must()?);
    } else if payload.len() <= usize::from(u16::MAX) {
        out.push(0x80 | 126);
        out.extend_from_slice(&u16::try_from(payload.len()).must()?.to_be_bytes());
    } else {
        return Err("ws test frame too large".to_string());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    stream.write_all(&out).await.must()?;
    stream.flush().await.must()?;
    Ok(())
}

/// Cancel-safe RFC 6455 test frame reader owning an internal byte buffer so
/// `timeout_at` only ever cancels a single `TcpStream::read`, never losing
/// partial frame bytes (Round 7 Fix 1).
#[derive(Default)]
struct WsFrameReader {
    buf: Vec<u8>,
    frag_in_progress: bool,
    frag_buf: Vec<u8>,
}

enum WsReadOutcome {
    Frame(String),
    Closed,
    Timeout,
}

impl WsFrameReader {
    fn try_parse_one(&mut self) -> Result<Option<WsReadOutcome>, String> {
        loop {
            if self.buf.len() < 2 {
                return Ok(None);
            }
            let fin = (self.buf[0] & 0x80) != 0;
            let opcode = self.buf[0] & 0x0F;
            let masked = (self.buf[1] & 0x80) != 0;
            let len_code = self.buf[1] & 0x7F;
            let (hdr_len, payload_len) = match len_code {
                0..=125 => (2_usize, usize::from(len_code)),
                126 => {
                    if self.buf.len() < 4 {
                        return Ok(None);
                    }
                    let len = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                    (4, usize::from(len))
                }
                127 => {
                    if self.buf.len() < 10 {
                        return Ok(None);
                    }
                    let mut ext = [0_u8; 8];
                    ext.copy_from_slice(&self.buf[2..10]);
                    let len = usize::try_from(u64::from_be_bytes(ext))
                        .map_err(|_| "ws frame too large".to_string())?;
                    (10, len)
                }
                _ => return Err("invalid ws length".to_string()),
            };
            let mask_len = if masked { 4 } else { 0 };
            let total = hdr_len
                .checked_add(mask_len)
                .and_then(|n| n.checked_add(payload_len))
                .ok_or_else(|| "ws frame length overflow".to_string())?;
            if self.buf.len() < total {
                return Ok(None);
            }
            let mut data = self.buf[hdr_len + mask_len..total].to_vec();
            if masked {
                let mask = &self.buf[hdr_len..hdr_len + 4];
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            self.buf.drain(..total);
            match opcode {
                0x08 => return Ok(Some(WsReadOutcome::Closed)),
                0x09 | 0x0A => continue,
                0x01 => {
                    if fin {
                        let text =
                            String::from_utf8(data).map_err(|_| "non-utf8 ws frame".to_string())?;
                        return Ok(Some(WsReadOutcome::Frame(text)));
                    }
                    self.frag_in_progress = true;
                    self.frag_buf = data;
                }
                0x00 => {
                    if !self.frag_in_progress {
                        return Err("unexpected continuation frame".to_string());
                    }
                    self.frag_buf.extend_from_slice(&data);
                    if fin {
                        self.frag_in_progress = false;
                        let completed = std::mem::take(&mut self.frag_buf);
                        let text = String::from_utf8(completed)
                            .map_err(|_| "non-utf8 ws frame".to_string())?;
                        return Ok(Some(WsReadOutcome::Frame(text)));
                    }
                }
                _ => return Err(format!("unsupported ws opcode {opcode:#x}")),
            }
        }
    }

    async fn read_text_until(
        &mut self,
        stream: &mut TcpStream,
        deadline: tokio::time::Instant,
    ) -> Result<WsReadOutcome, String> {
        let mut tmp = [0_u8; 4096];
        loop {
            if let Some(outcome) = self.try_parse_one()? {
                return Ok(outcome);
            }
            match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
                Err(_) => return Ok(WsReadOutcome::Timeout),
                Ok(Ok(0)) => return Ok(WsReadOutcome::Closed),
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
                Ok(Err(err)) => return Err(err.to_string()),
            }
        }
    }
}

async fn ws_read_until_timeout(stream: &mut TcpStream, dur: Duration) -> Result<String, String> {
    let mut all = String::new();
    let mut reader = WsFrameReader::default();
    let deadline = tokio::time::Instant::now() + dur;
    while tokio::time::Instant::now() < deadline {
        match reader.read_text_until(stream, deadline).await? {
            WsReadOutcome::Frame(frame) => all.push_str(&frame),
            WsReadOutcome::Closed | WsReadOutcome::Timeout => break,
        }
    }
    Ok(all)
}

async fn ws_spawn_listener(ctx: Arc<HandlerContext>) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let c = Arc::clone(&ctx);
            tokio::spawn(async move {
                stanzad::ws::handle_ws_connection(tcp, "/xmpp-websocket", c).await;
            });
        }
    });
    Ok(addr)
}

async fn ws_connect_and_auth(
    addr: SocketAddr,
    user: &str,
    pass: &str,
) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(addr).await.must()?;
    let req = "GET /xmpp-websocket HTTP/1.1\r\n\
               Host: example.com\r\n\
               Upgrade: websocket\r\n\
               Connection: Upgrade\r\n\
               Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Protocol: xmpp\r\n\
               Sec-WebSocket-Version: 13\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    s.flush().await.must()?;
    let mut resp = vec![0_u8; 512];
    let n = s.read(&mut resp).await.must()?;
    let resp_str = std::str::from_utf8(&resp[..n]).must()?;
    assert!(resp_str.contains("101 Switching Protocols"));

    ws_write_masked(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _open = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _feat = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;

    let cfb = format!("n={user},r=wsNonce_{user}");
    let cf_b64 = BASE64.encode(format!("n,,{cfb}"));
    ws_write_masked(
        &mut s,
        &format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{cf_b64}</auth>"
        ),
    )
    .await?;
    let ch = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let start = ch.find('>').must()? + 1;
    let end = ch.find("</challenge>").must()?;
    let sf_bytes = BASE64.decode(&ch[start..end]).must()?;
    let sf = std::str::from_utf8(&sf_bytes).must()?;
    let cf = scram_client_final(pass.as_bytes(), &cfb, sf)?;
    ws_write_masked(
        &mut s,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(cf)
        ),
    )
    .await?;
    let succ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    assert!(succ.contains("<success"), "expected <success>, got {succ}");

    ws_write_masked(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _open2 = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _feat2 = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    Ok(s)
}

async fn ws_bind_and_enable_sm(
    s: &mut TcpStream,
    resource: &str,
    resume: bool,
) -> Result<String, String> {
    ws_write_masked(
        s,
        &format!(
            "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>{resource}</resource></bind></iq>"
        ),
    )
    .await?;
    let bound = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    assert!(bound.contains("<jid>"), "expected bind <jid>, got {bound}");

    let enable = if resume {
        "<enable xmlns='urn:xmpp:sm:3' resume='true'/>"
    } else {
        "<enable xmlns='urn:xmpp:sm:3'/>"
    };
    ws_write_masked(s, enable).await?;
    let enabled = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    assert!(
        enabled.contains("<enabled"),
        "expected <enabled>, got {enabled}"
    );
    Ok(extract_attr(&enabled, "id").unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_sm_clean_close_does_not_hibernate_and_broadcasts_unavailable() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let ws_addr = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;

    let (mut bob, _) = probe_login(&srv, "bob", "desk", false).await?;
    send_all(&mut bob, "<presence/>").await?;

    let mut ws1 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    let sm_id = ws_bind_and_enable_sm(&mut ws1, "phone", true).await?;
    ws_write_masked(&mut ws1, "<presence/>").await?;
    let mut bob_buf = String::new();
    read_until_contains(&mut bob, &mut bob_buf, "alice@example.com/phone").await?;

    probe_send_msgs(&mut bob, ALICE_PHONE, 0..1, 100).await?;
    let got = ws_read_until_timeout(&mut ws1, Duration::from_millis(300)).await?;
    assert!(got.contains("m-0"));

    // Clean RFC 7395 <close/> must NOT hibernate and must broadcast unavailable + persist.
    ws_write_masked(
        &mut ws1,
        "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>",
    )
    .await?;
    read_until_contains(&mut bob, &mut bob_buf, "type=\"unavailable\"").await?;
    assert_eq!(srv.sm_registry.hibernated_count(), 0);
    let rows = srv.store.list_offline(&alice_bare).await.must()?;
    assert!(rows.iter().any(|m| m.stanza_xml.contains("m-0")));

    // Resume after clean close must fail with item-not-found.
    let mut ws2 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut ws2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='0'/>"),
    )
    .await?;
    let r2 = ws_read_until_timeout(&mut ws2, Duration::from_millis(500)).await?;
    assert!(
        r2.contains("item-not-found"),
        "expected item-not-found, got {r2}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_sm_abrupt_disconnect_hibernates_and_resumes() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let ws_addr = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut bob, _) = probe_login(&srv, "bob", "desk", false).await?;

    let mut ws1 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    let sm_id = ws_bind_and_enable_sm(&mut ws1, "phone", true).await?;
    probe_send_msgs(&mut bob, ALICE_PHONE, 0..2, 100).await?;
    let got1 = ws_read_until_timeout(&mut ws1, Duration::from_millis(300)).await?;
    assert!(got1.contains("m-1"));

    // Abrupt drop (no <close/>) must hibernate.
    drop(ws1);
    probe_wait_hib(&srv, 1).await;
    assert_eq!(srv.sm_registry.hibernated_count(), 1);

    let mut ws2 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut ws2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id}' h='1'/>"),
    )
    .await?;
    let got2 = ws_read_until_timeout(&mut ws2, Duration::from_millis(600)).await?;
    assert!(got2.contains("<resumed"), "expected <resumed/>, got {got2}");
    assert!(!got2.contains("<body>m-0</body>"));
    assert!(got2.contains("<body>m-1</body>"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_sm_cross_transport_tcp_to_ws_resume_and_takeover() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let ws_addr = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut bob, _) = probe_login(&srv, "bob", "desk", false).await?;

    // Part 1: TCP -> WS resume after abrupt TCP drop.
    let (mut tcp1, sm_id1) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut bob, ALICE_PHONE, 0..2, 100).await?;
    let _ = probe_collect(&mut tcp1, Duration::from_millis(300), None).await;
    drop(tcp1);
    probe_wait_hib(&srv, 1).await;

    let mut ws1 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut ws1,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id1}' h='0'/>"),
    )
    .await?;
    let got_ws = ws_read_until_timeout(&mut ws1, Duration::from_millis(600)).await?;
    assert!(got_ws.contains("<resumed"));
    assert!(got_ws.contains("m-0") && got_ws.contains("m-1"));
    ws_write_masked(
        &mut ws1,
        "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>",
    )
    .await?;
    drop(ws1);

    // Part 2: TCP -> WS LIVE takeover while TCP socket is still open.
    let (mut tcp2, sm_id2) = probe_login(&srv, "alice", "phone", true).await?;
    probe_send_msgs(&mut bob, ALICE_PHONE, 2..4, 100).await?;
    let _ = probe_collect(&mut tcp2, Duration::from_millis(300), None).await;

    let mut ws2 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut ws2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id2}' h='0'/>"),
    )
    .await?;
    let got_ws2 = ws_read_until_timeout(&mut ws2, Duration::from_millis(600)).await?;
    assert!(got_ws2.contains("<resumed"));
    assert!(got_ws2.contains("m-2") && got_ws2.contains("m-3"));
    drop(tcp2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_sm_cross_transport_ws_to_tcp_resume_and_takeover() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let ws_addr = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut bob, _) = probe_login(&srv, "bob", "desk", false).await?;

    // Part 1: WS -> TCP resume after abrupt WS drop.
    let mut ws1 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    let sm_id1 = ws_bind_and_enable_sm(&mut ws1, "phone", true).await?;
    probe_send_msgs(&mut bob, ALICE_PHONE, 0..2, 100).await?;
    let _ = ws_read_until_timeout(&mut ws1, Duration::from_millis(300)).await?;
    drop(ws1);
    probe_wait_hib(&srv, 1).await;

    let mut tcp1 = probe_resume(&srv, &sm_id1, 0).await?;
    let got_tcp1 = probe_collect(&mut tcp1, Duration::from_millis(600), Some(0)).await;
    assert!(got_tcp1.contains("<resumed"));
    assert!(got_tcp1.contains("m-0") && got_tcp1.contains("m-1"));
    send_all(&mut tcp1, "</stream:stream>").await?;
    drop(tcp1);

    // Part 2: WS -> TCP LIVE takeover while WS socket is still open.
    let mut ws2 = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    let sm_id2 = ws_bind_and_enable_sm(&mut ws2, "phone", true).await?;
    probe_send_msgs(&mut bob, ALICE_PHONE, 2..4, 100).await?;
    let _ = ws_read_until_timeout(&mut ws2, Duration::from_millis(300)).await?;

    let mut tcp2 = probe_resume(&srv, &sm_id2, 0).await?;
    let got_tcp2 = probe_collect(&mut tcp2, Duration::from_millis(600), Some(0)).await;
    assert!(got_tcp2.contains("<resumed"));
    assert!(got_tcp2.contains("m-2") && got_tcp2.contains("m-3"));
    drop(ws2);
    Ok(())
}

// ---------------------------------------------------------------------------
// Round 5 strict regression tests (r1, r2, r3, r5, r6, r6b, r7, r9, r10, r11)
// ---------------------------------------------------------------------------

async fn r5_seed_offline(srv: &SmServer, n: usize, sz: usize) -> Result<(), String> {
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let pad = "x".repeat(sz);
    for i in 0..n {
        let ts = 1_600_000_000_000_i64 + i64::try_from(i).must()?;
        srv.store
            .enqueue_offline(
                &al,
                &bo,
                format!(
                    "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
                ),
                ts,
            )
            .await
            .must()?;
    }
    Ok(())
}

fn r5_order_breaks(o: &[usize]) -> Vec<(usize, usize)> {
    let mut seen = BTreeSet::new();
    let f: Vec<usize> = o.iter().copied().filter(|i| seen.insert(*i)).collect();
    f.windows(2)
        .filter(|w| w[1] < w[0])
        .map(|w| (w[0], w[1]))
        .collect()
}

async fn r5_ws_frames(s: &mut TcpStream, ms: u64) -> (Vec<String>, &'static str) {
    let mut v = Vec::new();
    let mut reader = WsFrameReader::default();
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        match reader.read_text_until(s, end).await {
            Ok(WsReadOutcome::Frame(f)) => v.push(f),
            Ok(WsReadOutcome::Closed) => return (v, "closed"),
            Ok(WsReadOutcome::Timeout) => return (v, "open"),
            Err(_) => return (v, "error"),
        }
    }
}

fn r5_xml_well_formed(x: &str) -> Result<(), String> {
    let mut r = stanzad::xml::XmlReader::new();
    r.feed(x.as_bytes(), true)
        .map(|_| ())
        .map_err(|e| format!("INVALID({e}): {x}"))
}

fn r5_rss_mb() -> Result<usize, String> {
    let o = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .must()?;
    let kb = String::from_utf8_lossy(&o.stdout)
        .trim()
        .parse::<usize>()
        .must()?;
    Ok(kb / 1024)
}

#[tokio::test(flavor = "multi_thread")]
async fn r1_live_during_backlog() -> Result<(), String> {
    let srv = setup_sm_server(probe_lim(8), false).await?;
    r5_seed_offline(&srv, 100, 0).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, _) = probe_login(&srv, "alice", "phone", true).await?;
    let mut c = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut g = BTreeSet::new();
    send_all(&mut c.s, "<presence/>").await?;
    let t = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        probe_send_msgs(&mut b, ALICE_PHONE, 100..120, 5000).await?;
        Ok::<_, String>(b)
    });
    let st = Instant::now();
    while st.elapsed() < Duration::from_secs(8) && g.len() < 120 {
        if !c.read(Duration::from_millis(40), &mut g).await {
            break;
        }
        if c.on {
            let h = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
    }
    let _b = t.await.must()??;
    let o = probe_ids(&c.raw);
    let br = r5_order_breaks(&o);
    assert_eq!(
        g.len(),
        120,
        "r1: expected 120 messages (100 offline + 20 live), got {} (order_breaks={br:?})",
        g.len()
    );
    assert!(
        br.is_empty(),
        "r1: live messages intermixed with offline backlog: order_breaks={br:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r2_zombie_after_partial_ack() -> Result<(), String> {
    let mut failures = Vec::new();
    for partial in [false, true] {
        let srv = setup_sm_server(
            SmLimits {
                max_unacked_bytes: 30_000,
                ack_idle: Duration::from_millis(500),
                ack_timeout: Duration::from_secs(2),
                ..SmLimits::default()
            },
            false,
        )
        .await?;
        let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
        let (mut a, _) = probe_login(&srv, "alice", "phone", true).await?;
        let pad = "x".repeat(20_000);
        send_all(
            &mut b,
            &format!(
                "<message to='{ALICE_PHONE}' type='chat'><body>m-0</body></message>\
                 <message to='{ALICE_PHONE}' type='chat'><body>m-1</body><p>{pad}</p></message>\
                 <message to='{ALICE_PHONE}' type='chat'><body>m-2</body><p>{pad}</p></message>"
            ),
        )
        .await?;
        let mut raw = probe_collect(&mut a, Duration::from_millis(400), None).await;
        if partial {
            send_all(&mut a, "<a xmlns='urn:xmpp:sm:3' h='1'/>").await?;
        }
        let t = Instant::now();
        let mut dead = None;
        let mut tmp = vec![0_u8; 65_536];
        while t.elapsed() < Duration::from_secs(9) {
            match timeout(Duration::from_millis(200), a.read(&mut tmp)).await {
                Err(_) => {}
                Ok(Ok(n)) if n > 0 => raw.push_str(&String::from_utf8_lossy(&tmp[..n])),
                Ok(_) => {
                    dead = Some(t.elapsed());
                    break;
                }
            }
        }
        let active_with_bob = srv.ctx.router.active_sessions();
        let reqs = raw.matches("<r ").count();
        let got = probe_ids(&raw);
        let _ = send_all(&mut b, "</stream:stream>").await;
        drop(b);
        drop(a);
        for _ in 0..50 {
            if srv.ctx.router.active_sessions() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let active_all_closed = srv.ctx.router.active_sessions();
        if dead.is_none()
            || dead.is_some_and(|d| d > Duration::from_secs(5))
            || active_with_bob != 1
            || active_all_closed != 0
        {
            failures.push(format!(
                "partial={partial}: dead={dead:?} (want <=5s) reqs={reqs} active_with_bob={active_with_bob} active_all_closed={active_all_closed} got={got:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "r2: zombie connection not closed promptly after ack_timeout=2s: {failures:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r3_pipelined_enable_presence() -> Result<(), String> {
    let mut before = 0_usize;
    let mut left = 0_usize;
    let mut not_all = 0_usize;
    for _ in 0..40 {
        let srv = setup_sm_server(SmLimits::default(), false).await?;
        r5_seed_offline(&srv, 5, 0).await?;
        let (mut s, _) = connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
        send_all(
            &mut s,
            "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
        )
        .await?;
        let mut b = String::new();
        read_until_contains(&mut s, &mut b, "</iq>").await?;
        send_all(
            &mut s,
            "<enable xmlns='urn:xmpp:sm:3' resume='true'/><presence/>",
        )
        .await?;
        let mut c = ProbeClient {
            s,
            raw: String::new(),
            pos: 0,
            h: 0,
            on: false,
        };
        let mut g = BTreeSet::new();
        c.read(Duration::from_millis(120), &mut g).await;
        if c.on {
            let h = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        let e = c.raw.find("<enabled").unwrap_or(usize::MAX);
        let m = c.raw.find("<message").unwrap_or(usize::MAX);
        if m < e {
            before += 1;
        }
        if !probe_db(&srv).await?.is_empty() {
            left += 1;
        }
        if g.len() != 5 {
            not_all += 1;
        }
    }
    assert!(
        before == 0 && left == 0 && not_all == 0,
        "r3: pipelined <enable/><presence/> x40: before_enabled={before} left_in_db={left} not_all_received={not_all} (want 0,0,0)"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r5_takeover_mid_backlog() -> Result<(), String> {
    let srv = setup_sm_server(probe_lim(8), false).await?;
    r5_seed_offline(&srv, 60, 0).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let mut c = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut g = BTreeSet::new();
    send_all(&mut c.s, "<presence/>").await?;
    c.read(Duration::from_millis(500), &mut g).await;
    let h = c.h;
    let o1 = probe_ids(&c.raw);
    let delay1 = c.raw.matches("<delay").count();
    let _old = c;

    let s = probe_resume(&srv, &id, h).await?;
    let mut c = ProbeClient {
        s,
        raw: String::new(),
        pos: 0,
        h,
        on: false,
    };
    for _ in 0..60 {
        if !c.read(Duration::from_millis(40), &mut g).await {
            break;
        }
        if c.on {
            let h = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
    }
    let o2 = probe_ids(&c.raw);
    let delay2 = c.raw.matches("<delay").count();
    let mut o = o1.clone();
    o.extend(&o2);
    let br = r5_order_breaks(&o);
    let db_left = probe_db(&srv).await?.len();
    assert!(c.on, "r5: takeover did not resume session");
    assert_eq!(g.len(), 60, "r5: expected 60 messages, got {}", g.len());
    assert!(br.is_empty(), "r5: order breaks after takeover: {br:?}");
    assert_eq!(
        delay1,
        o1.len(),
        "r5: missing <delay> before takeover: {delay1}/{}",
        o1.len()
    );
    assert_eq!(
        delay2,
        o2.len(),
        "r5: missing <delay> after takeover: {delay2}/{}",
        o2.len()
    );
    assert_eq!(db_left, 0, "r5: expected 0 left in db, got {db_left}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r6_ws_ping() -> Result<(), String> {
    let mut failures = Vec::new();
    for (name, op, pl, want) in [
        ("ping", 0x89_u8, &b"hi"[..], "opcode 0xa"),
        ("empty ping", 0x89_u8, &b""[..], "opcode 0xa"),
        ("pong", 0x8A_u8, &b""[..], "nothing"),
    ] {
        let srv = setup_sm_server(SmLimits::default(), false).await?;
        let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
        let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
        let _ = ws_bind_and_enable_sm(&mut s, "phone", true).await?;
        let mask = [1_u8, 2, 3, 4];
        let mut f = vec![op, 0x80 | u8::try_from(pl.len()).must()?, 1, 2, 3, 4];
        for (i, b) in pl.iter().enumerate() {
            f.push(b ^ mask[i % 4]);
        }
        s.write_all(&f).await.must()?;
        let mut h = [0_u8; 2];
        let first = timeout(Duration::from_secs(1), s.read_exact(&mut h)).await;
        let what = match first {
            Err(_) => "nothing".to_string(),
            Ok(Err(_)) => "EOF".to_string(),
            Ok(Ok(_)) => format!("opcode {:#x}", h[0] & 15),
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        if what != want {
            failures.push(format!("{name}: got {what}, want {want}"));
        }
    }
    assert!(
        failures.is_empty(),
        "r6: WebSocket ping/pong handling failed: {failures:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r6b_ws_fragment() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut s, "phone", true).await?;
    let x = b"<iq type='get' id='q1'><query xmlns='jabber:iq:roster'/></iq>";
    let mut f = vec![0x01_u8, 0x80 | 20, 0, 0, 0, 0];
    f.extend_from_slice(&x[..20]);
    let rem = u8::try_from(x.len() - 20).must()?;
    f.extend_from_slice(&[0x80, 0x80 | rem, 0, 0, 0, 0]);
    f.extend_from_slice(&x[20..]);
    s.write_all(&f).await.must()?;
    let (v, st) = r5_ws_frames(&mut s, 700).await;
    assert_eq!(
        st, "open",
        "r6b: socket closed on fragmented frame (replies={v:?})"
    );
    assert!(
        v.iter()
            .any(|fr| fr.contains("q1") && fr.contains("result")),
        "r6b: missing roster IQ reply for fragmented frame: {v:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_errors() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let mut failures = Vec::new();

    // 1. resume h too high
    let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let id = ws_bind_and_enable_sm(&mut s, "phone", true).await?;
    let mut n = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut n,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='99'/>"),
    )
    .await?;
    let (v, st) = r5_ws_frames(&mut n, 700).await;
    if v.is_empty() {
        failures.push(format!("resume h too high: no frames (end={st})"));
    }
    for f in &v {
        if let Err(e) = r5_xml_well_formed(f) {
            failures.push(format!("resume h too high: {e}"));
        }
    }
    if !v.iter().any(|f| f.contains("urn:xmpp:sm:3")) {
        failures.push(format!("resume h too high: missing urn:xmpp:sm:3 in {v:?}"));
    }

    // 2. ack h too high
    let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut s, "p2", true).await?;
    ws_write_masked(&mut s, "<a xmlns='urn:xmpp:sm:3' h='99'/>").await?;
    let (v, st) = r5_ws_frames(&mut s, 700).await;
    if v.is_empty() {
        failures.push(format!("ack h too high: no frames (end={st})"));
    }
    for f in &v {
        if let Err(e) = r5_xml_well_formed(f) {
            failures.push(format!("ack h too high: {e}"));
        }
    }

    // 3. malformed XML
    let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut s, "p3", true).await?;
    ws_write_masked(&mut s, "<message><oops></message>").await?;
    let (v, _) = r5_ws_frames(&mut s, 700).await;
    if v.is_empty() {
        failures.push("malformed: no error frames".to_string());
    }
    for f in &v {
        if let Err(e) = r5_xml_well_formed(f) {
            failures.push(format!("malformed: {e}"));
        }
    }

    // 4. normal message frame must carry jabber:client xmlns
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut s, "phone", true).await?;
    probe_send_msgs(&mut b, ALICE_PHONE, 0..1, 0).await?;
    let (v, _) = r5_ws_frames(&mut s, 400).await;
    let msg_frames: Vec<&String> = v
        .iter()
        .filter(|f| f.contains("<body>m-0</body>"))
        .collect();
    if msg_frames.is_empty() {
        failures.push(format!("normal message: not received in {v:?}"));
    }
    for f in msg_frames {
        if let Err(e) = r5_xml_well_formed(f) {
            failures.push(format!("normal message: {e}"));
        }
        if !f.contains("xmlns=\"jabber:client\"") && !f.contains("xmlns='jabber:client'") {
            failures.push(format!("normal message: missing jabber:client xmlns: {f}"));
        }
    }

    assert!(
        failures.is_empty(),
        "r7: WebSocket XML frame violations: {failures:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r9_backlog_memory() -> Result<(), String> {
    let max_global = 8_usize << 20;
    let srv = setup_sm_server(
        SmLimits {
            max_unacked_bytes: 1 << 20,
            max_global_bytes: max_global,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    r5_seed_offline(&srv, 700, 60_000).await?;
    let r0 = r5_rss_mb()?;
    let mut keep = Vec::new();
    let mut samples = Vec::new();
    for i in 0..20 {
        let (mut a, _) = probe_login(&srv, "alice", &format!("r{i}"), true).await?;
        send_all(&mut a, "<presence/>").await?;
        keep.push(a);
        if i % 5 == 4 {
            tokio::time::sleep(Duration::from_millis(700)).await;
            samples.push((i + 1, r5_rss_mb()?, srv.sm_registry.total_bytes() >> 20));
        }
    }
    let accounted = srv.sm_registry.total_bytes();
    let rss_end = r5_rss_mb()?;
    let rss_growth_mb = rss_end.saturating_sub(r0);
    // Accounted bytes must stay bounded by max_global_bytes (with small slack for in-flight frame),
    // and RSS growth must stay bounded (not 20x42MB = 840MB!).
    assert!(
        accounted <= max_global + (2 << 20),
        "r9: accounted bytes {}MB exceeded cap {}MB (rss_before={r0}MB, samples={samples:?})",
        accounted >> 20,
        max_global >> 20
    );
    assert!(
        rss_growth_mb <= 150,
        "r9: RSS grew by {rss_growth_mb}MB (before={r0}MB, after={rss_end}MB, samples={samples:?})"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r10_resume_right_after_drop() -> Result<(), String> {
    let mut failures = Vec::new();
    for wait_us in [0_u64, 200, 1000, 5000, 50_000] {
        let mut hs = Vec::new();
        for _ in 0..4 {
            hs.push(tokio::spawn(async move {
                let srv = setup_sm_server(SmLimits::default(), false).await?;
                let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
                let mut bad = 0_usize;
                let mut why = String::new();
                for k in 0..50 {
                    let r = format!("r{k}");
                    let (a, id) = probe_login(&srv, "alice", &r, true).await?;
                    probe_send_msgs(&mut b, &format!("alice@example.com/{r}"), 0..3, 0).await?;
                    let (mut n, _) =
                        connect_and_auth(srv.addr, &srv.client_cfg, "alice", "alice-pass").await?;
                    drop(a);
                    if wait_us > 0 {
                        tokio::time::sleep(Duration::from_micros(wait_us)).await;
                    }
                    send_all(
                        &mut n,
                        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
                    )
                    .await?;
                    let mut s = String::new();
                    let _ = timeout(Duration::from_secs(3), async {
                        let mut t = [0_u8; 4096];
                        while !s.contains("<resumed") && !s.contains("<failed") {
                            match n.read(&mut t).await {
                                Ok(x) if x > 0 => s.push_str(&String::from_utf8_lossy(&t[..x])),
                                _ => break,
                            }
                        }
                    })
                    .await;
                    if !s.contains("<resumed") {
                        bad += 1;
                        why = s.chars().take(90).collect();
                    }
                }
                Ok::<_, String>((bad, why))
            }));
        }
        let mut total_bad = 0_usize;
        let mut last_why = String::new();
        for h in hs {
            let (x, y) = h.await.must()??;
            total_bad += x;
            if x > 0 {
                last_why = y;
            }
        }
        if total_bad > 0 {
            failures.push(format!(
                "wait_us={wait_us}: refused={total_bad}/200 ({last_why})"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "r10: resume refused right after old socket drop: {failures:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r11_bytes_all_closed() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    for k in 0..5 {
        let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;
        send_all(&mut a, "<presence/>").await?;
        probe_send_msgs(&mut b, ALICE_PHONE, 0..20, 0).await?;
        if k % 2 == 0 {
            let mut n = probe_resume(&srv, &id, 0).await?;
            let _ = probe_collect(&mut n, Duration::from_millis(400), None).await;
            send_all(&mut n, "</stream:stream>").await?;
            let _ = probe_collect(&mut n, Duration::from_millis(300), None).await;
        } else {
            send_all(&mut a, "</stream:stream>").await?;
            let _ = probe_collect(&mut a, Duration::from_millis(300), None).await;
        }
    }
    let with_bob = srv.sm_registry.total_bytes();
    send_all(&mut b, "</stream:stream>").await?;
    let _ = probe_collect(&mut b, Duration::from_millis(400), None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let total_bytes = srv.sm_registry.total_bytes();
    let active = srv.ctx.router.active_sessions();
    assert!(
        total_bytes == 0 && active == 0,
        "r11: bytes/sessions leaked after all closed: with_bob={with_bob}, all_closed={total_bytes}, active={active}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Round 5: WebSocket stress tests (ws_s1, ws_s2) + per-frame XML/NS validation
// ---------------------------------------------------------------------------

fn r5_ws_validate_frame(frame: &str) -> Result<(), String> {
    r5_xml_well_formed(frame)?;
    let trimmed = frame.trim_start();
    let tag: String = trimmed
        .strip_prefix('<')
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == ':' || *c == '-')
        .collect();
    let has_ns = |ns: &str| {
        frame.contains(&format!("xmlns=\"{ns}\"")) || frame.contains(&format!("xmlns='{ns}'"))
    };
    match tag.as_str() {
        "message" | "presence" | "iq" => {
            if !has_ns("jabber:client") {
                return Err(format!(
                    "WS <{tag}> frame missing jabber:client xmlns: {frame}"
                ));
            }
        }
        "enabled" | "resumed" | "failed" | "r" | "a" => {
            if !has_ns("urn:xmpp:sm:3") {
                return Err(format!(
                    "WS <{tag}> frame missing urn:xmpp:sm:3 xmlns: {frame}"
                ));
            }
        }
        "open" | "close" => {
            if !has_ns("urn:ietf:params:xml:ns:xmpp-framing") {
                return Err(format!(
                    "WS <{tag}> frame missing xmpp-framing xmlns: {frame}"
                ));
            }
        }
        "stream:error"
            if !frame.contains("xmlns:stream=\"http://etherx.jabber.org/streams\"")
                && !frame.contains("xmlns:stream='http://etherx.jabber.org/streams'") =>
        {
            return Err(format!(
                "WS <stream:error> frame missing xmlns:stream: {frame}"
            ));
        }
        _ => {}
    }
    Ok(())
}

struct WsProbeClient {
    s: TcpStream,
    reader: WsFrameReader,
    raw: String,
    h: u32,
    on: bool,
    frame_errors: Vec<String>,
}

impl WsProbeClient {
    fn handle_frame(
        &mut self,
        frame: &str,
        got: &mut BTreeSet<usize>,
        order: &mut Vec<usize>,
        seen: &mut BTreeSet<usize>,
    ) {
        if let Err(e) = r5_ws_validate_frame(frame) {
            self.frame_errors.push(e);
        }
        self.raw.push_str(frame);
        let trimmed = frame.trim_start();
        let name: String = trimmed
            .strip_prefix('<')
            .unwrap_or("")
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == ':' || *c == '-')
            .collect();
        if name == "enabled" || name == "resumed" {
            self.on = true;
        } else if matches!(name.as_str(), "message" | "presence" | "iq") {
            if self.on {
                self.h = self.h.wrapping_add(1);
            }
            for id in probe_ids(frame) {
                got.insert(id);
                if seen.insert(id) {
                    order.push(id);
                }
            }
        }
    }

    async fn read(
        &mut self,
        d: Duration,
        got: &mut BTreeSet<usize>,
        order: &mut Vec<usize>,
        seen: &mut BTreeSet<usize>,
    ) -> bool {
        let end = tokio::time::Instant::now() + d;
        loop {
            match self.reader.read_text_until(&mut self.s, end).await {
                Ok(WsReadOutcome::Timeout) => return true,
                Ok(WsReadOutcome::Frame(frame)) => self.handle_frame(&frame, got, order, seen),
                Ok(WsReadOutcome::Closed) | Err(_) => return false,
            }
        }
    }
}

async fn ws_probe_fresh_session(
    ws_addr: SocketAddr,
    got: &mut BTreeSet<usize>,
    order: &mut Vec<usize>,
    seen: &mut BTreeSet<usize>,
) -> Result<(WsProbeClient, String), String> {
    let s = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
    let mut c = WsProbeClient {
        s,
        reader: WsFrameReader::default(),
        raw: String::new(),
        h: 0,
        on: false,
        frame_errors: Vec::new(),
    };
    let _ = ws_write_masked(
        &mut c.s,
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await;
    for _ in 0..200 {
        if c.raw.contains("<jid>") {
            break;
        }
        if !c.read(Duration::from_millis(30), got, order, seen).await {
            break;
        }
    }
    let _ = ws_write_masked(&mut c.s, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await;
    for _ in 0..200 {
        if c.on {
            break;
        }
        if !c.read(Duration::from_millis(30), got, order, seen).await {
            break;
        }
    }
    let id = c
        .raw
        .find("<enabled")
        .and_then(|p| extract_attr(&c.raw[p..], "id"))
        .unwrap_or_default();
    let _ = ws_write_masked(&mut c.s, "<presence/>").await;
    Ok((c, id))
}

async fn run_ws_storm_seed(
    seed: u64,
    allow_rebind: bool,
    q: usize,
    total: usize,
) -> Result<
    (
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        Vec<String>,
        Vec<String>,
    ),
    String,
> {
    let mut r = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: q,
            request_every: 4.min(u32::try_from(q).unwrap_or(1)),
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let ws_addr = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut got = BTreeSet::new();
    let mut first_order: Vec<usize> = Vec::new();
    let mut seen_order: BTreeSet<usize> = BTreeSet::new();
    let mut frame_errors: Vec<String> = Vec::new();

    let (mut c, mut id) =
        ws_probe_fresh_session(ws_addr, &mut got, &mut first_order, &mut seen_order).await?;
    let gap = 150 + xorshift64(&mut r, 800);
    let sender = tokio::spawn(async move {
        probe_send_msgs(&mut b, ALICE_PHONE, 0..total, gap).await?;
        Ok::<_, String>(b)
    });

    let mut old: Vec<WsProbeClient> = Vec::new();
    let mut failed_resumes = 0_usize;
    while !sender.is_finished() {
        let alive = c
            .read(
                Duration::from_millis(5 + xorshift64(&mut r, 45)),
                &mut got,
                &mut first_order,
                &mut seen_order,
            )
            .await;
        let action = xorshift64(&mut r, if allow_rebind { 8 } else { 7 });
        if alive && action < 4 {
            if c.on {
                let h = c.h;
                let _ =
                    ws_write_masked(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
            }
            continue;
        }
        if action == 7 {
            let (n, new_id) =
                ws_probe_fresh_session(ws_addr, &mut got, &mut first_order, &mut seen_order)
                    .await?;
            id = new_id;
            old.push(std::mem::replace(&mut c, n));
            continue;
        }
        let h_prev = c.h;
        if action == 4 || !alive {
            let s = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
            let prev = std::mem::replace(
                &mut c,
                WsProbeClient {
                    s,
                    reader: WsFrameReader::default(),
                    raw: String::new(),
                    h: h_prev,
                    on: false,
                    frame_errors: Vec::new(),
                },
            );
            frame_errors.extend(prev.frame_errors);
            drop(prev.s);
        } else {
            let s = ws_connect_and_auth(ws_addr, "alice", "alice-pass").await?;
            c.read(
                Duration::from_millis(1),
                &mut got,
                &mut first_order,
                &mut seen_order,
            )
            .await;
            let h_now = c.h;
            old.push(std::mem::replace(
                &mut c,
                WsProbeClient {
                    s,
                    reader: WsFrameReader::default(),
                    raw: String::new(),
                    h: h_now,
                    on: false,
                    frame_errors: Vec::new(),
                },
            ));
        }
        let h_resume = c.h;
        let _ = ws_write_masked(
            &mut c.s,
            &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='{h_resume}'/>"),
        )
        .await;
        for _ in 0..150 {
            if c.on || c.raw.contains("<failed") || c.raw.contains("too-high") {
                break;
            }
            if !c
                .read(
                    Duration::from_millis(20),
                    &mut got,
                    &mut first_order,
                    &mut seen_order,
                )
                .await
            {
                break;
            }
        }
        if !c.on {
            failed_resumes += 1;
            let (n, new_id) =
                ws_probe_fresh_session(ws_addr, &mut got, &mut first_order, &mut seen_order)
                    .await?;
            frame_errors.extend(c.frame_errors);
            c = n;
            id = new_id;
        }
    }

    let mut b = sender.await.must()??;
    let mut quiet = 0_u32;
    let mut last_len = got.len();
    let started = Instant::now();
    while quiet < 6 && started.elapsed() < Duration::from_secs(15) {
        c.read(
            Duration::from_millis(80),
            &mut got,
            &mut first_order,
            &mut seen_order,
        )
        .await;
        if c.on {
            let h = c.h;
            let _ = ws_write_masked(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
        if got.len() == last_len {
            quiet += 1;
        } else {
            quiet = 0;
            last_len = got.len();
        }
    }

    let stuck_in_db_while_online = probe_db(&srv)
        .await?
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .filter(|i| !got.contains(i))
        .count();

    let _ = ws_write_masked(
        &mut c.s,
        "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>",
    )
    .await;
    c.read(
        Duration::from_millis(300),
        &mut got,
        &mut first_order,
        &mut seen_order,
    )
    .await;
    frame_errors.extend(c.frame_errors);
    drop(c.s);
    for prev in old {
        frame_errors.extend(prev.frame_errors);
    }

    // Close sender Bob as well so we can assert total_bytes() == 0 && active_sessions() == 0.
    let _ = send_all(&mut b, "</stream:stream>").await;
    let _ = probe_collect(&mut b, Duration::from_millis(300), None).await;
    drop(b);

    for _ in 0..200 {
        if srv.ctx.router.active_sessions() == 0
            && srv.ctx.router.pending_persists() == 0
            && srv.sm_registry.hibernated_count() == 0
            && srv.sm_registry.total_bytes() == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let dbs: BTreeSet<usize> = probe_db(&srv)
        .await?
        .iter()
        .flat_map(|m| probe_ids(&m.stanza_xml))
        .collect();
    let lost = (0..total)
        .filter(|i| !got.contains(i) && !dbs.contains(i))
        .count();
    let inv_details = describe_order_inversions(&first_order);
    let inversions = inv_details.len();
    let leaked_bytes = srv.sm_registry.total_bytes();
    let leaked_active = srv.ctx.router.active_sessions();
    let _ = failed_resumes;
    Ok((
        lost,
        stuck_in_db_while_online,
        inversions,
        failed_resumes,
        leaked_bytes,
        leaked_active,
        frame_errors,
        inv_details,
    ))
}

async fn run_ws_storm_suite(
    name: &str,
    allow_rebind: bool,
    q: usize,
    base_seed: u64,
    seed_count: u64,
) -> Result<(), String> {
    let workers = 6_u64;
    let per_worker = seed_count / workers;
    let mut handles = Vec::new();
    for k in 0..workers {
        handles.push(tokio::spawn(async move {
            let mut res = Vec::new();
            for i in 0..per_worker {
                let seed = base_seed + k * per_worker + i;
                res.push((seed, run_ws_storm_seed(seed, allow_rebind, q, 250).await?));
            }
            Ok::<_, String>(res)
        }));
    }

    let mut lost_seeds = Vec::new();
    let mut stuck_seeds = Vec::new();
    let mut inv_seeds = Vec::new();
    let mut leak_seeds = Vec::new();
    let mut xml_seeds = Vec::new();
    for h in handles {
        for (
            seed,
            (
                lost,
                stuck,
                inv,
                failed_resumes,
                leaked_bytes,
                leaked_active,
                frame_errors,
                inv_details,
            ),
        ) in h.await.must()??
        {
            if lost > 0 {
                lost_seeds.push((seed, lost));
            }
            if stuck > 0 {
                stuck_seeds.push((seed, stuck));
            }
            if !allow_rebind && failed_resumes == 0 && inv > 0 {
                inv_seeds.push((seed, inv, inv_details));
            }
            if leaked_bytes != 0 || leaked_active != 0 {
                leak_seeds.push((seed, leaked_bytes, leaked_active));
            }
            if !frame_errors.is_empty() {
                xml_seeds.push((seed, frame_errors.into_iter().take(2).collect::<Vec<_>>()));
            }
        }
    }
    assert!(
        lost_seeds.is_empty(),
        "{name}: lost messages on seeds {lost_seeds:?}"
    );
    assert!(
        stuck_seeds.is_empty(),
        "{name}: messages stuck in DB while online on seeds {stuck_seeds:?}"
    );
    assert!(
        inv_seeds.is_empty(),
        "{name}: non-monotonic first-received order inversions on seeds {inv_seeds:?}"
    );
    assert!(
        leak_seeds.is_empty(),
        "{name}: bytes/sessions leaked after ALL closed (including Bob): {leak_seeds:?}"
    );
    assert!(
        xml_seeds.is_empty(),
        "{name}: invalid WS XML/namespace frames: {xml_seeds:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_s1_stress_resume_takeover_q1024_60_seeds() -> Result<(), String> {
    run_ws_storm_suite("ws_s1 resume/takeover q=1024", false, 1024, 3000, 60).await
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_s2_stress_with_rebind_q16_60_seeds() -> Result<(), String> {
    run_ws_storm_suite("ws_s2 with rebind q=16", true, 16, 4000, 60).await
}

// ---------------------------------------------------------------------------
// Round 6 regression tests: u2, u3, u5, WS variants, double takeover, read retry
// ---------------------------------------------------------------------------

async fn r6_seed_off(srv: &SmServer, n: usize, sz: usize) -> Result<(), String> {
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let pad = "x".repeat(sz);
    let mut items = Vec::with_capacity(n);
    for i in 0..n {
        items.push(OfflineEnqueueItem {
            recipient_jid: al.clone(),
            sender_jid: bo.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body><p>{pad}</p></message>"
            ),
            created_at_ms: 1_600_000_000_000 + i64::try_from(i).unwrap_or(0),
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;
    Ok(())
}

fn r6_order_breaks(o: &[usize]) -> Vec<(usize, usize)> {
    let mut seen = BTreeSet::new();
    let f: Vec<usize> = o.iter().copied().filter(|i| seen.insert(*i)).collect();
    f.windows(2)
        .filter(|w| w[1] < w[0])
        .map(|w| (w[0], w[1]))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn u2_takeover_multi_page_with_live() -> Result<(), String> {
    for takeover in [true, false] {
        for run in 0..4 {
            let srv = setup_sm_server(probe_lim(8), false).await?;
            r6_seed_off(&srv, 60, 0).await?;
            let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
            let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
            let mut c = ProbeClient {
                s: a,
                raw: String::new(),
                pos: 0,
                h: 0,
                on: true,
            };
            let mut g = BTreeSet::new();
            send_all(&mut c.s, "<presence/>").await?;
            c.read(Duration::from_millis(250), &mut g).await;
            probe_send_msgs(&mut b, ALICE_PHONE, 60..65, 100).await?;
            c.read(Duration::from_millis(150), &mut g).await;
            let h = c.h;
            let mut o = probe_ids(&c.raw);
            let mut keep = None;
            if takeover {
                keep = Some(c);
            } else {
                drop(c);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let s = probe_resume(&srv, &id, h).await?;
            let mut c = ProbeClient {
                s,
                raw: String::new(),
                pos: 0,
                h,
                on: false,
            };
            for _ in 0..50 {
                if !c.read(Duration::from_millis(40), &mut g).await {
                    break;
                }
                if c.on {
                    let ch = c.h;
                    let _ =
                        send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{ch}'/>")).await;
                }
                if g.len() == 65 {
                    break;
                }
            }
            if takeover {
                assert!(c.on, "u2 takeover=true run={run}: expected resumed");
            } else if !c.on {
                // With window=8 and 5 live messages on top of 8 unacked, the
                // disconnected session overflows and persists directly; a fresh
                // login must then deliver all remaining messages in order.
                let (a2, _) = probe_login(&srv, "alice", "phone", true).await?;
                let mut c2 = ProbeClient {
                    s: a2,
                    raw: String::new(),
                    pos: 0,
                    h: 0,
                    on: true,
                };
                send_all(&mut c2.s, "<presence/>").await?;
                for _ in 0..50 {
                    if !c2.read(Duration::from_millis(40), &mut g).await {
                        break;
                    }
                    let ch = c2.h;
                    let _ =
                        send_all(&mut c2.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{ch}'/>")).await;
                    if g.len() == 65 {
                        break;
                    }
                }
                c = c2;
            }
            o.extend(probe_ids(&c.raw));
            let brk = r6_order_breaks(&o);
            assert_eq!(
                g.len(),
                65,
                "u2 takeover={takeover} run={run}: expected 65 msgs"
            );
            assert!(
                brk.is_empty(),
                "u2 takeover={takeover} run={run}: order breaks {brk:?}"
            );
            let deadline = Instant::now() + Duration::from_millis(500);
            while !probe_db(&srv).await?.is_empty() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                probe_db(&srv).await?.is_empty(),
                "u2 takeover={takeover} run={run}: db not empty: {} rows left",
                probe_db(&srv).await?.len()
            );
            drop(keep);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r6_double_takeover_and_mid_hold_disconnect() -> Result<(), String> {
    // 1. Double takeover while multi-page offline backlog + live held_pending exist.
    let srv = setup_sm_server(probe_lim(8), false).await?;
    r6_seed_off(&srv, 60, 0).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let mut c1 = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut g = BTreeSet::new();
    send_all(&mut c1.s, "<presence/>").await?;
    c1.read(Duration::from_millis(200), &mut g).await;
    probe_send_msgs(&mut b, ALICE_PHONE, 60..65, 100).await?;
    c1.read(Duration::from_millis(120), &mut g).await;
    let h1 = c1.h;
    let mut o = probe_ids(&c1.raw);
    let _keep1 = c1;

    // First takeover (does NOT ack yet, so cursor paging is still active).
    let s2 = probe_resume(&srv, &id, h1).await?;
    let mut c2 = ProbeClient {
        s: s2,
        raw: String::new(),
        pos: 0,
        h: h1,
        on: false,
    };
    c2.read(Duration::from_millis(120), &mut g).await;
    assert!(c2.on, "first takeover must resume");
    let h2 = c2.h;
    o.extend(probe_ids(&c2.raw));
    let _keep2 = c2;

    // Second takeover while held_pending is still held behind remaining DB pages.
    let s3 = probe_resume(&srv, &id, h2).await?;
    let mut c3 = ProbeClient {
        s: s3,
        raw: String::new(),
        pos: 0,
        h: h2,
        on: false,
    };
    for _ in 0..60 {
        if !c3.read(Duration::from_millis(40), &mut g).await {
            break;
        }
        if c3.on {
            let ch = c3.h;
            let _ = send_all(&mut c3.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{ch}'/>")).await;
        }
        if g.len() == 65 {
            break;
        }
    }
    assert!(c3.on, "second takeover must resume");
    o.extend(probe_ids(&c3.raw));
    let brk = r6_order_breaks(&o);
    assert_eq!(g.len(), 65, "double takeover must deliver all 65 messages");
    assert!(brk.is_empty(), "double takeover order breaks: {brk:?}");
    // C.2: bounded wait for async DB delete after final `<a/>`.
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    let mut db_left = probe_db(&srv).await?;
    while !db_left.is_empty() && Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
        db_left = probe_db(&srv).await?;
    }
    assert!(
        db_left.is_empty(),
        "expected DB to drain after final ack, left={}",
        db_left.len()
    );

    // 2. Disconnect mid-hold: drop connection without acking while held_pending exists,
    // then log in fresh and verify all messages (including held_pending) are persisted.
    let srv2 = setup_sm_server(probe_lim(8), false).await?;
    r6_seed_off(&srv2, 60, 0).await?;
    let (mut b2, _) = probe_login(&srv2, "bob", "d", false).await?;
    let (a2, id2) = probe_login(&srv2, "alice", "phone", true).await?;
    let mut d1 = ProbeClient {
        s: a2,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut g2 = BTreeSet::new();
    send_all(&mut d1.s, "<presence/>").await?;
    d1.read(Duration::from_millis(200), &mut g2).await;
    probe_send_msgs(&mut b2, ALICE_PHONE, 60..65, 100).await?;
    d1.read(Duration::from_millis(120), &mut g2).await;
    let hd1 = d1.h;
    let _kd1 = d1;

    let sd2 = probe_resume(&srv2, &id2, hd1).await?;
    let mut d2 = ProbeClient {
        s: sd2,
        raw: String::new(),
        pos: 0,
        h: hd1,
        on: false,
    };
    d2.read(Duration::from_millis(80), &mut g2).await;
    assert!(d2.on, "takeover before mid-hold disconnect must resume");
    // Drop mid-hold so held_pending must be drained & persisted without loss.
    drop(d2);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (af, _) = probe_login(&srv2, "alice", "phone", true).await?;
    let mut cf = ProbeClient {
        s: af,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    send_all(&mut cf.s, "<presence/>").await?;
    for _ in 0..80 {
        if !cf.read(Duration::from_millis(40), &mut g2).await {
            break;
        }
        let ch = cf.h;
        let _ = send_all(&mut cf.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{ch}'/>")).await;
        if g2.len() == 65 {
            break;
        }
    }
    assert_eq!(
        g2.len(),
        65,
        "mid-hold disconnect must not lose any of the 65 messages"
    );
    // Allow the server a brief moment to process the final `<a/>` deletion.
    let deadline = Instant::now() + Duration::from_millis(500);
    while !probe_db(&srv2).await?.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(probe_db(&srv2).await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn u3_default_limits_takeover_multi_page() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    r6_seed_off(&srv, 3000, 0).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (a, id) = probe_login(&srv, "alice", "phone", true).await?;
    let mut c = ProbeClient {
        s: a,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut g = BTreeSet::new();
    send_all(&mut c.s, "<presence/>").await?;
    c.read(Duration::from_millis(350), &mut g).await;
    probe_send_msgs(&mut b, ALICE_PHONE, 3000..3005, 100).await?;
    c.read(Duration::from_millis(150), &mut g).await;
    let h = c.h;
    let mut o = probe_ids(&c.raw);
    let _keep = c;

    let s = probe_resume(&srv, &id, h).await?;
    let mut c = ProbeClient {
        s,
        raw: String::new(),
        pos: 0,
        h,
        on: false,
    };
    for _ in 0..80 {
        if !c.read(Duration::from_millis(50), &mut g).await {
            break;
        }
        if c.on {
            let ch = c.h;
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{ch}'/>")).await;
        }
        if g.len() == 3005 {
            break;
        }
    }
    assert!(c.on, "u3: expected resumed");
    o.extend(probe_ids(&c.raw));
    let brk = r6_order_breaks(&o);
    assert_eq!(g.len(), 3005, "u3: expected all 3005 messages");
    assert!(brk.is_empty(), "u3: order breaks {brk:?}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !probe_db(&srv).await?.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(probe_db(&srv).await?.is_empty(), "u3: db must be empty");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn u2_ws_takeover_multi_page_with_live() -> Result<(), String> {
    let srv = setup_sm_server(probe_lim(8), false).await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    r6_seed_off(&srv, 60, 0).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut a = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let id = ws_bind_and_enable_sm(&mut a, "phone", true).await?;
    ws_write_masked(&mut a, "<presence xmlns='jabber:client'/>").await?;

    let mut got = BTreeSet::new();
    let mut order = Vec::new();
    let mut h = 0_u32;
    async fn drain_ws(
        s: &mut TcpStream,
        reader: &mut WsFrameReader,
        got: &mut BTreeSet<usize>,
        order: &mut Vec<usize>,
        h: &mut u32,
    ) -> String {
        let mut raw = String::new();
        let end = tokio::time::Instant::now() + Duration::from_millis(300);
        while tokio::time::Instant::now() < end {
            match reader.read_text_until(s, end).await {
                Ok(WsReadOutcome::Frame(f)) => {
                    raw.push_str(&f);
                    if f.contains("<message") || f.contains("<presence") || f.contains("<iq") {
                        *h = h.wrapping_add(1);
                    }
                    for i in probe_ids(&f) {
                        got.insert(i);
                        order.push(i);
                    }
                }
                _ => break,
            }
        }
        raw
    }
    let mut reader1 = WsFrameReader::default();
    let _ = drain_ws(&mut a, &mut reader1, &mut got, &mut order, &mut h).await;
    probe_send_msgs(&mut b, ALICE_PHONE, 60..65, 100).await?;
    let _ = drain_ws(&mut a, &mut reader1, &mut got, &mut order, &mut h).await;

    let mut a2 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let mut reader2 = WsFrameReader::default();
    ws_write_masked(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='{h}'/>"),
    )
    .await?;
    let mut resumed = false;
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < end && got.len() < 65 {
        match reader2.read_text_until(&mut a2, end).await {
            Ok(WsReadOutcome::Frame(f)) => {
                if f.contains("<resumed") {
                    resumed = true;
                    continue;
                }
                if f.contains("<message") || f.contains("<presence") || f.contains("<iq") {
                    h = h.wrapping_add(1);
                }
                for i in probe_ids(&f) {
                    got.insert(i);
                    order.push(i);
                }
                if f.contains("<r ") || h.is_multiple_of(4) {
                    ws_write_masked(&mut a2, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>"))
                        .await?;
                }
            }
            _ => break,
        }
    }
    let _ = ws_write_masked(&mut a2, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
    assert!(resumed, "u2_ws: expected <resumed/>");
    let brk = r6_order_breaks(&order);
    assert_eq!(got.len(), 65, "u2_ws: expected all 65 messages");
    assert!(brk.is_empty(), "u2_ws: order breaks {brk:?}");
    drop(a);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn u5_hiqlite_page_bounded_memory_and_cjk() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let free_addr = || -> Result<String, String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").must()?;
        Ok(l.local_addr().must()?.to_string())
    };
    let st = Arc::new(
        stanzad::store::HiqliteStore::start_single_node(
            dir.path(),
            &free_addr()?,
            &free_addr()?,
            "stanzad-test-raft-secret-012345".into(),
            "stanzad-test-api-secret-0123456".into(),
        )
        .await
        .must()?,
    );
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;

    // Verify UTF-8 byte length (NOT char count) with CJK characters.
    let cjk = BareJid::parse("cjk@example.com").must()?;
    let cjk_xml = format!("<message><body>{}</body></message>", "中".repeat(100)); // 100 chars, 300 UTF-8 bytes
    assert!(cjk_xml.len() > 300);
    let mut cjk_items = Vec::new();
    for i in 0..4_i64 {
        cjk_items.push(OfflineEnqueueItem {
            recipient_jid: cjk.clone(),
            sender_jid: bo.clone(),
            stanza_xml: cjk_xml.clone(),
            created_at_ms: 1 + i,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    st.enqueue_offline_batch(&cjk_items).await.must()?;
    let cjk_page = st
        .list_offline_page(&cjk, 0, 10, cjk_xml.len() * 2)
        .await
        .must()?;
    assert_eq!(cjk_page.len(), 2, "must cap by UTF-8 bytes, not char count");

    // Seed 700 x 60KB rows (~42MB) and read first page (1MB) across 20 concurrent readers.
    let pad = "x".repeat(60_000);
    for c in 0..35_i64 {
        let items: Vec<OfflineEnqueueItem> = (0..20_i64)
            .map(|i| OfflineEnqueueItem {
                recipient_jid: al.clone(),
                sender_jid: bo.clone(),
                stanza_xml: format!(
                    "<message><body>m-{}</body><p>{pad}</p></message>",
                    c * 20 + i
                ),
                created_at_ms: 1 + c * 20 + i,
                receive_seq: stanzad::store::next_receive_seq(),
            })
            .collect();
        st.enqueue_offline_batch(&items).await.must()?;
    }

    let t = Instant::now();
    let (mut cur, mut pages, mut tot) = (0_i64, 0_usize, 0_usize);
    loop {
        let p = st.list_offline_page(&al, cur, 1024, 1 << 20).await.must()?;
        if p.is_empty() {
            break;
        }
        cur = p.last().must()?.id;
        pages += 1;
        tot += p.len();
    }
    let elapsed = t.elapsed();
    assert_eq!(tot, 700);
    assert!(pages >= 40, "expected ~42 pages, got {pages}");
    // C.3: allow headroom for 84 SQLite round-trips over 42MB under full parallel test I/O
    // while still catching O(N^2) regressions.
    assert!(
        elapsed < Duration::from_secs(5),
        "hiqlite SQL paging should remain fast (was {elapsed:?})"
    );
    let _ = st.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r6_offline_read_failure_retries_without_dropping_cursor() -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct FailFirstPageStore {
        inner: MemoryStore,
        fail_next: AtomicBool,
    }
    impl Store for FailFirstPageStore {
        fn create_account<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.create_account(j, c, t)
        }
        fn get_account<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
            self.inner.get_account(j)
        }
        fn update_password<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.update_password(j, c, t)
        }
        fn upsert_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            i: RosterItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_roster_item(o, i)
        }
        fn list_roster<'a>(
            &'a self,
            o: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<RosterItem>> {
            self.inner.list_roster(o)
        }
        fn delete_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            c: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_roster_item(o, c)
        }
        fn enqueue_offline<'a>(
            &'a self,
            r: &'a BareJid,
            s: &'a BareJid,
            x: String,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.enqueue_offline(r, s, x, t)
        }
        fn enqueue_offline_batch<'a>(
            &'a self,
            i: &'a [OfflineEnqueueItem],
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.enqueue_offline_batch(i)
        }
        fn drain_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.drain_offline(r)
        }
        fn list_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.list_offline(r)
        }
        fn list_offline_page<'a>(
            &'a self,
            r: &'a BareJid,
            a: i64,
            mc: usize,
            mb: usize,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            if self.fail_next.swap(false, Ordering::AcqRel) {
                Box::pin(std::future::ready(Err(
                    stanzad::store::StoreError::Backend("transient read error".into()),
                )))
            } else {
                self.inner.list_offline_page(r, a, mc, mb)
            }
        }
        fn list_offline_page_ordered<'a>(
            &'a self,
            r: &'a BareJid,
            cursor: stanzad::store::OfflinePageCursor,
            mc: usize,
            mb: usize,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::OfflinePageResult> {
            if self.fail_next.swap(false, Ordering::AcqRel) {
                Box::pin(std::future::ready(Err(
                    stanzad::store::StoreError::Backend("transient read error".into()),
                )))
            } else {
                self.inner.list_offline_page_ordered(r, cursor, mc, mb)
            }
        }
        fn delete_offline_ids<'a>(
            &'a self,
            r: &'a BareJid,
            ids: &'a [i64],
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.delete_offline_ids(r, ids)
        }
        fn append_mam_batch<'a>(
            &'a self,
            m: Vec<stanzad::store::MamMessage>,
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.append_mam_batch(m)
        }
        fn query_mam<'a>(
            &'a self,
            q: &'a stanzad::store::MamQuery,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MamPage> {
            self.inner.query_mam(q)
        }
        fn store_fast_token<'a>(
            &'a self,
            r: stanzad::store::FastTokenRecord,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.store_fast_token(r)
        }
        fn list_fast_tokens<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::FastTokenRecord>> {
            self.inner.list_fast_tokens(j)
        }
        fn delete_fast_token<'a>(
            &'a self,
            h: &'a [u8; 32],
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_fast_token(h)
        }
        fn prune_expired_fast_tokens<'a>(
            &'a self,
            n: i64,
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.prune_expired_fast_tokens(n)
        }
        fn upsert_muc_room<'a>(
            &'a self,
            r: stanzad::store::MucRoom,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_muc_room(r)
        }
        fn get_muc_room<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::MucRoom>> {
            self.inner.get_muc_room(r)
        }
        fn set_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
            a: stanzad::store::MucAffiliation,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.set_muc_affiliation(r, b, a, t)
        }
        fn get_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MucAffiliation> {
            self.inner.get_muc_affiliation(r, b)
        }
        fn append_muc_history<'a>(
            &'a self,
            e: stanzad::store::MucHistoryEntry,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.append_muc_history(e)
        }
        fn load_muc_history<'a>(
            &'a self,
            r: &'a BareJid,
            m: usize,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
            self.inner.load_muc_history(r, m)
        }
        fn put_pep_item<'a>(
            &'a self,
            i: stanzad::store::PepItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.put_pep_item(i)
        }
        fn get_pep_item<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
            i: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::PepItem>> {
            self.inner.get_pep_item(o, n, i)
        }
        fn list_pep_items<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::PepItem>> {
            self.inner.list_pep_items(o, n)
        }
    }

    let domain = BareJid::parse("example.com").must()?;
    let flaky = Arc::new(FailFirstPageStore {
        inner: MemoryStore::new(),
        fail_next: AtomicBool::new(false),
    });
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let now = now_epoch_ms();
    let alice_cred = sasl::derive_credential(
        &Zeroizing::new(b"alice-pass".to_vec()),
        b"0123456789abcdef",
        4096,
    )
    .must()?;
    flaky.create_account(&alice, alice_cred, now).await.must()?;
    for i in 0..5_i64 {
        flaky
            .enqueue_offline(
                &alice,
                &bob,
                format!("<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"),
                now + i,
            )
            .await
            .must()?;
    }

    let sm_registry = Arc::new(SmRegistry::with_limits(probe_lim(8)));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_registry));
    let mut ctx = HandlerContext::new(domain, Arc::clone(&flaky) as Arc<dyn Store>, router);
    ctx.services = RuntimeServices {
        sm_registry: Some(Arc::clone(&sm_registry)),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(ctx);
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _maint = spawn_sm_maintenance(Arc::clone(&ctx), stop_rx);

    let (acceptors, client_cfg) = make_cert_and_client_cfg()?;
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let accept_tls = acceptors.direct_tls.clone();
    let ctx_loop = Arc::clone(&ctx);
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let c = Arc::clone(&ctx_loop);
            let t = accept_tls.clone();
            tokio::spawn(async move {
                session::handle_direct_tls_connection(stream, peer, t, c).await;
            });
        }
    });

    // Fail the FIRST list_offline_page call on resume; retry MUST deliver all 5.
    let (a1, id) = {
        let (mut s, _) = connect_and_auth(addr, &client_cfg, "alice", "alice-pass").await?;
        let (_, id) = bind_and_enable_sm(&mut s, "phone", true).await?;
        (s, id)
    };
    drop(a1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    flaky.fail_next.store(true, Ordering::Release);

    let (mut a2, _) = connect_and_auth(addr, &client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
    )
    .await?;
    let mut got = BTreeSet::new();
    let mut h = 0_u32;
    let mut c = ProbeClient {
        s: a2,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: false,
    };
    for _ in 0..40 {
        c.read(Duration::from_millis(50), &mut got).await;
        h = c.h;
        if c.on {
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await;
        }
        if got.len() == 5 {
            break;
        }
    }
    let _ = h;
    assert_eq!(
        got.len(),
        5,
        "transient list_offline_page error must retry and deliver all 5 messages"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Round 7: Cancel-safe WS test reader, WS transport error hibernation,
//          async drain_writer_queues, and bind-reply write failure drain.
// ---------------------------------------------------------------------------

async fn r7_setup_ws_sm_with_unacked_msg(
    name: &str,
) -> Result<
    (
        SmServer,
        SocketAddr,
        TcpStream,
        String,
        tokio_rustls::client::TlsStream<TcpStream>,
    ),
    String,
> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut a = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let id = ws_bind_and_enable_sm(&mut a, "phone", true).await?;
    ws_write_masked(&mut a, "<presence/>").await?;
    tokio::time::sleep(Duration::from_millis(60)).await;
    send_all(
        &mut b,
        &format!("<message to='{ALICE_PHONE}' id='{name}'><body>m-{name}</body></message>"),
    )
    .await?;
    let frames = r5_ws_frames(&mut a, 200).await.0;
    assert!(
        frames.iter().any(|f| f.contains(&format!("m-{name}"))),
        "expected live message m-{name} before abrupt disconnect"
    );
    Ok((srv, wa, a, id, b))
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_rst_hibernates_and_resumes() -> Result<(), String> {
    let (_srv, wa, a, id, _b) = r7_setup_ws_sm_with_unacked_msg("rst").await?;
    let _ = a.set_zero_linger();
    drop(a);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut a2 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
    )
    .await?;
    let (frames, _) = r5_ws_frames(&mut a2, 400).await;
    assert!(
        frames.iter().any(|f| f.contains("<resumed")),
        "RST disconnect must hibernate and allow <resume/>, got: {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f.contains("m-rst")),
        "resumed session must replay unacked m-rst, got: {frames:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_mid_header_fin_hibernates_and_resumes() -> Result<(), String> {
    let (_srv, wa, mut a, id, _b) = r7_setup_ws_sm_with_unacked_msg("hdr").await?;
    // Send incomplete frame header (masked 16-bit extended length, missing 2 ext bytes) then FIN.
    a.write_all(&[0x81, 0xFE, 0x00]).await.must()?;
    a.flush().await.must()?;
    let _ = a.shutdown().await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut a2 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
    )
    .await?;
    let (frames, _) = r5_ws_frames(&mut a2, 400).await;
    assert!(
        frames.iter().any(|f| f.contains("<resumed")),
        "mid-header FIN must hibernate and allow <resume/>, got: {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f.contains("m-hdr")),
        "resumed session must replay unacked m-hdr, got: {frames:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_mid_payload_fin_hibernates_and_resumes() -> Result<(), String> {
    let (_srv, wa, mut a, id, _b) = r7_setup_ws_sm_with_unacked_msg("pay").await?;
    // Declare 50-byte masked text frame, write mask + only 10 bytes of payload, then FIN.
    let mut partial = vec![0x81_u8, 0x80 | 50, 1, 2, 3, 4];
    partial.extend_from_slice(&[0xAA; 10]);
    a.write_all(&partial).await.must()?;
    a.flush().await.must()?;
    let _ = a.shutdown().await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut a2 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
    )
    .await?;
    let (frames, _) = r5_ws_frames(&mut a2, 400).await;
    assert!(
        frames.iter().any(|f| f.contains("<resumed")),
        "mid-payload FIN must hibernate and allow <resume/>, got: {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f.contains("m-pay")),
        "resumed session must replay unacked m-pay, got: {frames:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_malformed_xml_returns_error_no_hibernate() -> Result<(), String> {
    let (_srv, wa, mut a, id, _b) = r7_setup_ws_sm_with_unacked_msg("badxml").await?;
    ws_write_masked(&mut a, "<message><body>unclosed").await?;
    let (err_frames, _) = r5_ws_frames(&mut a, 400).await;
    assert!(
        err_frames.iter().any(|f| f.contains("not-well-formed")),
        "malformed XML must emit not-well-formed, got: {err_frames:?}"
    );
    drop(a);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut a2 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a2,
        &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='0'/>"),
    )
    .await?;
    let (frames, _) = r5_ws_frames(&mut a2, 400).await;
    assert!(
        frames.iter().any(|f| f.contains("<failed")),
        "malformed XML must NOT hibernate; expected <failed/>, got: {frames:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_ws_reader_cancel_safe_across_timeout() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let payload = "<message xmlns='jabber:client'><body>split-across-timeout</body></message>";
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.must()?;
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.push(0x81);
        frame.push(u8::try_from(payload.len()).must()?);
        frame.extend_from_slice(payload.as_bytes());
        let mid = frame.len() / 2;
        sock.write_all(&frame[..mid]).await.must()?;
        sock.flush().await.must()?;
        tokio::time::sleep(Duration::from_millis(120)).await;
        sock.write_all(&frame[mid..]).await.must()?;
        sock.flush().await.must()?;
        Ok::<_, String>(())
    });

    let mut client = TcpStream::connect(addr).await.must()?;
    let mut reader = WsFrameReader::default();
    let d1 = tokio::time::Instant::now() + Duration::from_millis(50);
    let first = reader.read_text_until(&mut client, d1).await?;
    assert!(
        matches!(first, WsReadOutcome::Timeout),
        "first read must time out while frame is incomplete"
    );
    let d2 = tokio::time::Instant::now() + Duration::from_millis(500);
    let second = reader.read_text_until(&mut client, d2).await?;
    match second {
        WsReadOutcome::Frame(text) => assert_eq!(text, payload),
        WsReadOutcome::Closed => return Err("unexpected close before frame completed".into()),
        WsReadOutcome::Timeout => return Err("timed out waiting for second half of frame".into()),
    }
    server.await.must()??;
    Ok(())
}

// ---------------------------------------------------------------------------
// Round 8 (final Change 15 fix): bind-reply write/build failure broadcasts
// `unavailable` when inheriting presence from a replaced live session, and
// holds `PersistGuard` before `unregister`.
// ---------------------------------------------------------------------------

struct FailOnJidStream {
    inner: TcpStream,
    hit_tx: Option<tokio::sync::oneshot::Sender<()>>,
    release: Arc<tokio::sync::Notify>,
    waiting: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    armed: bool,
    released: bool,
    failed: bool,
}

impl tokio::io::AsyncRead for FailOnJidStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FailOnJidStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.failed {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected bind reply failure",
            )));
        }
        let s = String::from_utf8_lossy(buf);
        if !self.armed && s.contains("<jid>") {
            self.armed = true;
            if let Some(tx) = self.hit_tx.take() {
                let _ = tx.send(());
            }
        }
        if self.armed && !self.released {
            if self.waiting.is_none() {
                let notify = Arc::clone(&self.release);
                self.waiting = Some(Box::pin(notify.notified_owned()));
            }
            if let Some(ref mut fut) = self.waiting {
                match std::future::Future::poll(fut.as_mut(), cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(()) => {
                        self.waiting = None;
                        self.released = true;
                        self.failed = true;
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "injected bind reply failure",
                        )));
                    }
                }
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.failed {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected bind reply failure",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn r8_spawn_fail_on_jid_ws(
    ctx: Arc<HandlerContext>,
) -> Result<
    (
        SocketAddr,
        tokio::sync::oneshot::Receiver<()>,
        Arc<tokio::sync::Notify>,
    ),
    String,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release);
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let wrapped = FailOnJidStream {
                inner: tcp,
                hit_tx: Some(hit_tx),
                release: release_srv,
                waiting: None,
                armed: false,
                released: false,
                failed: false,
            };
            stanzad::ws::handle_ws_connection(wrapped, "/xmpp-websocket", ctx).await;
        }
    });
    Ok((addr, hit_rx, release))
}

#[tokio::test(flavor = "multi_thread")]
async fn r8_ws_bind_reply_failure_persists_and_broadcasts_unavailable_on_replace()
-> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut bob, _) = probe_login(&srv, "bob", "d", false).await?;
    send_all(&mut bob, "<presence/>").await?;
    let _ = probe_collect(&mut bob, Duration::from_millis(80), None).await;

    // Alice phone binds and sends initial presence; Bob sees her online.
    let mut a1 = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut a1, "phone", true).await?;
    ws_write_masked(&mut a1, "<presence/>").await?;
    let bob_avail = probe_collect(&mut bob, Duration::from_millis(200), None).await;
    assert!(
        bob_avail.contains("<presence") && !bob_avail.contains("unavailable"),
        "Bob must see Alice online first, got: {bob_avail}"
    );

    // Second connection rebinds the exact same full JID and fails while writing `<jid>`.
    let (fail_wa, hit_rx, release) = r8_spawn_fail_on_jid_ws(Arc::clone(&srv.ctx)).await?;
    let mut a2 = ws_connect_and_auth(fail_wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a2,
        "<iq type='set' id='bind-fail'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await?;
    hit_rx.await.must()?;

    // While `<jid>` write is paused, Bob sends 5 messages into the new session's `rx`.
    for i in 0..5 {
        send_all(
            &mut bob,
            &format!("<message to='{ALICE_PHONE}' id='bf-{i}'><body>bf-{i}</body></message>"),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // All 5 messages must be persisted offline.
    let off = probe_db(&srv).await?;
    assert_eq!(
        off.len(),
        5,
        "all 5 messages sent before bind-reply failure must be persisted offline, got {}",
        off.len()
    );

    // Bob must receive `unavailable` for the replaced live session!
    let bob_after = probe_collect(&mut bob, Duration::from_millis(400), None).await;
    assert!(
        bob_after.contains("type=\"unavailable\"") || bob_after.contains("type='unavailable'"),
        "Bob must receive unavailable when replacing bind reply fails, got: {bob_after}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn r8_ws_bind_reply_failure_fresh_login_no_spurious_unavailable() -> Result<(), String> {
    let srv = setup_sm_server(SmLimits::default(), false).await?;
    let (mut bob, _) = probe_login(&srv, "bob", "d", false).await?;
    send_all(&mut bob, "<presence/>").await?;
    let _ = probe_collect(&mut bob, Duration::from_millis(80), None).await;

    // Fresh login (no prior live session) fails while writing `<jid>`.
    let (fail_wa, hit_rx, release) = r8_spawn_fail_on_jid_ws(Arc::clone(&srv.ctx)).await?;
    let mut a = ws_connect_and_auth(fail_wa, "alice", "alice-pass").await?;
    ws_write_masked(
        &mut a,
        "<iq type='set' id='bind-fresh-fail'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await?;
    hit_rx.await.must()?;

    for i in 0..5 {
        send_all(
            &mut bob,
            &format!("<message to='{ALICE_PHONE}' id='bff-{i}'><body>bff-{i}</body></message>"),
        )
        .await?;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let off = probe_db(&srv).await?;
    assert_eq!(
        off.len(),
        5,
        "all 5 messages sent before fresh bind-reply failure must be persisted offline, got {}",
        off.len()
    );
    let bob_after = probe_collect(&mut bob, Duration::from_millis(300), None).await;
    assert!(
        !bob_after.contains("unavailable"),
        "fresh login bind failure must NOT broadcast spurious unavailable, got: {bob_after}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Spectra 20 regression tests: strict monotonic receive_seq ordering on resume
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn resume_short_gap_0_to_12ms_preserves_order_tcp() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 1024,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;
    let mut got = BTreeSet::new();
    let mut all_received: Vec<usize> = Vec::new();
    let mut seen_order = BTreeSet::new();
    let mut first_order: Vec<usize> = Vec::new();
    let record_order = |raw: &str, seen: &mut BTreeSet<usize>, order: &mut Vec<usize>| {
        for id in probe_ids(raw) {
            if seen.insert(id) {
                order.push(id);
            }
        }
    };

    let (mut c, id) = probe_fresh_session(&srv, &mut got).await?;
    all_received.extend(probe_ids(&c.raw));
    record_order(&c.raw, &mut seen_order, &mut first_order);

    // Continuously send messages from Bob while Alice drops and resumes after
    // 0..=12 ms gaps so offline DB writes and hibernated pending entries land
    // in the same millisecond.
    let gaps_ms: [u64; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let total = 400_usize;
    let sender = tokio::spawn(async move {
        for i in 0..total {
            send_all(
                &mut b,
                &format!("<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"),
            )
            .await?;
            if i % 5 == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Ok::<_, String>(b)
    });

    for gap_ms in gaps_ms {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(6), &mut got).await;
        let newly = probe_ids(&c.raw[p0..]);
        all_received.extend_from_slice(&newly);
        record_order(&c.raw[p0..], &mut seen_order, &mut first_order);

        let resume_h = c.h;
        drop(c);
        if gap_ms > 0 {
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        }
        let mut s = probe_resume(&srv, &id, resume_h).await?;
        let mut rbuf = String::new();
        read_until_contains(&mut s, &mut rbuf, "<resumed ").await?;
        let newly_r = probe_ids(&rbuf);
        all_received.extend_from_slice(&newly_r);
        record_order(&rbuf, &mut seen_order, &mut first_order);
        let mut nc = ProbeClient {
            s,
            raw: rbuf,
            pos: 0,
            h: resume_h,
            on: false,
        };
        nc.scan(&mut got);
        c = nc;
    }

    let mut b = sender.await.must()??;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < total && tokio::time::Instant::now() < deadline {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(50), &mut got).await;
        let newly = probe_ids(&c.raw[p0..]);
        all_received.extend_from_slice(&newly);
        record_order(&c.raw[p0..], &mut seen_order, &mut first_order);
    }

    let _ = send_all(&mut c.s, "</stream:stream>").await;
    let _ = send_all(&mut b, "</stream:stream>").await;

    let missing: Vec<usize> = (0..total).filter(|i| !got.contains(i)).collect();
    assert!(
        missing.is_empty(),
        "TCP short-gap resume lost messages: {missing:?}"
    );
    let dup_count = all_received.len().saturating_sub(got.len());
    assert_eq!(
        dup_count, 0,
        "TCP short-gap resume delivered {dup_count} duplicate messages"
    );
    let inv = describe_order_inversions(&first_order);
    assert!(
        inv.is_empty(),
        "TCP short-gap resume order inversions: {inv:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_short_gap_0_to_12ms_preserves_order_ws() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 1024,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;

    let mut got = BTreeSet::new();
    let mut seen_order = BTreeSet::new();
    let mut first_order: Vec<usize> = Vec::new();
    let mut all_received: Vec<usize> = Vec::new();
    let (mut c, id) =
        ws_probe_fresh_session(wa, &mut got, &mut first_order, &mut seen_order).await?;
    all_received.extend(probe_ids(&c.raw));

    let gaps_ms: [u64; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let total = 400_usize;
    let sender = tokio::spawn(async move {
        for i in 0..total {
            send_all(
                &mut b,
                &format!("<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"),
            )
            .await?;
            if i % 5 == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Ok::<_, String>(b)
    });

    for gap_ms in gaps_ms {
        let p0 = c.raw.len();
        c.read(
            Duration::from_millis(6),
            &mut got,
            &mut first_order,
            &mut seen_order,
        )
        .await;
        all_received.extend(probe_ids(&c.raw[p0..]));

        let resume_h = c.h;
        drop(c);
        if gap_ms > 0 {
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        }
        let mut s = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
        ws_write_masked(
            &mut s,
            &format!("<resume xmlns='urn:xmpp:sm:3' previd='{id}' h='{resume_h}'/>"),
        )
        .await?;
        let mut nc = WsProbeClient {
            s,
            reader: WsFrameReader::default(),
            raw: String::new(),
            h: resume_h,
            on: false,
            frame_errors: Vec::new(),
        };
        for _ in 0..100 {
            if nc.on {
                break;
            }
            if !nc
                .read(
                    Duration::from_millis(30),
                    &mut got,
                    &mut first_order,
                    &mut seen_order,
                )
                .await
            {
                break;
            }
        }
        assert!(nc.on, "WS short-gap resume failed after {gap_ms}ms gap");
        all_received.extend(probe_ids(&nc.raw));
        c = nc;
    }

    let mut b = sender.await.must()??;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < total && tokio::time::Instant::now() < deadline {
        let p0 = c.raw.len();
        c.read(
            Duration::from_millis(50),
            &mut got,
            &mut first_order,
            &mut seen_order,
        )
        .await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }

    let _ = ws_write_masked(
        &mut c.s,
        "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>",
    )
    .await;
    let _ = send_all(&mut b, "</stream:stream>").await;

    let missing: Vec<usize> = (0..total).filter(|i| !got.contains(i)).collect();
    assert!(
        missing.is_empty(),
        "WS short-gap resume lost messages: {missing:?}"
    );
    let dup_count = all_received.len().saturating_sub(got.len());
    assert_eq!(
        dup_count, 0,
        "WS short-gap resume delivered {dup_count} duplicate messages"
    );
    let inv = describe_order_inversions(&first_order);
    assert!(
        inv.is_empty(),
        "WS short-gap resume order inversions: {inv:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_same_ms_cross_page_boundary_preserves_order() -> Result<(), String> {
    // Page size = 4 (`max_unacked = 4`). Seed 6 offline messages ALL with the
    // exact same `created_at_ms` (= `now_epoch_ms()`), then hibernate Alice and
    // send 2 more messages in the same millisecond (entering `pending`).
    // Because page 1 ends at message 3 with `created_at_ms == T`, the newer
    // pending messages (6, 7) MUST wait until after page 2 (4, 5) instead of
    // being merged into page 1 ahead of offline messages.
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 4,
            request_every: 1,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (b, _) = probe_login(&srv, "bob", "d", false).await?;
    let (mut a, id) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(&mut a, "<presence/>").await?;
    let _ = probe_collect(&mut a, Duration::from_millis(50), None).await;

    // Drop Alice and wait until hibernated.
    drop(a);
    probe_wait_hib(&srv, 1).await;

    // Seed 6 offline rows with `same_ts` and enqueue 2 newer pending entries
    // with the exact same `same_ts` millisecond so page-boundary splitting
    // cannot rely on millisecond comparison.
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let full = stanzad::jid::FullJid::parse(ALICE_PHONE).must()?;
    let same_ts = stanzad::store::now_epoch_ms();
    let mut items = Vec::with_capacity(6);
    for i in 0..6 {
        items.push(OfflineEnqueueItem {
            recipient_jid: al.clone(),
            sender_jid: bo.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: same_ts,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;

    // Enqueue 2 newer messages into hibernated Alice's `pending` queue with the
    // EXACT same `same_ts` millisecond so page-boundary splitting cannot rely on
    // millisecond comparison.
    for i in 6..8 {
        let entry = stanzad::handlers::sm::SmOutboundEntry::new(
            format!(
                "<message from='bob@example.com/d' to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"
            ),
            bo.clone(),
            same_ts,
            None,
        );
        let _ = srv.sm_registry.enqueue_pending_for_full_jid(&full, entry);
    }
    drop(b);

    // Resume and ack every message so all pages + held pending drain completely.
    let mut s = probe_resume(&srv, &id, 0).await?;
    let mut rbuf = String::new();
    read_until_contains(&mut s, &mut rbuf, "<resumed ").await?;
    let mut got = BTreeSet::new();
    let mut all_received = Vec::new();
    all_received.extend(probe_ids(&rbuf));
    let mut c = ProbeClient {
        s,
        raw: rbuf,
        pos: 0,
        h: 0,
        on: false,
    };
    c.scan(&mut got);
    if c.h > 0 {
        let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < 8 && tokio::time::Instant::now() < deadline {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(50), &mut got).await;
        all_received.extend(probe_ids(&c.raw[p0..]));
        if c.h > 0 {
            let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
        }
    }

    assert_eq!(got.len(), 8, "expected all 8 messages, got {got:?}");
    assert_eq!(
        all_received,
        vec![0, 1, 2, 3, 4, 5, 6, 7],
        "same-ms cross-page boundary must preserve exact receipt order 0..8"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_paging_delivers_earlier_seq_inserted_mid_catchup_sm_tcp() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 4,
            ttl: Duration::from_secs(2),
            request_every: 1,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;

    // 1. alice/phone enables SM, disconnects, and hibernates.
    let (mut phone, _) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(&mut phone, "<presence/>").await?;
    let _ = probe_collect(&mut phone, Duration::from_millis(50), None).await;
    drop(phone);
    probe_wait_hib(&srv, 1).await;

    // 2. Bob sends m-0..m-2 to alice/phone -> enters hibernated pending with earlier receive_seq.
    for i in 0..3 {
        send_all(
            &mut b,
            &format!("<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"),
        )
        .await?;
    }
    let pend_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while srv.sm_registry.total_bytes() < 200 && tokio::time::Instant::now() < pend_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        srv.sm_registry.total_bytes() >= 200,
        "expected m-0..m-2 to enter hibernated phone pending queue, total_bytes={}",
        srv.sm_registry.total_bytes()
    );

    // 3. Seed m-10..m-29 into offline DB (higher receive_seq than m-0..m-2).
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let base_ms = stanzad::store::now_epoch_ms();
    let mut items = Vec::with_capacity(20);
    for i in 10..30_i64 {
        items.push(OfflineEnqueueItem {
            recipient_jid: al.clone(),
            sender_jid: bo.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: base_ms,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;

    // 4. alice/laptop logs in with SM, sends <presence/>, reads page 1 (4 msgs), does NOT ack yet.
    let (mut laptop, _) = probe_login(&srv, "alice", "laptop", true).await?;
    send_all(&mut laptop, "<presence/>").await?;
    let mut c = ProbeClient {
        s: laptop,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut got = BTreeSet::new();
    let mut all_received = Vec::new();
    let p_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while got.len() < 3 && tokio::time::Instant::now() < p_deadline {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(40), &mut got).await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    assert!(
        (3..=4).contains(&got.len()),
        "laptop must receive first page before acking, got {}",
        got.len()
    );

    // 5. Wait for alice/phone TTL (2s) to expire so m-0..m-2 are persisted to offline DB mid-paging.
    let exp_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if srv.sm_registry.hibernated_count() == 0 {
            let db_ids: BTreeSet<usize> = probe_db(&srv)
                .await?
                .iter()
                .flat_map(|m| probe_ids(&m.stanza_xml))
                .collect();
            if (0..3).all(|i| db_ids.contains(&i)) {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < exp_deadline,
            "hibernated phone session did not expire and persist m-0..m-2 within timeout"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 6. laptop now continuously acks; must receive ALL 23 messages (m-10..m-29 AND m-0..m-2).
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < 23 && tokio::time::Instant::now() < drain_deadline {
        let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
        let p0 = c.raw.len();
        c.read(Duration::from_millis(50), &mut got).await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
    let db_clear_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !probe_db(&srv).await?.is_empty() && tokio::time::Instant::now() < db_clear_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let expected: BTreeSet<usize> = (0..3).chain(10..30).collect();
    let missing: Vec<usize> = expected.difference(&got).copied().collect();
    assert!(
        missing.is_empty(),
        "SM TCP mid-catchup insert lost messages: missing={missing:?}, remaining_db={}",
        probe_db(&srv).await?.len()
    );
    assert_eq!(
        all_received.len(),
        23,
        "SM TCP mid-catchup insert delivered duplicates: {all_received:?}"
    );
    // Within round 1 (10..30) and round 2 (0..3), receipt order must be preserved.
    let round2: Vec<usize> = all_received.iter().copied().filter(|&x| x < 3).collect();
    assert_eq!(round2, vec![0, 1, 2], "round 2 must preserve order 0,1,2");
    assert_eq!(
        probe_db(&srv).await?.len(),
        0,
        "offline DB must be empty after acking all messages"
    );
    drop(b);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_paging_delivers_earlier_seq_inserted_mid_catchup_sm_ws() -> Result<(), String> {
    let srv = setup_sm_server(
        SmLimits {
            max_unacked: 4,
            ttl: Duration::from_secs(2),
            request_every: 1,
            ..SmLimits::default()
        },
        false,
    )
    .await?;
    let wa = ws_spawn_listener(Arc::clone(&srv.ctx)).await?;
    let (mut b, _) = probe_login(&srv, "bob", "d", false).await?;

    // 1. alice/phone enables SM, disconnects, and hibernates.
    let (mut phone, _) = probe_login(&srv, "alice", "phone", true).await?;
    send_all(&mut phone, "<presence/>").await?;
    let _ = probe_collect(&mut phone, Duration::from_millis(50), None).await;
    drop(phone);
    probe_wait_hib(&srv, 1).await;

    // 2. Bob sends m-0..m-2 to alice/phone -> enters hibernated pending.
    for i in 0..3 {
        send_all(
            &mut b,
            &format!("<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"),
        )
        .await?;
    }
    let pend_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while srv.sm_registry.total_bytes() < 200 && tokio::time::Instant::now() < pend_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        srv.sm_registry.total_bytes() >= 200,
        "expected m-0..m-2 to enter hibernated phone pending queue, total_bytes={}",
        srv.sm_registry.total_bytes()
    );

    // 3. Seed m-10..m-29 into offline DB.
    let al = BareJid::parse("alice@example.com").must()?;
    let bo = BareJid::parse("bob@example.com").must()?;
    let base_ms = stanzad::store::now_epoch_ms();
    let mut items = Vec::with_capacity(20);
    for i in 10..30_i64 {
        items.push(OfflineEnqueueItem {
            recipient_jid: al.clone(),
            sender_jid: bo.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: base_ms,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    srv.store.enqueue_offline_batch(&items).await.must()?;

    // 4. alice/laptop logs in via WebSocket with SM, sends <presence/>, reads page 1, does NOT ack.
    let mut ws = ws_connect_and_auth(wa, "alice", "alice-pass").await?;
    let _ = ws_bind_and_enable_sm(&mut ws, "laptop", true).await?;
    ws_write_masked(&mut ws, "<presence/>").await?;
    let mut c = WsProbeClient {
        s: ws,
        reader: WsFrameReader::default(),
        raw: String::new(),
        h: 0,
        on: true,
        frame_errors: Vec::new(),
    };
    let mut got = BTreeSet::new();
    let mut first_order = Vec::new();
    let mut seen_order = BTreeSet::new();
    let mut all_received = Vec::new();
    let p_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while got.len() < 3 && tokio::time::Instant::now() < p_deadline {
        let p0 = c.raw.len();
        c.read(
            Duration::from_millis(40),
            &mut got,
            &mut first_order,
            &mut seen_order,
        )
        .await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    assert!(
        (3..=4).contains(&got.len()),
        "WS laptop must receive first page before acking, got {}",
        got.len()
    );

    // 5. Wait for alice/phone TTL (2s) to expire so m-0..m-2 land in offline DB mid-paging.
    let exp_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if srv.sm_registry.hibernated_count() == 0 {
            let db_ids: BTreeSet<usize> = probe_db(&srv)
                .await?
                .iter()
                .flat_map(|m| probe_ids(&m.stanza_xml))
                .collect();
            if (0..3).all(|i| db_ids.contains(&i)) {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < exp_deadline,
            "hibernated phone session did not expire and persist m-0..m-2 within timeout"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 6. WS laptop continuously acks; must receive all 23 messages.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < 23 && tokio::time::Instant::now() < drain_deadline {
        let _ = ws_write_masked(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
        let p0 = c.raw.len();
        c.read(
            Duration::from_millis(50),
            &mut got,
            &mut first_order,
            &mut seen_order,
        )
        .await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    let _ = ws_write_masked(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
    let db_clear_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !probe_db(&srv).await?.is_empty() && tokio::time::Instant::now() < db_clear_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let expected: BTreeSet<usize> = (0..3).chain(10..30).collect();
    let missing: Vec<usize> = expected.difference(&got).copied().collect();
    assert!(
        missing.is_empty(),
        "SM WS mid-catchup insert lost messages: missing={missing:?}, remaining_db={}",
        probe_db(&srv).await?.len()
    );
    assert_eq!(
        all_received.len(),
        23,
        "SM WS mid-catchup insert delivered duplicates: {all_received:?}"
    );
    let round2: Vec<usize> = all_received.iter().copied().filter(|&x| x < 3).collect();
    assert_eq!(round2, vec![0, 1, 2], "round 2 must preserve order 0,1,2");
    assert_eq!(probe_db(&srv).await?.len(), 0);
    drop(b);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_paging_delivers_earlier_seq_inserted_mid_catchup_non_sm() -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Test-only Store wrapper that deterministically pauses on the 2nd
    // `list_offline_page_ordered` call (after page 1 has been read and flushed)
    // until released, avoiding any dependence on OS TCP buffer sizes.
    struct PauseOnSecondPageStore {
        inner: Arc<MemoryStore>,
        page_calls: Arc<AtomicUsize>,
        paused_tx: Arc<parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
        release: Arc<tokio::sync::Notify>,
    }

    impl Store for PauseOnSecondPageStore {
        fn create_account<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.create_account(j, c, t)
        }
        fn get_account<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
            self.inner.get_account(j)
        }
        fn update_password<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.update_password(j, c, t)
        }
        fn upsert_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            i: RosterItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_roster_item(o, i)
        }
        fn list_roster<'a>(
            &'a self,
            o: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<RosterItem>> {
            self.inner.list_roster(o)
        }
        fn delete_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            c: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_roster_item(o, c)
        }
        fn enqueue_offline<'a>(
            &'a self,
            r: &'a BareJid,
            s: &'a BareJid,
            x: String,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.enqueue_offline(r, s, x, t)
        }
        fn enqueue_offline_batch<'a>(
            &'a self,
            i: &'a [OfflineEnqueueItem],
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.enqueue_offline_batch(i)
        }
        fn drain_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.drain_offline(r)
        }
        fn list_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.list_offline(r)
        }
        fn list_offline_page_ordered<'a>(
            &'a self,
            r: &'a BareJid,
            cursor: stanzad::store::OfflinePageCursor,
            mc: usize,
            mb: usize,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::OfflinePageResult> {
            let inner = Arc::clone(&self.inner);
            let recipient = r.clone();
            let page_calls = Arc::clone(&self.page_calls);
            let paused_tx = Arc::clone(&self.paused_tx);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                // Only pause once, on the 2nd page read (after page 1 has been returned).
                if cursor.after_seq_id.is_some() && page_calls.fetch_add(1, Ordering::AcqRel) == 0 {
                    if let Some(tx) = paused_tx.lock().take() {
                        let _ = tx.send(());
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(10), release.notified()).await;
                }
                inner
                    .list_offline_page_ordered(&recipient, cursor, mc, mb)
                    .await
            })
        }
        fn delete_offline_ids<'a>(
            &'a self,
            r: &'a BareJid,
            ids: &'a [i64],
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.delete_offline_ids(r, ids)
        }
        fn append_mam_batch<'a>(
            &'a self,
            m: Vec<stanzad::store::MamMessage>,
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.append_mam_batch(m)
        }
        fn query_mam<'a>(
            &'a self,
            q: &'a stanzad::store::MamQuery,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MamPage> {
            self.inner.query_mam(q)
        }
        fn store_fast_token<'a>(
            &'a self,
            r: stanzad::store::FastTokenRecord,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.store_fast_token(r)
        }
        fn list_fast_tokens<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::FastTokenRecord>> {
            self.inner.list_fast_tokens(j)
        }
        fn delete_fast_token<'a>(
            &'a self,
            h: &'a [u8; 32],
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_fast_token(h)
        }
        fn prune_expired_fast_tokens<'a>(
            &'a self,
            n: i64,
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.prune_expired_fast_tokens(n)
        }
        fn upsert_muc_room<'a>(
            &'a self,
            r: stanzad::store::MucRoom,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_muc_room(r)
        }
        fn get_muc_room<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::MucRoom>> {
            self.inner.get_muc_room(r)
        }
        fn set_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
            a: stanzad::store::MucAffiliation,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.set_muc_affiliation(r, b, a, t)
        }
        fn get_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MucAffiliation> {
            self.inner.get_muc_affiliation(r, b)
        }
        fn append_muc_history<'a>(
            &'a self,
            e: stanzad::store::MucHistoryEntry,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.append_muc_history(e)
        }
        fn load_muc_history<'a>(
            &'a self,
            r: &'a BareJid,
            m: usize,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
            self.inner.load_muc_history(r, m)
        }
        fn put_pep_item<'a>(
            &'a self,
            i: stanzad::store::PepItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.put_pep_item(i)
        }
        fn get_pep_item<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
            i: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::PepItem>> {
            self.inner.get_pep_item(o, n, i)
        }
        fn list_pep_items<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::PepItem>> {
            self.inner.list_pep_items(o, n)
        }
    }

    let domain = BareJid::parse("example.com").must()?;
    let inner = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice_cred = sasl::derive_credential(
        &Zeroizing::new(b"alice-pass".to_vec()),
        b"0123456789abcdef",
        4096,
    )
    .must()?;
    let bob_cred = sasl::derive_credential(
        &Zeroizing::new(b"bob-pass".to_vec()),
        b"fedcba9876543210",
        4096,
    )
    .must()?;
    inner.create_account(&alice, alice_cred, 1).await.must()?;
    inner.create_account(&bob, bob_cred, 1).await.must()?;

    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let page_calls = Arc::new(AtomicUsize::new(0));
    let store: Arc<dyn Store> = Arc::new(PauseOnSecondPageStore {
        inner: Arc::clone(&inner),
        page_calls: Arc::clone(&page_calls),
        paused_tx: Arc::new(parking_lot::Mutex::new(Some(paused_tx))),
        release: Arc::clone(&release),
    });

    let sm_registry = Arc::new(SmRegistry::with_limits(SmLimits {
        ttl: Duration::from_secs(2),
        ..SmLimits::default()
    }));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_registry));
    let ctx = Arc::new(HandlerContext {
        domain,
        store: Arc::clone(&store),
        router: Arc::clone(&router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_registry)),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _maint = spawn_sm_maintenance(Arc::clone(&ctx), stop_rx);

    let (acceptors, client_cfg) = make_cert_and_client_cfg()?;
    let tls_live = acceptors.direct_tls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let tls_c = tls_live.clone();
            let ctx_c = Arc::clone(&ctx);
            tokio::spawn(async move {
                stanzad::session::handle_direct_tls_connection(stream, peer, tls_c, ctx_c).await;
            });
        }
    });

    // 1. Bob logs in; alice/phone enables SM, drops, and hibernates.
    let (mut b, _) = connect_and_auth(addr, &client_cfg, "bob", "bob-pass").await?;
    let _ = bind_and_enable_sm(&mut b, "d", false).await?;
    let (mut phone, _) = connect_and_auth(addr, &client_cfg, "alice", "alice-pass").await?;
    let _ = bind_and_enable_sm(&mut phone, "phone", true).await?;
    send_all(&mut phone, "<presence/>").await?;
    let _ = probe_collect(&mut phone, Duration::from_millis(50), None).await;
    drop(phone);
    let hib_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while sm_registry.hibernated_count() < 1 && tokio::time::Instant::now() < hib_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sm_registry.hibernated_count(), 1);

    // 2. Bob sends m-0..m-2 to alice/phone -> enters hibernated pending with earlier receive_seq.
    for i in 0..3 {
        send_all(
            &mut b,
            &format!("<message to='{ALICE_PHONE}' type='chat'><body>m-{i}</body></message>"),
        )
        .await?;
    }
    let pend_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while sm_registry.total_bytes() < 200 && tokio::time::Instant::now() < pend_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        sm_registry.total_bytes() >= 200,
        "expected m-0..m-2 in hibernated phone pending queue, total_bytes={}",
        sm_registry.total_bytes()
    );

    // 3. Seed 20 offline messages m-10..m-29 (> non-SM BULK_BATCH_SIZE=16 so paging takes >= 2 pages).
    let base_ms = stanzad::store::now_epoch_ms();
    let mut items = Vec::with_capacity(20);
    for i in 10..30_i64 {
        items.push(OfflineEnqueueItem {
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: base_ms,
            receive_seq: stanzad::store::next_receive_seq(),
        });
    }
    inner.enqueue_offline_batch(&items).await.must()?;

    // 4. alice/laptop logs in WITHOUT SM and sends <presence/>.
    let (mut laptop, _) = connect_and_auth(addr, &client_cfg, "alice", "alice-pass").await?;
    send_all(
        &mut laptop,
        "<iq type='set' id='bind-non-sm'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>laptop</resource></bind></iq>",
    )
    .await?;
    let mut bind_buf = String::new();
    read_until_contains(&mut laptop, &mut bind_buf, "</iq>").await?;
    send_all(&mut laptop, "<presence/>").await?;

    // 5. Confirm server deterministically paused before page 2 (mid-pagination).
    tokio::time::timeout(Duration::from_secs(5), paused_rx)
        .await
        .map_err(|_| {
            "precondition failed: non-SM offline catch-up did not pause before page 2".to_string()
        })?
        .map_err(|_| "precondition failed: pause gate sender dropped before page 2".to_string())?;
    assert_eq!(
        page_calls.load(Ordering::Acquire),
        1,
        "precondition failed: expected non-SM catch-up to be paused on page 2"
    );

    // 6. While paused mid-pagination, wait for phone TTL (2s) to expire and persist m-0..m-2.
    let exp_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if sm_registry.hibernated_count() == 0 {
            let db_ids: BTreeSet<usize> = inner
                .list_offline(&alice)
                .await
                .must()?
                .iter()
                .flat_map(|m| probe_ids(&m.stanza_xml))
                .collect();
            if (0..3).all(|i| db_ids.contains(&i)) {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < exp_deadline,
            "precondition failed: hibernated phone did not expire and persist m-0..m-2 while paused"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 7. Release page 2 and drain all 23 messages (m-10..m-29 AND m-0..m-2).
    release.notify_one();

    let mut raw = String::new();
    let mut tmp = vec![0_u8; 64 * 1024];
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut got = BTreeSet::new();
    while got.len() < 23 && tokio::time::Instant::now() < drain_deadline {
        match tokio::time::timeout(Duration::from_millis(150), laptop.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => {
                raw.push_str(&String::from_utf8_lossy(&tmp[..n]));
                for id in probe_ids(&raw) {
                    got.insert(id);
                }
            }
            Ok(Ok(_)) => break,
            Ok(Err(_)) | Err(_) => {}
        }
    }
    let db_clear_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !inner.list_offline(&alice).await.must()?.is_empty()
        && tokio::time::Instant::now() < db_clear_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let all_received = probe_ids(&raw);
    let expected: BTreeSet<usize> = (0..3).chain(10..30).collect();
    let missing: Vec<usize> = expected.difference(&got).copied().collect();
    assert!(
        missing.is_empty(),
        "non-SM mid-catchup insert lost messages: missing={missing:?}, remaining_db={}",
        inner.list_offline(&alice).await.must()?.len()
    );
    assert_eq!(
        all_received.len(),
        23,
        "non-SM mid-catchup insert delivered duplicates: got {} ids",
        all_received.len()
    );
    let round2: Vec<usize> = all_received.iter().copied().filter(|&x| x < 3).collect();
    assert_eq!(round2, vec![0, 1, 2], "round 2 must preserve order 0,1,2");
    assert_eq!(inner.list_offline(&alice).await.must()?.len(), 0);
    drop(b);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_paging_round2_read_error_retries_without_loss_or_dup() -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailOnceRound2Store {
        inner: Arc<MemoryStore>,
        fail_round2: Arc<AtomicBool>,
        round2_failed: Arc<AtomicBool>,
    }

    impl Store for FailOnceRound2Store {
        fn create_account<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.create_account(j, c, t)
        }
        fn get_account<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
            self.inner.get_account(j)
        }
        fn update_password<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.update_password(j, c, t)
        }
        fn upsert_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            i: RosterItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_roster_item(o, i)
        }
        fn list_roster<'a>(
            &'a self,
            o: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<RosterItem>> {
            self.inner.list_roster(o)
        }
        fn delete_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            c: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_roster_item(o, c)
        }
        fn enqueue_offline<'a>(
            &'a self,
            r: &'a BareJid,
            s: &'a BareJid,
            x: String,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.enqueue_offline(r, s, x, t)
        }
        fn enqueue_offline_batch<'a>(
            &'a self,
            i: &'a [OfflineEnqueueItem],
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.enqueue_offline_batch(i)
        }
        fn drain_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.drain_offline(r)
        }
        fn list_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.list_offline(r)
        }
        fn list_offline_page_ordered<'a>(
            &'a self,
            r: &'a BareJid,
            cursor: stanzad::store::OfflinePageCursor,
            mc: usize,
            mb: usize,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::OfflinePageResult> {
            if cursor.min_id_exclusive > 0 && self.fail_round2.swap(false, Ordering::AcqRel) {
                self.round2_failed.store(true, Ordering::Release);
                Box::pin(std::future::ready(Err(
                    stanzad::store::StoreError::Backend("transient round 2 read error".into()),
                )))
            } else {
                self.inner.list_offline_page_ordered(r, cursor, mc, mb)
            }
        }
        fn delete_offline_ids<'a>(
            &'a self,
            r: &'a BareJid,
            ids: &'a [i64],
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.delete_offline_ids(r, ids)
        }
        fn append_mam_batch<'a>(
            &'a self,
            m: Vec<stanzad::store::MamMessage>,
        ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
            self.inner.append_mam_batch(m)
        }
        fn query_mam<'a>(
            &'a self,
            q: &'a stanzad::store::MamQuery,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MamPage> {
            self.inner.query_mam(q)
        }
        fn store_fast_token<'a>(
            &'a self,
            r: stanzad::store::FastTokenRecord,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.store_fast_token(r)
        }
        fn list_fast_tokens<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::FastTokenRecord>> {
            self.inner.list_fast_tokens(j)
        }
        fn delete_fast_token<'a>(
            &'a self,
            h: &'a [u8; 32],
        ) -> stanzad::store::StoreFuture<'a, bool> {
            self.inner.delete_fast_token(h)
        }
        fn prune_expired_fast_tokens<'a>(
            &'a self,
            n: i64,
        ) -> stanzad::store::StoreFuture<'a, usize> {
            self.inner.prune_expired_fast_tokens(n)
        }
        fn upsert_muc_room<'a>(
            &'a self,
            r: stanzad::store::MucRoom,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.upsert_muc_room(r)
        }
        fn get_muc_room<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::MucRoom>> {
            self.inner.get_muc_room(r)
        }
        fn set_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
            a: stanzad::store::MucAffiliation,
            t: i64,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.set_muc_affiliation(r, b, a, t)
        }
        fn get_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
        ) -> stanzad::store::StoreFuture<'a, stanzad::store::MucAffiliation> {
            self.inner.get_muc_affiliation(r, b)
        }
        fn append_muc_history<'a>(
            &'a self,
            e: stanzad::store::MucHistoryEntry,
        ) -> stanzad::store::StoreFuture<'a, i64> {
            self.inner.append_muc_history(e)
        }
        fn load_muc_history<'a>(
            &'a self,
            r: &'a BareJid,
            m: usize,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
            self.inner.load_muc_history(r, m)
        }
        fn put_pep_item<'a>(
            &'a self,
            i: stanzad::store::PepItem,
        ) -> stanzad::store::StoreFuture<'a, ()> {
            self.inner.put_pep_item(i)
        }
        fn get_pep_item<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
            i: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::PepItem>> {
            self.inner.get_pep_item(o, n, i)
        }
        fn list_pep_items<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
        ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::PepItem>> {
            self.inner.list_pep_items(o, n)
        }
    }

    let domain = BareJid::parse("example.com").must()?;
    let inner = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let alice_cred = sasl::derive_credential(
        &Zeroizing::new(b"alice-pass".to_vec()),
        b"0123456789abcdef",
        4096,
    )
    .must()?;
    inner.create_account(&alice, alice_cred, 1).await.must()?;

    let fail_round2 = Arc::new(AtomicBool::new(true));
    let round2_failed = Arc::new(AtomicBool::new(false));
    let store: Arc<dyn Store> = Arc::new(FailOnceRound2Store {
        inner: Arc::clone(&inner),
        fail_round2: Arc::clone(&fail_round2),
        round2_failed: Arc::clone(&round2_failed),
    });

    // Seed round 1 offline messages m-10..m-17 (8 msgs, page size 4).
    let base_ms = stanzad::store::now_epoch_ms();
    let mut r1_items = Vec::with_capacity(8);
    for i in 10..18_i64 {
        r1_items.push(OfflineEnqueueItem {
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: base_ms,
            receive_seq: 1_700_000_010_000_000 + i,
        });
    }
    inner.enqueue_offline_batch(&r1_items).await.must()?;

    let limits = SmLimits {
        max_unacked: 4,
        request_every: 1,
        ..SmLimits::default()
    };
    let sm_registry = Arc::new(SmRegistry::with_limits(limits));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_registry));
    let ctx = Arc::new(HandlerContext {
        domain,
        store: Arc::clone(&store),
        router: Arc::clone(&router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_registry)),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });
    let (acceptors, client_cfg) = make_cert_and_client_cfg()?;
    let tls_live = acceptors.direct_tls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let tls_c = tls_live.clone();
            let ctx_c = Arc::clone(&ctx);
            tokio::spawn(async move {
                stanzad::session::handle_direct_tls_connection(stream, peer, tls_c, ctx_c).await;
            });
        }
    });

    // Alice logs in with SM, sends <presence/>, receives page 1 (4 msgs), pauses before acking.
    let (mut s, _) = connect_and_auth(addr, &client_cfg, "alice", "alice-pass").await?;
    let _ = bind_and_enable_sm(&mut s, "laptop", true).await?;
    send_all(&mut s, "<presence/>").await?;
    let mut c = ProbeClient {
        s,
        raw: String::new(),
        pos: 0,
        h: 0,
        on: true,
    };
    let mut got = BTreeSet::new();
    let mut all_received = Vec::new();
    let p_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while got.len() < 4 && tokio::time::Instant::now() < p_deadline {
        let p0 = c.raw.len();
        c.read(Duration::from_millis(40), &mut got).await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    assert_eq!(got.len(), 4);

    // Mid-pagination: insert m-0..m-2 with SMALLER receive_seq so they belong to round 2.
    let mut r2_items = Vec::with_capacity(3);
    for i in 0..3_i64 {
        r2_items.push(OfflineEnqueueItem {
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!(
                "<message from='bob@example.com/d' to='alice@example.com' type='chat'><body>m-{i}</body></message>"
            ),
            created_at_ms: base_ms - 10,
            receive_seq: 1_700_000_009_000_000 + i,
        });
    }
    inner.enqueue_offline_batch(&r2_items).await.must()?;

    // Continuously ack; round 2 fails once, retries after backoff, and delivers m-0..m-2.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < 11 && tokio::time::Instant::now() < drain_deadline {
        let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
        let p0 = c.raw.len();
        c.read(Duration::from_millis(50), &mut got).await;
        all_received.extend(probe_ids(&c.raw[p0..]));
    }
    let _ = send_all(&mut c.s, &format!("<a xmlns='urn:xmpp:sm:3' h='{}'/>", c.h)).await;
    let db_clear_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !inner.list_offline(&alice).await.must()?.is_empty()
        && tokio::time::Instant::now() < db_clear_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        round2_failed.load(Ordering::Acquire),
        "test must have exercised the transient round 2 read error path"
    );
    assert_eq!(
        all_received,
        vec![10, 11, 12, 13, 14, 15, 16, 17, 0, 1, 2],
        "round 2 retry must deliver all 11 messages with zero loss, zero duplicates, and exact per-round order"
    );
    assert_eq!(inner.list_offline(&alice).await.must()?.len(), 0);
    Ok(())
}
