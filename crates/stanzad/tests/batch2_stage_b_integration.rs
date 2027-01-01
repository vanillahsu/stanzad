//! Integration tests for Batch 2 Stage B
//! (Spectra change `17-batch2-stage-b-scheduling-quotas-ratelimit`).

use std::sync::Arc;
use std::time::Duration;

use stanzad::handlers::mam::MamBatcher;
use stanzad::handlers::message::handle_message;
use stanzad::handlers::push::PushDispatcher;
use stanzad::handlers::{
    HandlerContext, RuntimeServices, SessionState, XmlElement, parse_single_xml_element,
};
use stanzad::jid::{BareJid, FullJid};
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::store::{MamQuery, MemoryStore, Store};
use stanzad::test_support::{Must, MustErr};

fn parse_el(xml: &str) -> Result<XmlElement, String> {
    parse_single_xml_element(xml).ok_or_else(|| format!("invalid XML: {xml}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_offline_remote_and_nonexistent_rejected_without_mam_or_store() -> Result<(), String>
{
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let (batcher, mam_handle) = MamBatcher::spawn(
        Arc::clone(&store) as Arc<dyn Store>,
        64,
        10,
        Duration::from_millis(10),
    );
    let (push_disp, mut push_rx) = PushDispatcher::new(64);

    let alice = FullJid::parse("alice@example.com/a1").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let nobody = BareJid::parse("nobody@example.com").must()?;
    let remote = BareJid::parse("x@other-server.org").must()?;

    let cred = sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
    store
        .create_account(&alice.to_bare(), cred.clone(), 1)
        .await
        .must()?;
    store.create_account(&bob, cred, 1).await.must()?;
    push_disp.enable(
        nobody.clone(),
        BareJid::parse("push.example.com").must()?,
        "n1".into(),
    );

    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            mam_batcher: Some(batcher),
            push: Some(Arc::new(push_disp)),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: Some("muc.example.com".to_string()),
    };
    let state = SessionState::new(alice, 1);

    // 1. Remote domain without S2S -> remote-server-not-found (cancel), not stored, no MAM.
    let m_remote = parse_el(
        "<message xmlns='jabber:client' to='x@other-server.org' type='chat' id='rem-1'>\
         <body>hi remote</body></message>",
    )?;
    let r_remote = handle_message(&ctx, &state, &m_remote).await;
    assert_eq!(
        r_remote.len(),
        1,
        "remote domain without S2S must return error reply, got: {r_remote:?}"
    );
    assert!(
        r_remote[0].contains("remote-server-not-found")
            && r_remote[0].contains("type=\"cancel\"")
            && r_remote[0].contains("id=\"rem-1\"")
            && r_remote[0].contains("from=\"x@other-server.org\""),
        "unexpected remote error reply: {}",
        r_remote[0]
    );
    assert!(store.list_offline(&remote).await.must()?.is_empty());

    // 2. Local nonexistent account -> service-unavailable (cancel), not stored, no MAM, no push.
    let m_nobody = parse_el(
        "<message xmlns='jabber:client' to='nobody@example.com' type='chat' id='nob-1'>\
         <body>hi nobody</body></message>",
    )?;
    let r_nobody = handle_message(&ctx, &state, &m_nobody).await;
    assert_eq!(
        r_nobody.len(),
        1,
        "nonexistent local account must return service-unavailable, got: {r_nobody:?}"
    );
    assert!(
        r_nobody[0].contains("service-unavailable")
            && r_nobody[0].contains("type=\"cancel\"")
            && r_nobody[0].contains("id=\"nob-1\"")
            && r_nobody[0].contains("from=\"nobody@example.com\""),
        "unexpected nonexistent account reply: {}",
        r_nobody[0]
    );
    assert!(store.list_offline(&nobody).await.must()?.is_empty());
    assert!(
        push_rx.try_recv().is_err(),
        "rejected message must not push"
    );

    drop(ctx);
    mam_handle.await.must()?;

    let nobody_mam = store
        .query_mam(&MamQuery {
            owner_jid: nobody,
            with: None,
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 10,
        })
        .await
        .must()?;
    assert!(
        nobody_mam.messages.is_empty(),
        "rejected message must NOT be archived in recipient MAM: {:?}",
        nobody_mam.messages
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_offline_quota_rejects_new_inbound_but_allows_sm_persist() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let (batcher, mam_handle) = MamBatcher::spawn(
        Arc::clone(&store) as Arc<dyn Store>,
        64,
        10,
        Duration::from_millis(10),
    );
    let alice = FullJid::parse("alice@example.com/a1").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
    store
        .create_account(&alice.to_bare(), cred.clone(), 1)
        .await
        .must()?;
    store.create_account(&bob, cred, 1).await.must()?;

    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            mam_batcher: Some(batcher),
            offline_max_per_user: 3,
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    };
    let state = SessionState::new(alice, 1);

    // First 3 messages succeed.
    for i in 0..3 {
        let m = parse_el(&format!(
            "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='ok-{i}'>\
             <body>msg-{i}</body></message>"
        ))?;
        let r = handle_message(&ctx, &state, &m).await;
        assert!(r.is_empty(), "msg {i} should succeed: {r:?}");
    }
    assert_eq!(store.count_offline(&bob).await.must()?, 3);

    // 4th regular message rejected with cancel + service-unavailable, not stored, no MAM.
    let m4 = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='over-1'>\
         <body>overflow</body></message>",
    )?;
    let r4 = handle_message(&ctx, &state, &m4).await;
    assert_eq!(r4.len(), 1);
    assert!(
        r4[0].contains("service-unavailable")
            && r4[0].contains("type=\"cancel\"")
            && r4[0].contains("id=\"over-1\""),
        "expected cancel service-unavailable, got: {}",
        r4[0]
    );
    assert_eq!(store.count_offline(&bob).await.must()?, 3);

    // Receipt over quota must NOT bounce an error (avoid loops).
    let rcpt = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='rcpt-over'>\
         <received xmlns='urn:xmpp:receipts' id='ok-0'/></message>",
    )?;
    assert!(handle_message(&ctx, &state, &rcpt).await.is_empty());
    assert_eq!(store.count_offline(&bob).await.must()?, 3);

    // Already-accepted SM session persistence MUST bypass offline quota!
    let bob_full = FullJid::parse("bob@example.com/phone").must()?;
    let (mut sm_sess, _) = stanzad::handlers::sm::SmSession::enable_with_limits(
        bob_full,
        true,
        stanzad::handlers::sm::SmLimits::default(),
    )
    .must()?;
    sm_sess.force_push_pending(stanzad::handlers::sm::SmOutboundEntry::new(
        "<message from='alice@example.com/a1' to='bob@example.com/phone' type='chat'><body>sm-persist</body></message>".into(),
        BareJid::parse("alice@example.com").must()?,
        100,
        None,
    ));
    let persisted =
        stanzad::handlers::sm::persist_session_to_offline(store.as_ref(), &mut sm_sess, None)
            .await
            .must()?;
    assert_eq!(persisted, 1);
    assert_eq!(store.count_offline(&bob).await.must()?, 4);

    drop(ctx);
    mam_handle.await.must()?;
    let bob_mam = store
        .query_mam(&MamQuery {
            owner_jid: bob,
            with: None,
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 10,
        })
        .await
        .must()?;
    assert_eq!(
        bob_mam.messages.len(),
        3,
        "only the 3 accepted messages should appear in Bob's MAM"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_muc_history_trim_and_batched_ttl_cleanup() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let muc = stanzad::handlers::muc::MucManager::new();
    let room = BareJid::parse("room@muc.example.com").must()?;
    let owner = BareJid::parse("alice@example.com").must()?;
    muc.create_room(store.as_ref(), &room, "Room", &owner, 3)
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &owner, "alice")
        .await
        .must()?;

    for i in 0..5 {
        let el = parse_el(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='h-{i}'><body>msg-{i}</body></message>"
        ))?;
        let _ = muc
            .broadcast_groupchat(store.as_ref(), &room, &owner, &el, 500)
            .await
            .must()?;
    }
    let hist = store.load_muc_history(&room, 50).await.must()?;
    assert_eq!(
        hist.len(),
        3,
        "MUC history must evict oldest beyond max_history=3"
    );
    assert!(hist[0].stanza_xml.contains("msg-2"));
    assert!(hist[2].stanza_xml.contains("msg-4"));

    // Batched TTL cleanup with deterministic Rust-computed cutoff_ms.
    let bob = BareJid::parse("bob@example.com").must()?;
    let now_ms: i64 = 1_800_000_000_000;
    let old_ms = now_ms - 10 * 86_400_000;
    let fresh_ms = now_ms - 1_000;
    for i in 0..5 {
        store
            .enqueue_offline(
                &bob,
                &owner,
                format!("<message><body>old-{i}</body></message>"),
                old_ms,
            )
            .await
            .must()?;
    }
    store
        .enqueue_offline(
            &bob,
            &owner,
            "<message><body>fresh</body></message>".into(),
            fresh_ms,
        )
        .await
        .must()?;

    let cfg = stanzad::config::RetentionConfig {
        offline_ttl_days: 7,
        cleanup_batch_size: 2,
        ..stanzad::config::RetentionConfig::default()
    };
    let (off_pruned, mam_pruned, muc_pruned) =
        stanzad::store::run_retention_cleanup_pass(store.as_ref(), &cfg, now_ms)
            .await
            .must()?;
    assert_eq!(off_pruned, 5);
    assert_eq!(mam_pruned, 0);
    assert_eq!(muc_pruned, 0);
    assert_eq!(store.count_offline(&bob).await.must()?, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 4: Query priority (4:1 fair interleaving) & Non-SM paged catch-up
// ---------------------------------------------------------------------------

async fn ws_send_masked(s: &mut tokio::net::TcpStream, text: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let p = text.as_bytes();
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    let mut out = vec![0x81_u8];
    if p.len() <= 125 {
        out.push(0x80 | u8::try_from(p.len()).must()?);
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&u16::try_from(p.len()).must()?.to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in p.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    s.write_all(&out).await.must()?;
    s.flush().await.must()?;
    Ok(())
}

async fn ws_login_alice(
    ctx: Arc<HandlerContext>,
    enable_sm: bool,
) -> Result<(tokio::net::TcpStream, tokio::task::JoinHandle<()>), String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let srv_handle = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            stanzad::ws::handle_ws_connection(tcp, "/xmpp-websocket", ctx).await;
        }
    });

    let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
    let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
               Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    let mut hbuf = [0_u8; 512];
    let _ = s.read(&mut hbuf).await.must()?;

    ws_send_masked(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;

    let client_nonce = "stagebnonce123456";
    let c_first_bare = format!("n=alice,r={client_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    ws_send_masked(
        &mut s,
        &format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
            BASE64.encode(c_first.as_bytes())
        ),
    )
    .await?;
    let ch_frame = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let ch_el = parse_el(&ch_frame)?;
    let s_first = String::from_utf8(BASE64.decode(ch_el.text().trim()).must()?).must()?;
    let mut combined_nonce = "";
    let mut salt_b64 = "";
    let mut iters = 0_u32;
    for part in s_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            combined_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse().must()?;
        }
    }
    let salt = BASE64.decode(salt_b64).must()?;
    let cred_c = sasl::derive_credential(b"alice-pass", &salt, iters).must()?;
    let c_final_wo = format!("c={},r={combined_nonce}", BASE64.encode(b"n,,"));
    let auth_msg = format!("{c_first_bare},{s_first},{c_final_wo}");
    let sig_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &cred_c.stored_key);
    let sig = aws_lc_rs::hmac::sign(&sig_key, auth_msg.as_bytes());
    let mut salted = [0_u8; 32];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iters).must()?,
        &salt,
        b"alice-pass",
        &mut salted,
    );
    let sk = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted);
    let mut client_key = [0_u8; 32];
    client_key.copy_from_slice(aws_lc_rs::hmac::sign(&sk, b"Client Key").as_ref());
    let mut proof = [0_u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ sig.as_ref()[i];
    }
    let c_final = format!("{c_final_wo},p={}", BASE64.encode(proof));
    ws_send_masked(
        &mut s,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(c_final.as_bytes())
        ),
    )
    .await?;
    let succ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    assert!(succ.contains("<success"));

    ws_send_masked(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    ws_send_masked(
        &mut s,
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    if enable_sm {
        ws_send_masked(&mut s, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
        let en = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        assert!(en.contains("<enabled"));
    }
    Ok((s, srv_handle))
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_query_priority_and_fair_interleaving_during_backlog() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..400_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='off-{i}'><body>b-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let sm_reg = Arc::new(stanzad::handlers::sm::SmRegistry::with_limits(
        stanzad::handlers::sm::SmLimits::default(),
    ));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            sm_registry: Some(sm_reg),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let (mut s, _srv) = ws_login_alice(ctx, true).await?;
    ws_send_masked(&mut s, "<presence/>").await?;
    // Immediately send a roster query while 400 offline messages are queued.
    ws_send_masked(
        &mut s,
        "<iq type='get' id='roster-prio'><query xmlns='jabber:iq:roster'/></iq>",
    )
    .await?;

    let mut msgs_before_roster = 0_usize;
    let mut got_roster = false;
    let mut h = 0_u32;
    for _ in 0..600 {
        let frame =
            tokio::time::timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
                .await
                .must()?
                .must()?
                .must()?;
        if frame.contains("<message") || frame.contains("<iq") || frame.contains("<presence") {
            h = h.wrapping_add(1);
        }
        if frame.contains("roster-prio") {
            got_roster = true;
            break;
        }
        if frame.contains("<message") {
            msgs_before_roster += 1;
        }
        if h.is_multiple_of(8) {
            ws_send_masked(&mut s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await?;
        }
    }
    assert!(got_roster, "expected roster-prio IQ result");
    assert!(
        msgs_before_roster < 100,
        "roster query waited behind {msgs_before_roster}/400 offline messages (expected prompt interleaving)"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_non_sm_paged_catchup_and_mid_enable_handoff() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..40_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='nsm-{i}'><body>nsm-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let sm_reg = Arc::new(stanzad::handlers::sm::SmRegistry::with_limits(
        stanzad::handlers::sm::SmLimits {
            max_unacked: 8,
            ..stanzad::handlers::sm::SmLimits::default()
        },
    ));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            sm_registry: Some(sm_reg),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    // Login WITHOUT SM, start catch-up, then send `<enable/>` mid-catch-up.
    let (mut s, _srv) = ws_login_alice(ctx, false).await?;
    ws_send_masked(&mut s, "<presence/>").await?;

    let mut seen = std::collections::BTreeSet::new();
    let mut dupes = 0_usize;
    let mut sm_on = false;
    let mut h = 0_u32;
    let mut sent_enable = false;

    for _ in 0..200 {
        let Ok(Ok(Some(frame))) = tokio::time::timeout(
            Duration::from_millis(400),
            stanzad::ws::read_text_frame(&mut s),
        )
        .await
        else {
            break;
        };
        if frame.contains("<enabled") {
            sm_on = true;
            continue;
        }
        if sm_on
            && (frame.contains("<message") || frame.contains("<iq") || frame.contains("<presence"))
        {
            h = h.wrapping_add(1);
            ws_send_masked(&mut s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await?;
        }
        if let Some(pos) = frame.find("<body>nsm-") {
            let tail = &frame[pos + "<body>nsm-".len()..];
            if let Some(end) = tail.find("</body>")
                && let Ok(n) = tail[..end].parse::<usize>()
                && !seen.insert(n)
            {
                dupes += 1;
            }
        }
        if !sent_enable && seen.len() >= 5 {
            sent_enable = true;
            ws_send_masked(&mut s, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
        }
        if seen.len() == 40 && sm_on {
            break;
        }
    }

    assert!(sm_on, "mid-catch-up <enable/> must succeed");
    assert_eq!(seen.len(), 40, "all 40 messages must arrive across handoff");
    assert_eq!(
        dupes, 0,
        "no duplicate messages across non-SM -> SM handoff"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(store.count_offline(&alice).await.must()?, 0);
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 5: Anti-enumeration dummy SCRAM, DB error refund, and WS rate limit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_anti_enumeration_dummy_challenge_and_rate_limit() -> Result<(), String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let store = Arc::new(MemoryStore::new());
    let limiter = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 10,
            ip_window_secs: 60,
            pair_max_failures: 2,
            pair_window_secs: 300,
            max_entries: 64,
        },
    ));
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store,
        router: Arc::new(Router::new()),
        services: RuntimeServices {
            auth_rate_limiter: Some(Arc::clone(&limiter)),
            dummy_salt_secret: zeroize::Zeroizing::new(
                b"persistent-test-secret-0123456789".to_vec(),
            ),
            dummy_scram_iterations: 4096,
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    // Helper: open WS from explicit peer IP and attempt auth for nonexistent user.
    async fn attempt_ghost_ws(
        ctx: Arc<HandlerContext>,
        peer: std::net::SocketAddr,
    ) -> Result<String, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                stanzad::ws::handle_ws_connection_with_peer(tcp, peer, "/xmpp-websocket", ctx)
                    .await;
            }
        });
        let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
        let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                   Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
        s.write_all(req.as_bytes()).await.must()?;
        let mut hbuf = [0_u8; 512];
        let _ = s.read(&mut hbuf).await.must()?;
        ws_send_masked(
            &mut s,
            "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
        )
        .await?;
        let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        let auth_b64 = BASE64.encode(b"n,,n=ghost,r=nonce12345678");
        ws_send_masked(
            &mut s,
            &format!(
                "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{auth_b64}</auth>"
            ),
        )
        .await?;
        let reply = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        Ok(reply)
    }

    let ip_a: std::net::SocketAddr = "203.0.113.10:12345".parse().must()?;
    let ip_b: std::net::SocketAddr = "203.0.113.20:12345".parse().must()?;

    // Attempts 1 & 2 from IP A receive identical deterministic dummy SCRAM challenges (same salt!).
    let ch1 = attempt_ghost_ws(Arc::clone(&ctx), ip_a).await?;
    let ch2 = attempt_ghost_ws(Arc::clone(&ctx), ip_a).await?;
    assert!(
        ch1.contains("<challenge"),
        "nonexistent account must return dummy <challenge>, got: {ch1}"
    );
    assert!(ch2.contains("<challenge"));
    let decode_salt = |frame: &str| -> Result<String, String> {
        let el = parse_el(frame)?;
        let txt = String::from_utf8(BASE64.decode(el.text().trim()).must()?).must()?;
        let s = txt
            .split(',')
            .find_map(|p| p.strip_prefix("s="))
            .ok_or_else(|| "missing salt".to_string())?;
        Ok(s.to_string())
    };
    assert_eq!(
        decode_salt(&ch1)?,
        decode_salt(&ch2)?,
        "dummy salt must be deterministic"
    );

    // Attempt 3 from IP A hits pair_max_failures=2 -> temporary-auth-failure!
    let ch3 = attempt_ghost_ws(Arc::clone(&ctx), ip_a).await?;
    assert!(
        ch3.contains("temporary-auth-failure"),
        "rate-limited attempt must return temporary-auth-failure, got: {ch3}"
    );
    assert_eq!(limiter.rate_limited_total(), 1);

    // Attempt from IP B is NOT locked out!
    let ch_b = attempt_ghost_ws(Arc::clone(&ctx), ip_b).await?;
    assert!(
        ch_b.contains("<challenge"),
        "different IP must not be locked out by IP A's failures, got: {ch_b}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 6: HTTP Upload signing (no <header name='Content-Type'>), SVG exclusion,
//         and A+B GET URL modes
// ---------------------------------------------------------------------------

#[test]
fn stage_b_http_upload_signing_svg_exclusion_and_get_modes() -> Result<(), String> {
    let mut cfg = stanzad::config::HttpUploadConfig {
        enabled: true,
        endpoint: "https://s3.example.com".to_string(),
        bucket: "uploads".to_string(),
        region: "us-east-1".to_string(),
        access_key: "AKIAEXAMPLE".to_string(),
        secret_key: "secret-example-key".to_string(),
        max_file_bytes: 1024 * 1024,
        put_url_ttl_secs: 300,
        get_url_ttl_secs: 604_800,
        public_get_base_url: None,
        url_ttl_secs: None,
        allowed_mime_prefixes: vec!["image/".to_string(), "application/octet-stream".to_string()],
    };

    // 1. Valid PNG: PUT signs content-length + content-type, omits <header name="Content-Type">,
    //    GET uses 604800s TTL.
    let req_png = parse_el(
        "<iq xmlns='jabber:client' type='get' id='u1'>\
         <request xmlns='urn:xmpp:http:upload:0' filename='pic.png' size='2048' content-type='image/png'/></iq>",
    )?;
    let resp = stanzad::handlers::http_upload::handle_upload_request(
        &cfg,
        Some("u1"),
        "example.com",
        "alice@example.com/a1",
        &req_png,
        "20260601T120000Z",
        "20260601",
    )
    .must()?;
    assert!(
        !resp.contains("<header"),
        "XEP-0363 <put> must NOT emit <header name='Content-Type'>: {resp}"
    );
    assert!(
        resp.contains("content-length%3Bcontent-type%3Bhost"),
        "PUT URL must sign content-length and content-type: {resp}"
    );
    assert!(
        resp.contains("X-Amz-Expires=300") && resp.contains("X-Amz-Expires=604800"),
        "PUT must use 300s and GET must use 604800s: {resp}"
    );

    // 2. SVG rejected by default even when `image/` is allowed.
    let req_svg = parse_el(
        "<iq xmlns='jabber:client' type='get' id='u2'>\
         <request xmlns='urn:xmpp:http:upload:0' filename='x.svg' size='100' content-type='image/svg+xml'/></iq>",
    )?;
    let svg_resp = stanzad::handlers::http_upload::handle_upload_request(
        &cfg,
        Some("u2"),
        "example.com",
        "alice@example.com/a1",
        &req_svg,
        "20260601T120000Z",
        "20260601",
    )
    .must()?;
    assert!(
        svg_resp.contains("not-acceptable"),
        "image/svg+xml must be rejected by default: {svg_resp}"
    );

    // 3. Omitted content-type defaults to application/octet-stream and succeeds.
    let req_default_ct = parse_el(
        "<iq xmlns='jabber:client' type='get' id='u3'>\
         <request xmlns='urn:xmpp:http:upload:0' filename='data.bin' size='128'/></iq>",
    )?;
    let bin_resp = stanzad::handlers::http_upload::handle_upload_request(
        &cfg,
        Some("u3"),
        "example.com",
        "alice@example.com/a1",
        &req_default_ct,
        "20260601T120000Z",
        "20260601",
    )
    .must()?;
    assert!(bin_resp.contains("<slot"));

    // 4. Mode B (`public_get_base_url`): GET is unsigned public URL with random prefix.
    cfg.public_get_base_url = Some("https://cdn.example.com/files".to_string());
    let pub_resp = stanzad::handlers::http_upload::handle_upload_request(
        &cfg,
        Some("u4"),
        "example.com",
        "alice@example.com/a1",
        &req_png,
        "20260601T120000Z",
        "20260601",
    )
    .must()?;
    assert!(
        pub_resp.contains("<get url=\"https://cdn.example.com/files/")
            && !pub_resp.contains("https://cdn.example.com/files/pic.png"),
        "public GET URL must use configured base URL with random slot prefix: {pub_resp}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Change 17 Round 2 RED -> GREEN tests (A.1 – A.6)
// ---------------------------------------------------------------------------

#[test]
fn stage_b_r2_rate_limit_ipv4_mapped_and_100_valid_logins() -> Result<(), String> {
    let lim = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 20,
            ip_window_secs: 60,
            pair_max_failures: 5,
            pair_window_secs: 300,
            max_entries: 64,
        },
    ));
    let now = std::time::Instant::now();

    // A.1: 100 consecutive valid logins from same IP must all succeed.
    let ip: std::net::IpAddr = "198.51.100.1".parse().must()?;
    for i in 0..100 {
        let guard = lim
            .try_reserve(ip, "alice@example.com", now)
            .map_err(|t| format!("valid login #{i} unexpectedly rate-limited: {t:?}"))?;
        if let Some(g) = guard {
            g.record_success();
        }
    }

    // A.1: 19 failures + 1 success + 1 failure => 20 failures total => next attempt blocked.
    let ip2: std::net::IpAddr = "198.51.100.2".parse().must()?;
    for i in 0..19 {
        let g = lim
            .try_reserve(ip2, &format!("u{i}@example.com"), now)
            .map_err(|t| format!("fail #{i} unexpected: {t:?}"))?;
        drop(g); // Drop settles as failure.
    }
    let good_guard = lim
        .try_reserve(ip2, "good@example.com", now)
        .map_err(|t| format!("good login unexpected: {t:?}"))?;
    if let Some(g) = good_guard {
        g.record_success();
    }
    drop(
        lim.try_reserve(ip2, "lastfail@example.com", now)
            .map_err(|t| format!("20th fail unexpected: {t:?}"))?,
    );
    assert_eq!(
        lim.try_reserve(ip2, "blocked@example.com", now)
            .must_err()?,
        stanzad::auth::RateLimitTier::Ip
    );

    // A.2: IPv4-mapped IPv6 addresses must be canonicalized to distinct IPv4 buckets.
    let mapped_a: std::net::IpAddr = "::ffff:198.51.100.7".parse().must()?;
    let mapped_b: std::net::IpAddr = "::ffff:203.0.113.9".parse().must()?;
    for i in 0..20 {
        drop(
            lim.try_reserve(mapped_a, &format!("m{i}@example.com"), now)
                .ok(),
        );
    }
    assert_eq!(
        lim.try_reserve(mapped_a, "m20@example.com", now)
            .must_err()?,
        stanzad::auth::RateLimitTier::Ip
    );
    assert!(
        lim.try_reserve(mapped_b, "other@example.com", now).is_ok(),
        "unrelated IPv4-mapped IPv6 address must NOT share bucket with ::ffff:198.51.100.7"
    );

    // A.2: TrustedProxies must match ::ffff:127.0.0.1 against 127.0.0.1/32.
    let tp = stanzad::proxy_proto::TrustedProxies::parse(&["127.0.0.1/32".to_string()]).must()?;
    assert!(
        tp.is_trusted("::ffff:127.0.0.1".parse().must()?),
        "TrustedProxies must recognize IPv4-mapped IPv6 loopback"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_non_sm_query_interleaving_during_backlog() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..300_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='nsm-q-{i}'><body>b-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services: RuntimeServices::default(),
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    // Non-SM login: send <presence/> then immediately query roster.
    let (mut s, _srv) = ws_login_alice(ctx, false).await?;
    ws_send_masked(&mut s, "<presence/>").await?;
    ws_send_masked(
        &mut s,
        "<iq type='get' id='non-sm-roster'><query xmlns='jabber:iq:roster'/></iq>",
    )
    .await?;

    let mut msgs_before_roster = 0_usize;
    let mut got_roster = false;
    for _ in 0..400 {
        let frame =
            tokio::time::timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
                .await
                .must()?
                .must()?
                .must()?;
        if frame.contains("non-sm-roster") {
            got_roster = true;
            break;
        }
        if frame.contains("<message") {
            msgs_before_roster += 1;
        }
    }
    assert!(got_roster, "expected non-sm-roster IQ result");
    assert!(
        msgs_before_roster < 100,
        "non-SM roster query waited behind {msgs_before_roster}/300 offline messages"
    );
    Ok(())
}

struct FailingOfflineStore;

impl Store for FailingOfflineStore {
    fn create_account<'a>(
        &'a self,
        _: &'a BareJid,
        _: stanzad::sasl::ScramCredential,
        _: i64,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn get_account<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn update_password<'a>(
        &'a self,
        _: &'a BareJid,
        _: stanzad::sasl::ScramCredential,
        _: i64,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn upsert_roster_item<'a>(
        &'a self,
        _: &'a BareJid,
        _: stanzad::store::RosterItem,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn list_roster<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::RosterItem>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn delete_roster_item<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, bool> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn enqueue_offline<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a BareJid,
        _: String,
        _: i64,
    ) -> stanzad::store::StoreFuture<'a, i64> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn enqueue_offline_batch<'a>(
        &'a self,
        _: &'a [stanzad::store::OfflineEnqueueItem],
    ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn drain_offline<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn list_offline<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn delete_offline_ids<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a [i64],
    ) -> stanzad::store::StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn append_mam_batch<'a>(
        &'a self,
        _: Vec<stanzad::store::MamMessage>,
    ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn query_mam<'a>(
        &'a self,
        _: &'a MamQuery,
    ) -> stanzad::store::StoreFuture<'a, stanzad::store::MamPage> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn store_fast_token<'a>(
        &'a self,
        _: stanzad::store::FastTokenRecord,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn list_fast_tokens<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::FastTokenRecord>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn delete_fast_token<'a>(&'a self, _: &'a [u8; 32]) -> stanzad::store::StoreFuture<'a, bool> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn prune_expired_fast_tokens<'a>(&'a self, _: i64) -> stanzad::store::StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn upsert_muc_room<'a>(
        &'a self,
        _: stanzad::store::MucRoom,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn get_muc_room<'a>(
        &'a self,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::MucRoom>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn set_muc_affiliation<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a BareJid,
        _: stanzad::store::MucAffiliation,
        _: i64,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn get_muc_affiliation<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, stanzad::store::MucAffiliation> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn append_muc_history<'a>(
        &'a self,
        _: stanzad::store::MucHistoryEntry,
    ) -> stanzad::store::StoreFuture<'a, i64> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn load_muc_history<'a>(
        &'a self,
        _: &'a BareJid,
        _: usize,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn put_pep_item<'a>(
        &'a self,
        _: stanzad::store::PepItem,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn get_pep_item<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a str,
        _: &'a str,
    ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::PepItem>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
    fn list_pep_items<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a str,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::PepItem>> {
        Box::pin(std::future::ready(Err(
            stanzad::store::StoreError::Backend("db down".into()),
        )))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_db_error_returns_wait_internal_server_error() -> Result<(), String> {
    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::new(FailingOfflineStore),
        router: Arc::new(Router::new()),
        services: RuntimeServices::default(),
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    };
    let alice = FullJid::parse("alice@example.com/a1").must()?;
    let state = SessionState::new(alice, 1);
    let m = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='dbfail-1'>\
         <body>hi</body></message>",
    )?;
    let replies = handle_message(&ctx, &state, &m).await;
    assert_eq!(replies.len(), 1);
    assert!(
        replies[0].contains("type=\"wait\"") && replies[0].contains("internal-server-error"),
        "DB read/write error must return wait + internal-server-error, got: {}",
        replies[0]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_muc_history_config_cap_enforced() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let room = BareJid::parse("caproom@conference.example.com").must()?;
    let muc = Arc::new(stanzad::handlers::muc::MucManager::new());
    // Room itself allows 50, but server config caps MUC history at 5.
    muc.create_room(store.as_ref(), &room, "Cap Room", &alice, 50)
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &alice, "alice")
        .await
        .must()?;

    let services = RuntimeServices {
        muc: Some(Arc::clone(&muc)),
        muc_history_max_per_room: 5,
        ..RuntimeServices::default()
    };
    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: Some("conference.example.com".to_string()),
    };
    let state = SessionState::new(FullJid::parse("alice@example.com/a1").must()?, 1);

    for i in 0..10 {
        let el = parse_el(&format!(
            "<message xmlns='jabber:client' to='caproom@conference.example.com' type='groupchat' id='g{i}'>\
             <body>msg-{i}</body></message>"
        ))?;
        let _ = handle_message(&ctx, &state, &el).await;
    }

    let hist = store.load_muc_history(&room, 100).await.must()?;
    assert_eq!(
        hist.len(),
        5,
        "muc_history_max_per_room=5 must cap room history even when room.max_history=50 (got {})",
        hist.len()
    );
    assert!(hist[0].stanza_xml.contains("msg-5"));
    assert!(hist[4].stanza_xml.contains("msg-9"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_mam_max_per_user_and_hiqlite_retention() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    // Pick free ephemeral ports for single-node HiqliteStore.
    let raft_l = std::net::TcpListener::bind("127.0.0.1:0").must()?;
    let api_l = std::net::TcpListener::bind("127.0.0.1:0").must()?;
    let raft_port = raft_l.local_addr().must()?.port();
    let api_port = api_l.local_addr().must()?.port();
    drop(raft_l);
    drop(api_l);

    let store = stanzad::store::HiqliteStore::start_single_node(
        dir.path(),
        &format!("127.0.0.1:{raft_port}"),
        &format!("127.0.0.1:{api_port}"),
        "test-raft-secret-0123456789abcdef".to_string(),
        "test-api-secret-0123456789abcdef".to_string(),
    )
    .await
    .must()?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let room = BareJid::parse("hqroom@conference.example.com").must()?;

    let now_ms = 1_800_000_000_000_i64;
    let old_ms = now_ms - 10 * 86_400_000_i64;

    // 1. Offline: 4 old + 2 fresh
    for i in 0..4 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!("<message>old-{i}</message>"),
                old_ms + i,
            )
            .await
            .must()?;
    }
    for i in 0..2 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!("<message>new-{i}</message>"),
                now_ms + i,
            )
            .await
            .must()?;
    }

    // 2. MAM: 15 fresh messages for alice
    let mut mam_batch = Vec::new();
    for i in 0..15_i64 {
        mam_batch.push(stanzad::store::MamMessage {
            id: 0,
            stanza_id: format!("hq-mam-{i}"),
            owner_jid: alice.clone(),
            peer_jid: bob.clone(),
            direction: "in".to_string(),
            stanza_xml: format!("<message id='m{i}'><body>mam-{i}</body></message>"),
            created_at_ms: now_ms + i,
        });
    }
    store.append_mam_batch(mam_batch).await.must()?;

    // 3. MUC history: 10 entries
    for i in 0..10_i64 {
        store
            .append_muc_history(stanzad::store::MucHistoryEntry {
                id: 0,
                room_jid: room.clone(),
                sender_nick: "alice".to_string(),
                sender_jid: alice.clone(),
                stanza_xml: format!("<message>muc-{i}</message>"),
                created_at_ms: now_ms + i,
            })
            .await
            .must()?;
    }

    let rcfg = stanzad::config::RetentionConfig {
        offline_ttl_days: 5,
        mam_max_per_user: 5,
        cleanup_batch_size: 4,
        ..stanzad::config::RetentionConfig::default()
    };
    let (off_del, mam_del, _muc_del) =
        stanzad::store::run_retention_cleanup_pass(&store, &rcfg, now_ms)
            .await
            .must()?;
    assert_eq!(
        off_del, 4,
        "4 expired offline rows must be pruned in HiqliteStore"
    );
    assert_eq!(store.count_offline(&alice).await.must()?, 2);

    assert_eq!(
        mam_del, 10,
        "mam_max_per_user=5 must prune 10 oldest MAM rows in HiqliteStore (got {mam_del})"
    );
    let remaining = store
        .query_mam(&stanzad::store::MamQuery {
            owner_jid: alice.clone(),
            with: None,
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 100,
        })
        .await
        .must()?;
    assert_eq!(remaining.messages.len(), 5);
    assert_eq!(remaining.messages[0].stanza_id, "hq-mam-10");
    assert_eq!(remaining.messages[4].stanza_id, "hq-mam-14");

    let trimmed_muc = store.trim_muc_history_excess(&room, 4, 3).await.must()?;
    assert_eq!(trimmed_muc, 3);
    let trimmed_muc2 = store.trim_muc_history_excess(&room, 4, 3).await.must()?;
    assert_eq!(trimmed_muc2, 3);
    assert_eq!(store.load_muc_history(&room, 50).await.must()?.len(), 4);

    store.shutdown().await.must()?;
    Ok(())
}

fn build_proxy_v2_ipv4(src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    buf.extend_from_slice(&stanzad::proxy_proto::V2_SIGNATURE);
    buf.push(0x21); // version 2, PROXY command
    buf.push(0x11); // AF_INET + STREAM
    buf.extend_from_slice(&12_u16.to_be_bytes());
    buf.extend_from_slice(&src_ip);
    buf.extend_from_slice(&dst_ip);
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf
}

async fn ws_attempt_scram_on_stream(
    s: &mut tokio::net::TcpStream,
    username: &str,
    password: &str,
) -> Result<String, String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
               Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    let mut hbuf = [0_u8; 512];
    let n = s.read(&mut hbuf).await.must()?;
    if n == 0 {
        return Err("connection closed during WS upgrade".to_string());
    }

    ws_send_masked(
        s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(s).await.must()?.must()?;

    let client_nonce = "r2wsnonce123456";
    let c_first_bare = format!("n={username},r={client_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    ws_send_masked(
        s,
        &format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
            BASE64.encode(c_first.as_bytes())
        ),
    )
    .await?;
    let ch_frame = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    if ch_frame.contains("<failure") {
        return Ok(ch_frame);
    }
    let ch_el = parse_el(&ch_frame)?;
    let s_first = String::from_utf8(BASE64.decode(ch_el.text().trim()).must()?).must()?;
    let mut combined_nonce = "";
    let mut salt_b64 = "";
    let mut iters = 0_u32;
    for part in s_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            combined_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse().must()?;
        }
    }
    let salt = BASE64.decode(salt_b64).must()?;
    let cred_c = sasl::derive_credential(password.as_bytes(), &salt, iters).must()?;
    let c_final_wo = format!("c={},r={combined_nonce}", BASE64.encode(b"n,,"));
    let auth_msg = format!("{c_first_bare},{s_first},{c_final_wo}");
    let sig_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &cred_c.stored_key);
    let sig = aws_lc_rs::hmac::sign(&sig_key, auth_msg.as_bytes());
    let mut salted = [0_u8; 32];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iters).must()?,
        &salt,
        password.as_bytes(),
        &mut salted,
    );
    let ck_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted);
    let client_key = aws_lc_rs::hmac::sign(&ck_key, b"Client Key");
    let proof: Vec<u8> = client_key
        .as_ref()
        .iter()
        .zip(sig.as_ref().iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let c_final = format!("{c_final_wo},p={}", BASE64.encode(&proof));
    ws_send_masked(
        s,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(c_final.as_bytes())
        ),
    )
    .await?;
    let res = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    Ok(res)
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_ws_listener_proxy_protocol_v2_and_metrics() -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    store
        .create_account(
            &alice,
            sasl::generate_credential(b"alice-pass", 4096).must()?,
            1,
        )
        .await
        .must()?;

    let metrics = stanzad::metrics::MetricsRegistry::new();
    let readiness = stanzad::metrics::ReadinessState::new(true);
    let limiter = Arc::new(
        stanzad::auth::AuthRateLimiter::new(stanzad::config::AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 2,
            ip_window_secs: 60,
            pair_max_failures: 10,
            pair_window_secs: 300,
            max_entries: 64,
        })
        .with_metrics(metrics.clone()),
    );

    let services = RuntimeServices {
        auth_rate_limiter: Some(limiter),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    // 1. Spawn real production WS listener with PROXY protocol v2 enabled & 127.0.0.1/32 trusted.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let trusted =
        stanzad::proxy_proto::TrustedProxies::parse(&["127.0.0.1/32".to_string()]).must()?;
    let handle = stanzad::ws::spawn_ws_listener(
        listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(64)),
        true,
        trusted,
        Duration::from_secs(2),
        stop_rx,
    );

    // Fail twice as spoofed client IP 198.51.100.77.
    for _ in 0..2 {
        let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
        let hdr = build_proxy_v2_ipv4([198, 51, 100, 77], 40001, [127, 0, 0, 1], addr.port());
        s.write_all(&hdr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "alice", "wrong-pass").await?;
        assert!(
            resp.contains("<not-authorized/>"),
            "expected not-authorized, got {resp}"
        );
    }

    // 3rd attempt from 198.51.100.77 MUST be rate-limited AND increment Prometheus metric.
    {
        let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
        let hdr = build_proxy_v2_ipv4([198, 51, 100, 77], 40002, [127, 0, 0, 1], addr.port());
        s.write_all(&hdr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "alice", "alice-pass").await?;
        assert!(
            resp.contains("<temporary-auth-failure/>"),
            "3rd attempt from 198.51.100.77 must be rate-limited, got {resp}"
        );
    }
    let prom = metrics.render_prometheus(&readiness);
    assert!(
        prom.contains("stanzad_auth_rate_limited_total 1\n"),
        "metrics endpoint must expose stanzad_auth_rate_limited_total=1, got:\n{prom}"
    );

    // Different client IP 203.0.113.88 through the SAME proxy (127.0.0.1) MUST succeed!
    {
        let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
        let hdr = build_proxy_v2_ipv4([203, 0, 113, 88], 40003, [127, 0, 0, 1], addr.port());
        s.write_all(&hdr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "alice", "alice-pass").await?;
        assert!(
            resp.contains("<success "),
            "distinct PROXY v2 client IP 203.0.113.88 must NOT be blocked by 198.51.100.77, got {resp}"
        );
    }
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

    // 2. Untrusted proxy peer (127.0.0.1 not in 10.0.0.0/8) MUST be rejected before WS upgrade.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr2 = listener2.local_addr().must()?;
    let (stop_tx2, stop_rx2) = tokio::sync::watch::channel(false);
    let untrusted =
        stanzad::proxy_proto::TrustedProxies::parse(&["10.0.0.0/8".to_string()]).must()?;
    let handle2 = stanzad::ws::spawn_ws_listener(
        listener2,
        "/xmpp-websocket".to_string(),
        ctx,
        Arc::new(tokio::sync::Semaphore::new(64)),
        true,
        untrusted,
        Duration::from_secs(2),
        stop_rx2,
    );
    {
        let mut s = tokio::net::TcpStream::connect(addr2).await.must()?;
        let hdr = build_proxy_v2_ipv4([203, 0, 113, 88], 40004, [127, 0, 0, 1], addr2.port());
        let _ = s.write_all(&hdr).await;
        let res = ws_attempt_scram_on_stream(&mut s, "alice", "alice-pass").await;
        assert!(
            res.is_err(),
            "untrusted proxy peer must be rejected before WebSocket upgrade, got: {res:?}"
        );
    }
    let _ = stop_tx2.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle2).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_tcp_and_ws_100_valid_logins_succeed() -> Result<(), String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    // Low iteration count so 200 full SCRAM-SHA-256 handshakes run in <1s.
    store
        .create_account(
            &alice,
            sasl::generate_credential(b"alice-pass", 4096).must()?,
            1,
        )
        .await
        .must()?;

    let limiter = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 20,
            ip_window_secs: 60,
            pair_max_failures: 5,
            pair_window_secs: 300,
            max_entries: 64,
        },
    ));

    let services = RuntimeServices {
        auth_rate_limiter: Some(limiter),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    // 1. 100 consecutive valid WebSocket logins from 127.0.0.1.
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = ws_listener.local_addr().must()?;
    let (ws_stop_tx, ws_stop_rx) = tokio::sync::watch::channel(false);
    let ws_handle = stanzad::ws::spawn_ws_listener(
        ws_listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(128)),
        false,
        stanzad::proxy_proto::TrustedProxies::default(),
        Duration::from_secs(2),
        ws_stop_rx,
    );
    for i in 0..100 {
        let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "alice", "alice-pass").await?;
        assert!(
            resp.contains("<success "),
            "WS valid login #{i} failed: {resp}"
        );
    }
    let _ = ws_stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;

    // 2. 100 consecutive valid direct-TLS TCP logins from 127.0.0.1.
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).must()?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let acceptors =
        stanzad::tls::TlsAcceptorSet::from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).must()?;
    let tls_live = acceptors.direct_tls;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).must()?;
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .must()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_cfg.alpn_protocols = vec![stanzad::tls::ALPN_XMPP_CLIENT.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let tcp_addr = tcp_listener.local_addr().must()?;
    let (tcp_stop_tx, mut tcp_stop_rx) = tokio::sync::watch::channel(false);
    let tcp_ctx = Arc::clone(&ctx);
    let tcp_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = tcp_stop_rx.changed() => {
                    if *tcp_stop_rx.borrow() { break; }
                }
                res = tcp_listener.accept() => {
                    if let Ok((stream, peer)) = res {
                        let t = tls_live.clone();
                        let c = Arc::clone(&tcp_ctx);
                        tokio::spawn(async move {
                            stanzad::session::handle_direct_tls_connection(stream, peer, t, c).await;
                        });
                    }
                }
            }
        }
    });

    let server_name = rustls::pki_types::ServerName::try_from("example.com".to_string()).must()?;
    for i in 0..100 {
        let tcp = tokio::net::TcpStream::connect(tcp_addr).await.must()?;
        let mut tls = connector.connect(server_name.clone(), tcp).await.must()?;
        tls.write_all(
            b"<?xml version='1.0'?><stream:stream to='example.com' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
        )
        .await
        .must()?;
        let mut buf = String::new();
        let mut tmp = [0_u8; 4096];
        while !buf.contains("</stream:features>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!("TCP login #{i}: EOF before features"));
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }

        let client_nonce = format!("tcpnonce{i:04}");
        let c_first_bare = format!("n=alice,r={client_nonce}");
        let c_first = format!("n,,{c_first_bare}");
        tls.write_all(
            format!(
                "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
                BASE64.encode(c_first.as_bytes())
            )
            .as_bytes(),
        )
        .await
        .must()?;
        buf.clear();
        while !buf.contains("</challenge>") && !buf.contains("</failure>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!("TCP login #{i}: EOF before challenge"));
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        assert!(
            buf.contains("</challenge>"),
            "TCP valid login #{i} unexpectedly rejected before challenge: {buf}"
        );
        let start = buf.find('>').must()? + 1;
        let end = buf.find("</challenge>").must()?;
        let s_first = String::from_utf8(BASE64.decode(buf[start..end].trim()).must()?).must()?;
        let mut combined_nonce = "";
        let mut salt_b64 = "";
        let mut iters = 0_u32;
        for part in s_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                combined_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iters = v.parse().must()?;
            }
        }
        let salt = BASE64.decode(salt_b64).must()?;
        let cred_c = sasl::derive_credential(b"alice-pass", &salt, iters).must()?;
        let c_final_wo = format!("c={},r={combined_nonce}", BASE64.encode(b"n,,"));
        let auth_msg = format!("{c_first_bare},{s_first},{c_final_wo}");
        let sig_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &cred_c.stored_key);
        let sig = aws_lc_rs::hmac::sign(&sig_key, auth_msg.as_bytes());
        let mut salted = [0_u8; 32];
        aws_lc_rs::pbkdf2::derive(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(iters).must()?,
            &salt,
            b"alice-pass",
            &mut salted,
        );
        let ck_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted);
        let client_key = aws_lc_rs::hmac::sign(&ck_key, b"Client Key");
        let proof: Vec<u8> = client_key
            .as_ref()
            .iter()
            .zip(sig.as_ref().iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let c_final = format!("{c_final_wo},p={}", BASE64.encode(&proof));
        tls.write_all(
            format!(
                "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
                BASE64.encode(c_final.as_bytes())
            )
            .as_bytes(),
        )
        .await
        .must()?;
        buf.clear();
        while !buf.contains("</success>") && !buf.contains("</failure>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Err(format!("TCP login #{i}: EOF before success"));
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        assert!(
            buf.contains("</success>"),
            "TCP valid login #{i} failed: {buf}"
        );
    }
    let _ = tcp_stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), tcp_handle).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r2_retention_cleanup_background_task_runs_and_stops() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;

    let mut mam_batch = Vec::new();
    for i in 0..8_i64 {
        mam_batch.push(stanzad::store::MamMessage {
            id: 0,
            stanza_id: format!("bg-mam-{i}"),
            owner_jid: alice.clone(),
            peer_jid: bob.clone(),
            direction: "in".to_string(),
            stanza_xml: format!("<message><body>bg-{i}</body></message>"),
            created_at_ms: 1_700_000_000_000 + i,
        });
    }
    store.append_mam_batch(mam_batch).await.must()?;

    let rcfg = stanzad::config::RetentionConfig {
        mam_max_per_user: 3,
        cleanup_interval_secs: 1,
        cleanup_batch_size: 4,
        ..stanzad::config::RetentionConfig::default()
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handle = stanzad::store::spawn_retention_cleanup(
        Arc::clone(&store) as Arc<dyn Store>,
        rcfg,
        stop_rx,
    );

    tokio::time::sleep(Duration::from_millis(1250)).await;
    let remaining = store
        .query_mam(&stanzad::store::MamQuery {
            owner_jid: alice.clone(),
            with: None,
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 50,
        })
        .await
        .must()?;
    assert_eq!(
        remaining.messages.len(),
        3,
        "background retention cleanup task must trim MAM to 3 rows"
    );

    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .must()?
        .must()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r3_concurrent_valid_logins_60_users_and_10_devices_ws() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    for i in 0..60 {
        let jid = BareJid::parse(&format!("user{i}@example.com")).must()?;
        store
            .create_account(&jid, sasl::generate_credential(b"pass-ok", 4096).must()?, 1)
            .await
            .must()?;
    }

    let limiter = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig::default(),
    ));
    let services = RuntimeServices {
        auth_rate_limiter: Some(limiter),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = ws_listener.local_addr().must()?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ws_handle = stanzad::ws::spawn_ws_listener(
        ws_listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(256)),
        false,
        stanzad::proxy_proto::TrustedProxies::default(),
        Duration::from_secs(2),
        stop_rx,
    );

    // 1. 60 distinct accounts logging in concurrently from the same IP -> ALL 60 must succeed.
    let mut tasks = Vec::new();
    for i in 0..60 {
        tasks.push(tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
            let resp = ws_attempt_scram_on_stream(&mut s, &format!("user{i}"), "pass-ok").await?;
            Ok::<(usize, String), String>((i, resp))
        }));
    }
    let mut ok_60 = 0_usize;
    let mut first_err = String::new();
    for t in tasks {
        let (i, resp) = t.await.must()??;
        if resp.contains("<success ") {
            ok_60 += 1;
        } else if first_err.is_empty() {
            first_err = format!("user{i} got {resp}");
        }
    }
    assert_eq!(
        ok_60, 60,
        "all 60 concurrent valid logins from same IP must succeed (got {ok_60}/60; first failure: {first_err})"
    );

    // 2. Same account, 10 devices logging in concurrently -> ALL 10 must succeed.
    let mut dev_tasks = Vec::new();
    for d in 0..10 {
        dev_tasks.push(tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
            let resp = ws_attempt_scram_on_stream(&mut s, "user0", "pass-ok").await?;
            Ok::<(usize, String), String>((d, resp))
        }));
    }
    let mut ok_10 = 0_usize;
    for t in dev_tasks {
        let (_d, resp) = t.await.must()??;
        if resp.contains("<success ") {
            ok_10 += 1;
        }
    }
    assert_eq!(
        ok_10, 10,
        "all 10 concurrent valid logins for same account must succeed (got {ok_10}/10)"
    );

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r3_concurrent_valid_logins_60_users_and_10_devices_tcp() -> Result<(), String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let store = Arc::new(MemoryStore::new());
    for i in 0..60 {
        let jid = BareJid::parse(&format!("tuser{i}@example.com")).must()?;
        store
            .create_account(&jid, sasl::generate_credential(b"pass-ok", 4096).must()?, 1)
            .await
            .must()?;
    }

    let limiter = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig::default(),
    ));
    let services = RuntimeServices {
        auth_rate_limiter: Some(limiter),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).must()?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let acceptors =
        stanzad::tls::TlsAcceptorSet::from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).must()?;
    let tls_live = acceptors.direct_tls;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).must()?;
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .must()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_cfg.alpn_protocols = vec![stanzad::tls::ALPN_XMPP_CLIENT.to_vec()];
    let connector = Arc::new(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)));

    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let tcp_addr = tcp_listener.local_addr().must()?;
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let tcp_ctx = Arc::clone(&ctx);
    let tcp_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                }
                res = tcp_listener.accept() => {
                    if let Ok((stream, peer)) = res {
                        let t = tls_live.clone();
                        let c = Arc::clone(&tcp_ctx);
                        tokio::spawn(async move {
                            stanzad::session::handle_direct_tls_connection(stream, peer, t, c).await;
                        });
                    }
                }
            }
        }
    });

    async fn do_tcp_login(
        connector: Arc<tokio_rustls::TlsConnector>,
        addr: std::net::SocketAddr,
        user: String,
    ) -> Result<bool, String> {
        let server_name =
            rustls::pki_types::ServerName::try_from("example.com".to_string()).must()?;
        let tcp = tokio::net::TcpStream::connect(addr).await.must()?;
        let mut tls = connector.connect(server_name, tcp).await.must()?;
        tls.write_all(
            b"<?xml version='1.0'?><stream:stream to='example.com' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
        )
        .await
        .must()?;
        let mut buf = String::new();
        let mut tmp = [0_u8; 4096];
        while !buf.contains("</stream:features>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Ok(false);
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        let c_first_bare = format!("n={user},r=conc123456");
        let c_first = format!("n,,{c_first_bare}");
        tls.write_all(
            format!(
                "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
                BASE64.encode(c_first.as_bytes())
            )
            .as_bytes(),
        )
        .await
        .must()?;
        buf.clear();
        while !buf.contains("</challenge>") && !buf.contains("</failure>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Ok(false);
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        if !buf.contains("</challenge>") {
            return Ok(false);
        }
        let start = buf.find('>').must()? + 1;
        let end = buf.find("</challenge>").must()?;
        let s_first = String::from_utf8(BASE64.decode(buf[start..end].trim()).must()?).must()?;
        let mut combined_nonce = "";
        let mut salt_b64 = "";
        let mut iters = 0_u32;
        for part in s_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                combined_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iters = v.parse().must()?;
            }
        }
        let salt = BASE64.decode(salt_b64).must()?;
        let cred_c = sasl::derive_credential(b"pass-ok", &salt, iters).must()?;
        let c_final_wo = format!("c={},r={combined_nonce}", BASE64.encode(b"n,,"));
        let auth_msg = format!("{c_first_bare},{s_first},{c_final_wo}");
        let sig_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &cred_c.stored_key);
        let sig = aws_lc_rs::hmac::sign(&sig_key, auth_msg.as_bytes());
        let mut salted = [0_u8; 32];
        aws_lc_rs::pbkdf2::derive(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(iters).must()?,
            &salt,
            b"pass-ok",
            &mut salted,
        );
        let ck_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted);
        let client_key = aws_lc_rs::hmac::sign(&ck_key, b"Client Key");
        let proof: Vec<u8> = client_key
            .as_ref()
            .iter()
            .zip(sig.as_ref().iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let c_final = format!("{c_final_wo},p={}", BASE64.encode(&proof));
        tls.write_all(
            format!(
                "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
                BASE64.encode(c_final.as_bytes())
            )
            .as_bytes(),
        )
        .await
        .must()?;
        buf.clear();
        while !buf.contains("</success>") && !buf.contains("</failure>") {
            let n = tls.read(&mut tmp).await.must()?;
            if n == 0 {
                return Ok(false);
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        Ok(buf.contains("</success>"))
    }

    // 1. 60 distinct accounts concurrently over TCP Direct-TLS
    let mut tasks = Vec::new();
    for i in 0..60 {
        let c = Arc::clone(&connector);
        tasks.push(tokio::spawn(do_tcp_login(c, tcp_addr, format!("tuser{i}"))));
    }
    let mut ok_60 = 0_usize;
    for t in tasks {
        if t.await.must()?? {
            ok_60 += 1;
        }
    }
    assert_eq!(ok_60, 60, "all 60 concurrent TCP valid logins must succeed");

    // 2. 10 devices on same account concurrently over TCP Direct-TLS
    let mut dev_tasks = Vec::new();
    for _ in 0..10 {
        let c = Arc::clone(&connector);
        dev_tasks.push(tokio::spawn(do_tcp_login(
            c,
            tcp_addr,
            "tuser0".to_string(),
        )));
    }
    let mut ok_10 = 0_usize;
    for t in dev_tasks {
        if t.await.must()?? {
            ok_10 += 1;
        }
    }
    assert_eq!(
        ok_10, 10,
        "all 10 concurrent TCP same-account valid logins must succeed"
    );

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), tcp_handle).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_b_r3_concurrent_200_bad_challenge_abandon_and_mixed() -> Result<(), String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let store = Arc::new(MemoryStore::new());
    for i in 0..25 {
        let jid = BareJid::parse(&format!("m{i}@example.com")).must()?;
        store
            .create_account(&jid, sasl::generate_credential(b"good-pw", 4096).must()?, 1)
            .await
            .must()?;
    }

    let limiter = Arc::new(stanzad::auth::AuthRateLimiter::new(
        stanzad::config::AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 10,
            ip_window_secs: 60,
            pair_max_failures: 5,
            pair_window_secs: 300,
            max_entries: 128,
        },
    ));
    let services = RuntimeServices {
        auth_rate_limiter: Some(Arc::clone(&limiter)),
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = ws_listener.local_addr().must()?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let trusted =
        stanzad::proxy_proto::TrustedProxies::parse(&["127.0.0.1/32".to_string()]).must()?;
    let ws_handle = stanzad::ws::spawn_ws_listener(
        ws_listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(256)),
        true,
        trusted,
        Duration::from_secs(2),
        stop_rx,
    );

    // 1. 200 concurrent wrong-password logins from IP 198.51.100.50:
    //    at most ip_max_failures (10) may receive <not-authorized/> (complete verification).
    let mut bad_tasks = Vec::new();
    for i in 0..200 {
        bad_tasks.push(tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
            let hdr = build_proxy_v2_ipv4(
                [198, 51, 100, 50],
                30000 + (i as u16),
                [127, 0, 0, 1],
                ws_addr.port(),
            );
            s.write_all(&hdr).await.must()?;
            let resp =
                ws_attempt_scram_on_stream(&mut s, &format!("m{}", i % 25), "wrong-pw").await?;
            Ok::<String, String>(resp)
        }));
    }
    let mut not_auth_cnt = 0_usize;
    let mut rate_lim_cnt = 0_usize;
    for t in bad_tasks {
        let resp = t.await.must()??;
        if resp.contains("<not-authorized/>") {
            not_auth_cnt += 1;
        } else if resp.contains("<temporary-auth-failure/>") {
            rate_lim_cnt += 1;
        }
    }
    assert!(
        not_auth_cnt <= 10,
        "200 concurrent wrong passwords must complete <= 10 verifications (got {not_auth_cnt}, rate_limited={rate_lim_cnt})"
    );
    assert_eq!(not_auth_cnt + rate_lim_cnt, 200);

    // 2. Abandoning after <challenge> counts as failure and releases in_flight slot (no leak).
    let abandon_ip = [198, 51, 100, 60];
    for i in 0..3 {
        let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
        let hdr = build_proxy_v2_ipv4(abandon_ip, 41000 + i, [127, 0, 0, 1], ws_addr.port());
        s.write_all(&hdr).await.must()?;
        let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                   Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
        s.write_all(req.as_bytes()).await.must()?;
        let mut hbuf = [0_u8; 512];
        let _ = s.read(&mut hbuf).await.must()?;
        ws_send_masked(
            &mut s,
            "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
        )
        .await?;
        let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        ws_send_masked(
            &mut s,
            &format!(
                "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
                BASE64.encode(b"n,,n=m0,r=abandon123456")
            ),
        )
        .await?;
        let ch = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
        assert!(ch.contains("<challenge "), "expected challenge, got {ch}");
        // Disconnect immediately without sending <response>!
        drop(s);
    }
    // Give server a brief moment to observe EOF and drop RateLimitGuard.
    tokio::time::sleep(Duration::from_millis(80)).await;
    // 2 more failures bring pair_failures to 5 -> 6th attempt must be rate-limited!
    for i in 0..2 {
        let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
        let hdr = build_proxy_v2_ipv4(abandon_ip, 41100 + i, [127, 0, 0, 1], ws_addr.port());
        s.write_all(&hdr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "m0", "wrong-pw").await?;
        assert!(
            resp.contains("<not-authorized/>"),
            "expected not-authorized, got {resp}"
        );
    }
    {
        let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
        let hdr = build_proxy_v2_ipv4(abandon_ip, 41199, [127, 0, 0, 1], ws_addr.port());
        s.write_all(&hdr).await.must()?;
        let resp = ws_attempt_scram_on_stream(&mut s, "m0", "good-pw").await?;
        assert!(
            resp.contains("<temporary-auth-failure/>"),
            "3 abandoned challenges + 2 wrong passwords must trigger pair limit=5, got {resp}"
        );
    }

    // 3. Mixed concurrent valid + invalid logins from IP 198.51.100.70:
    //    5 wrong passwords (distinct accounts) + 15 valid logins concurrently -> all 15 valid succeed,
    //    and exactly 5 failures remain on the IP bucket (5 more failures trigger IP limit=10).
    let mix_ip = [198, 51, 100, 70];
    let mut mix_tasks = Vec::new();
    for i in 0..20 {
        let is_bad = i < 5;
        mix_tasks.push(tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(ws_addr).await.must()?;
            let hdr =
                build_proxy_v2_ipv4(mix_ip, 42000 + (i as u16), [127, 0, 0, 1], ws_addr.port());
            s.write_all(&hdr).await.must()?;
            let pw = if is_bad { "wrong-pw" } else { "good-pw" };
            let resp = ws_attempt_scram_on_stream(&mut s, &format!("m{i}"), pw).await?;
            Ok::<(bool, String), String>((is_bad, resp))
        }));
    }
    let mut mix_good_ok = 0_usize;
    let mut mix_bad_fail = 0_usize;
    for t in mix_tasks {
        let (is_bad, resp) = t.await.must()??;
        if is_bad && resp.contains("<not-authorized/>") {
            mix_bad_fail += 1;
        } else if !is_bad && resp.contains("<success ") {
            mix_good_ok += 1;
        }
    }
    assert_eq!(
        mix_good_ok, 15,
        "all 15 valid logins in mixed batch must succeed"
    );
    assert_eq!(
        mix_bad_fail, 5,
        "all 5 wrong logins in mixed batch must fail"
    );

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stage_b_single_thread_sm_query_interleaving_during_backlog() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..400_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='st-sm-{i}'><body>b-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let sm_reg = Arc::new(stanzad::handlers::sm::SmRegistry::with_limits(
        stanzad::handlers::sm::SmLimits::default(),
    ));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            sm_registry: Some(sm_reg),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let (mut s, _srv) = ws_login_alice(ctx, true).await?;
    ws_send_masked(&mut s, "<presence/>").await?;
    ws_send_masked(
        &mut s,
        "<iq type='get' id='st-sm-roster'><query xmlns='jabber:iq:roster'/></iq>",
    )
    .await?;

    let mut msgs_before_roster = 0_usize;
    let mut got_roster = false;
    let mut h = 0_u32;
    for _ in 0..600 {
        let frame =
            tokio::time::timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
                .await
                .must()?
                .must()?
                .must()?;
        if frame.contains("<message") || frame.contains("<iq") || frame.contains("<presence") {
            h = h.wrapping_add(1);
        }
        if frame.contains("st-sm-roster") {
            got_roster = true;
            break;
        }
        if frame.contains("<message") {
            msgs_before_roster += 1;
        }
        if h.is_multiple_of(8) {
            ws_send_masked(&mut s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await?;
        }
    }
    assert!(got_roster, "expected st-sm-roster IQ result");
    assert!(
        msgs_before_roster < 100,
        "single-thread SM roster query waited behind {msgs_before_roster}/400 offline messages"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stage_b_single_thread_non_sm_query_interleaving_during_backlog() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..300_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='st-nsm-{i}'><body>b-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::new(Router::new()),
        services: RuntimeServices::default(),
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let (mut s, _srv) = ws_login_alice(ctx, false).await?;
    ws_send_masked(&mut s, "<presence/>").await?;
    ws_send_masked(
        &mut s,
        "<iq type='get' id='st-nsm-roster'><query xmlns='jabber:iq:roster'/></iq>",
    )
    .await?;

    let mut msgs_before_roster = 0_usize;
    let mut got_roster = false;
    for _ in 0..400 {
        let frame =
            tokio::time::timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
                .await
                .must()?
                .must()?
                .must()?;
        if frame.contains("st-nsm-roster") {
            got_roster = true;
            break;
        }
        if frame.contains("<message") {
            msgs_before_roster += 1;
        }
    }
    assert!(got_roster, "expected st-nsm-roster IQ result");
    assert!(
        msgs_before_roster < 100,
        "single-thread non-SM roster query waited behind {msgs_before_roster}/300 offline messages"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stage_b_single_thread_500_offline_catchup_timing() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&alice, cred, 1).await.must()?;

    for i in 0..500_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message from='bob@example.com/b1' to='alice@example.com' type='chat' id='tm-{i}'><body>b-{i}</body></message>"
                ),
                1000 + i,
            )
            .await
            .must()?;
    }

    let sm_reg = Arc::new(stanzad::handlers::sm::SmRegistry::with_limits(
        stanzad::handlers::sm::SmLimits::default(),
    ));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router,
        services: RuntimeServices {
            sm_registry: Some(sm_reg),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let (mut s, _srv) = ws_login_alice(ctx, true).await?;
    let started = std::time::Instant::now();
    ws_send_masked(&mut s, "<presence/>").await?;

    let mut received = 0_usize;
    let mut h = 0_u32;
    while received < 500 {
        let frame =
            tokio::time::timeout(Duration::from_secs(5), stanzad::ws::read_text_frame(&mut s))
                .await
                .must()?
                .must()?
                .must()?;
        if frame.contains("<message") {
            received += 1;
            h = h.wrapping_add(1);
            if h.is_multiple_of(16) {
                ws_send_masked(&mut s, &format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>")).await?;
            }
        }
    }
    let elapsed = started.elapsed();
    println!("500_offline_catchup_elapsed={elapsed:?}");
    assert_eq!(received, 500);
    Ok(())
}
