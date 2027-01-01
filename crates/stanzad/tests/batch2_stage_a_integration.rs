//! Integration and behavioral regression tests for Batch 2 Stage A
//! (Spectra change `16-batch2-stage-a-interop-security`).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use stanzad::config::Config;
use stanzad::config_edit::apply_dotted_set;
use stanzad::handlers::carbons::{CarbonDirection, wrap_carbon};
use stanzad::handlers::iq::handle_iq;
use stanzad::handlers::mam::{MamBatcher, handle_mam_iq};
use stanzad::handlers::message::handle_message;
use stanzad::handlers::muc::MucManager;
use stanzad::handlers::push::PushDispatcher;
use stanzad::handlers::sm::{SmLimits, SmRegistry, SmSession, is_offline_persistable};
use stanzad::handlers::{
    HandlerContext, NS_JABBER_CLIENT, RuntimeServices, SessionState, XmlElement, XmlNode,
    parse_single_xml_element,
};
use stanzad::jid::{BareJid, FullJid};
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::store::{MamMessage, MemoryStore, Store};
use stanzad::test_support::{Must, MustErr};

fn make_ctx(
    store: Arc<MemoryStore>,
    router: Arc<Router>,
    services: RuntimeServices,
) -> Result<HandlerContext, String> {
    Ok(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store,
        router,
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: Some("muc.example.com".to_string()),
    })
}

fn parse_el(xml: &str) -> Result<XmlElement, String> {
    parse_single_xml_element(xml).ok_or_else(|| format!("failed to parse XML: {xml}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_offline_filter_and_push_policy() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let (push_disp, mut push_rx) = PushDispatcher::new(64);
    let drain_pushes =
        |rx: &mut tokio::sync::mpsc::Receiver<stanzad::handlers::push::PushEvent>| {
            let mut count = 0_usize;
            while rx.try_recv().is_ok() {
                count += 1;
            }
            count
        };

    let alice = FullJid::parse("alice@example.com/a1").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let bob_cred = sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&bob, bob_cred, 1).await.must()?;
    let push_svc = BareJid::parse("push.example.com").must()?;
    push_disp.enable(bob.clone(), push_svc, "node-1".to_string());

    let ctx = make_ctx(
        Arc::clone(&store),
        Arc::clone(&router),
        RuntimeServices {
            push: Some(Arc::new(push_disp)),
            sm_registry: Some(Arc::clone(&sm_reg)),
            ..RuntimeServices::default()
        },
    )?;
    let state = SessionState::new(alice, 1);

    // 1. Chat-state-only: MUST NOT store offline, MUST NOT push.
    let composing = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='cs1'>\
         <composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
    )?;
    assert!(!is_offline_persistable(&composing.to_xml().must()?, None));
    let _ = handle_message(&ctx, &state, &composing).await;

    // 2. XEP-0334 no-store (even with body): MUST NOT store offline, MUST NOT push.
    let nostore = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='ns1'>\
         <body>ephemeral</body><no-store xmlns='urn:xmpp:hints'/></message>",
    )?;
    assert!(!is_offline_persistable(&nostore.to_xml().must()?, None));
    let _ = handle_message(&ctx, &state, &nostore).await;

    assert_eq!(store.list_offline(&bob).await.must()?.len(), 0);
    assert_eq!(drain_pushes(&mut push_rx), 0);

    // 3. XEP-0184 delivery receipt: MUST store offline, MUST NOT push.
    let receipt = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='rc1'>\
         <received xmlns='urn:xmpp:receipts' id='orig-1'/></message>",
    )?;
    let _ = handle_message(&ctx, &state, &receipt).await;

    // 4. XEP-0333 displayed chat marker: MUST store offline, MUST NOT push.
    let marker = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='mk1'>\
         <displayed xmlns='urn:xmpp:chat-markers:0' id='orig-1'/></message>",
    )?;
    let _ = handle_message(&ctx, &state, &marker).await;

    assert_eq!(
        store.list_offline(&bob).await.must()?.len(),
        2,
        "delivery receipt and chat marker must be stored offline"
    );
    assert_eq!(
        drain_pushes(&mut push_rx),
        0,
        "delivery receipt and chat marker must NOT trigger push"
    );

    // 5. Bodyless OMEMO + chat state: MUST store offline AND trigger push.
    let omemo = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='om1'>\
         <encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='1'/><payload>AA==</payload></encrypted>\
         <active xmlns='http://jabber.org/protocol/chatstates'/></message>",
    )?;
    let _ = handle_message(&ctx, &state, &omemo).await;

    // 6. Regular body + chat state: MUST store offline AND trigger push.
    let chat = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='ch1'>\
         <body>hello</body><active xmlns='http://jabber.org/protocol/chatstates'/></message>",
    )?;
    let _ = handle_message(&ctx, &state, &chat).await;

    assert_eq!(store.list_offline(&bob).await.must()?.len(), 4);
    assert_eq!(
        drain_pushes(&mut push_rx),
        2,
        "bodyless OMEMO and body chat must both trigger push"
    );

    // 7. Hibernated SM session: receipt does NOT push, OMEMO DOES push.
    let bob_full = FullJid::parse("bob@example.com/phone").must()?;
    let (sm_sess, _) = SmSession::enable_with_limits(bob_full, true, SmLimits::default()).must()?;
    let _ = sm_reg.hibernate(sm_sess, std::time::Instant::now());
    let _ = drain_pushes(&mut push_rx);

    let _ = handle_message(&ctx, &state, &composing).await;
    let _ = handle_message(&ctx, &state, &receipt).await;
    assert_eq!(
        drain_pushes(&mut push_rx),
        0,
        "hibernated composing/receipt must NOT trigger push"
    );

    let _ = handle_message(&ctx, &state, &omemo).await;
    assert_eq!(
        drain_pushes(&mut push_rx),
        1,
        "hibernated bodyless OMEMO must trigger push"
    );

    drop(ctx);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_mam_xep0082_cursors_delay_and_xmlns() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;

    // 2026-06-01T12:00:00Z = 1_780_315_200_000 ms
    let base_ms: i64 = 1_780_315_200_000;
    let (batcher, handle) = MamBatcher::spawn(
        Arc::clone(&store) as Arc<dyn Store>,
        64,
        10,
        Duration::from_millis(10),
    );
    for i in 0..5_i64 {
        assert!(batcher.try_enqueue(MamMessage {
            id: 0,
            stanza_id: format!("stanza-uuid-{i}"),
            owner_jid: alice.clone(),
            peer_jid: bob.clone(),
            direction: "in".to_string(),
            stanza_xml: format!("<message type='chat'><body>m-{i}</body></message>"),
            created_at_ms: base_ms + i * 60_000,
        }));
    }
    drop(batcher);
    handle.await.must()?;

    let ctx = make_ctx(Arc::clone(&store), router, RuntimeServices::default())?;
    let state = SessionState::new(alice.with_resource("laptop").must()?, 1);

    // Query with XEP-0082 start (UTC Z) and end (+00:00 offset) matching indices 1..=3.
    let q1 = parse_el(
        "<iq xmlns='jabber:client' type='set' id='mam-1'>\
         <query xmlns='urn:xmpp:mam:2' queryid='q-1'>\
           <x xmlns='jabber:x:data' type='submit'>\
             <field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value></field>\
             <field var='start'><value>2026-06-01T12:01:00Z</value></field>\
             <field var='end'><value>2026-06-01T12:03:00+00:00</value></field>\
           </x>\
           <set xmlns='http://jabber.org/protocol/rsm'><max>2</max></set>\
         </query></iq>",
    )?;
    let replies = handle_mam_iq(&ctx, &state, &q1).await;
    assert_eq!(
        replies.len(),
        3,
        "expected 2 results + 1 fin, got: {replies:?}"
    );

    // Verify <delay stamp> is XEP-0082 UTC, inner <message> has xmlns="jabber:client",
    // and <result id> matches RSM <first>/<last>.
    assert!(
        replies[0].contains("stamp=\"2026-06-01T12:01:00Z\"")
            || replies[0].contains("stamp='2026-06-01T12:01:00Z'"),
        "expected XEP-0082 delay stamp, got: {}",
        replies[0]
    );
    assert!(
        replies[0].contains("<message xmlns=\"jabber:client\"")
            || replies[0].contains("<message xmlns='jabber:client'"),
        "inner MAM message must declare xmlns='jabber:client', got: {}",
        replies[0]
    );
    assert!(
        replies[2].contains("<first>stanza-uuid-1</first>")
            && replies[2].contains("<last>stanza-uuid-2</last>"),
        "RSM first/last must match <result id>, got: {}",
        replies[2]
    );

    // Paginate forward using <after>stanza-uuid-2</after>.
    let q2 = parse_el(
        "<iq xmlns='jabber:client' type='set' id='mam-2'>\
         <query xmlns='urn:xmpp:mam:2'>\
           <set xmlns='http://jabber.org/protocol/rsm'>\
             <max>2</max><after>stanza-uuid-2</after>\
           </set>\
         </query></iq>",
    )?;
    let replies2 = handle_mam_iq(&ctx, &state, &q2).await;
    assert_eq!(
        replies2.len(),
        3,
        "expected 2 results (3,4) + fin: {replies2:?}"
    );
    assert!(
        replies2[0].contains("id=\"stanza-uuid-3\"") || replies2[0].contains("id='stanza-uuid-3'")
    );

    // Unknown cursor must return item-not-found.
    let q_missing = parse_el(
        "<iq xmlns='jabber:client' type='set' id='mam-missing'>\
         <query xmlns='urn:xmpp:mam:2'>\
           <set xmlns='http://jabber.org/protocol/rsm'>\
             <after>does-not-exist</after>\
           </set>\
         </query></iq>",
    )?;
    let replies_missing = handle_mam_iq(&ctx, &state, &q_missing).await;
    assert_eq!(replies_missing.len(), 1);
    assert!(
        replies_missing[0].contains("item-not-found"),
        "unknown RSM cursor must return item-not-found, got: {}",
        replies_missing[0]
    );
    Ok(())
}

#[test]
fn stage_a_carbons_inner_message_has_jabber_client_xmlns() -> Result<(), String> {
    let raw = "<message from='alice@example.com/a1' to='bob@example.com/b1' type='chat'><body>hi</body></message>";
    let sent = wrap_carbon(
        CarbonDirection::Sent,
        "alice@example.com",
        "alice@example.com/a2",
        raw,
    )
    .must()?;
    assert!(
        sent.contains("<forwarded xmlns=\"urn:xmpp:forward:0\"><message xmlns=\"jabber:client\""),
        "Carbons inner <message> must declare xmlns='jabber:client', got: {sent}"
    );
    let recv = wrap_carbon(
        CarbonDirection::Received,
        "bob@example.com",
        "bob@example.com/b2",
        raw,
    )
    .must()?;
    assert!(
        recv.contains("<forwarded xmlns=\"urn:xmpp:forward:0\"><message xmlns=\"jabber:client\""),
        "Carbons received inner <message> must declare xmlns='jabber:client', got: {recv}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_full_jid_iq_forwarding_including_result_error_and_hibernated() -> Result<(), String>
{
    let store = Arc::new(MemoryStore::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let ctx = make_ctx(
        store,
        Arc::clone(&router),
        RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_reg)),
            ..RuntimeServices::default()
        },
    )?;

    let alice_full = FullJid::parse("alice@example.com/a1").must()?;
    let bob_full = FullJid::parse("bob@example.com/b1").must()?;
    let (alice_h, mut alice_rx) = router.register(alice_full.clone());
    let (bob_h, mut bob_rx) = router.register(bob_full.clone());

    let alice_state = SessionState::new(alice_full.clone(), alice_h.id());
    let bob_state = SessionState::new(bob_full.clone(), bob_h.id());

    // 1. Alice sends IQ get (with spoofed `from`) to Bob's full JID.
    let iq_get = parse_el(
        "<iq xmlns='jabber:client' type='get' id='jingle-1' from='spoof@example.com/x' to='bob@example.com/b1'>\
         <jingle xmlns='urn:xmpp:jingle:1' action='session-initiate'/></iq>",
    )?;
    let replies = handle_iq(&ctx, &alice_state, &iq_get).await;
    assert!(
        replies.is_empty(),
        "forwarded IQ get must not return local error: {replies:?}"
    );
    let got_on_bob = match bob_rx.try_recv().must()? {
        stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } => x,
        _ => return Err("unexpected frame".into()),
    };
    assert!(got_on_bob.contains("id=\"jingle-1\"") || got_on_bob.contains("id='jingle-1'"));
    assert!(
        got_on_bob.contains("from=\"alice@example.com/a1\"")
            || got_on_bob.contains("from='alice@example.com/a1'"),
        "server must overwrite from with sender full JID: {got_on_bob}"
    );
    assert!(got_on_bob.contains("urn:xmpp:jingle:1"));

    // 2. Bob replies with IQ result to Alice's full JID.
    let iq_res = parse_el(
        "<iq xmlns='jabber:client' type='result' id='jingle-1' to='alice@example.com/a1'>\
         <ok xmlns='urn:xmpp:jingle:1'/></iq>",
    )?;
    let replies2 = handle_iq(&ctx, &bob_state, &iq_res).await;
    assert!(replies2.is_empty());
    let got_on_alice = match alice_rx.try_recv().must()? {
        stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } => x,
        _ => return Err("unexpected frame".into()),
    };
    assert!(
        got_on_alice.contains("type=\"result\"") || got_on_alice.contains("type='result'"),
        "IQ result must be forwarded: {got_on_alice}"
    );
    assert!(
        got_on_alice.contains("from=\"bob@example.com/b1\"")
            || got_on_alice.contains("from='bob@example.com/b1'")
    );

    // 3. Offline target: get/set -> service-unavailable; result/error -> silently dropped.
    let iq_offline_get = parse_el(
        "<iq xmlns='jabber:client' type='get' id='off-1' to='charlie@example.com/c1'>\
         <ping xmlns='urn:xmpp:ping'/></iq>",
    )?;
    let off_get_reply = handle_iq(&ctx, &alice_state, &iq_offline_get).await;
    assert_eq!(off_get_reply.len(), 1);
    assert!(
        off_get_reply[0].contains("service-unavailable"),
        "offline full-JID get must return service-unavailable: {:?}",
        off_get_reply
    );

    let iq_offline_res = parse_el(
        "<iq xmlns='jabber:client' type='result' id='off-2' to='charlie@example.com/c1'/>",
    )?;
    assert!(
        handle_iq(&ctx, &alice_state, &iq_offline_res)
            .await
            .is_empty(),
        "offline full-JID result must be silently dropped"
    );

    // 4. Hibernated SM target resource receives forwarded IQ in pending queue.
    let hib_full = FullJid::parse("dave@example.com/d1").must()?;
    let (sm_sess, _) = SmSession::enable_with_limits(hib_full, true, SmLimits::default()).must()?;
    let sm_id = sm_sess.id().to_string();
    let _ = sm_reg.hibernate(sm_sess, std::time::Instant::now());

    let iq_hib = parse_el(
        "<iq xmlns='jabber:client' type='set' id='hib-iq-1' to='dave@example.com/d1'>\
         <jingle xmlns='urn:xmpp:jingle:1' action='transport-info'/></iq>",
    )?;
    let hib_reply = handle_iq(&ctx, &alice_state, &iq_hib).await;
    assert!(
        hib_reply.is_empty(),
        "IQ to hibernated resource must be buffered, not rejected: {hib_reply:?}"
    );
    let (resumed, _) = router.resume_session(
        &sm_id,
        &BareJid::parse("dave@example.com").must()?,
        0,
        std::time::Instant::now(),
    );
    match resumed {
        stanzad::handlers::sm::ResumeOutcome::Resumed { pending, .. } => {
            assert!(
                pending.iter().any(|e| e.stanza_xml.contains("hib-iq-1")),
                "hibernated resource must receive forwarded IQ in pending: {pending:?}"
            );
        }
        _ => return Err("expected hibernated session to resume".into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_muc_preserves_id_omemo_history_and_strips_forged_from() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let muc = Arc::new(MucManager::new());

    let room = BareJid::parse("room@muc.example.com").must()?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;
    let bob_bare = BareJid::parse("bob@example.com").must()?;
    muc.create_room(store.as_ref(), &room, "Room", &alice_bare, 50)
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &alice_bare, "alice_nick")
        .await
        .must()?;

    let (alice_h, mut alice_rx) = router.register(alice_bare.with_resource("a1").must()?);
    let ctx = make_ctx(
        Arc::clone(&store),
        Arc::clone(&router),
        RuntimeServices {
            muc: Some(Arc::clone(&muc)),
            ..RuntimeServices::default()
        },
    )?;
    let alice_state = SessionState::new(alice_bare.with_resource("a1").must()?, alice_h.id());

    // Bodyless OMEMO groupchat message with explicit id and forged from.
    let groupchat = parse_el(
        "<message xmlns='jabber:client' type='groupchat' id='omemo-muc-42' \
         from='forged@evil.example/spoof' to='room@muc.example.com'>\
         <encrypted xmlns='eu.siacs.conversations.axolotl'><header sid='7'/><payload>AQID</payload></encrypted>\
         <store xmlns='urn:xmpp:hints'/></message>",
    )?;
    let _ = handle_message(&ctx, &alice_state, &groupchat).await;

    let live_xml = match alice_rx.try_recv().must()? {
        stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } => x,
        _ => return Err("expected live MUC delivery".into()),
    };
    assert!(
        live_xml.contains("id=\"omemo-muc-42\"") || live_xml.contains("id='omemo-muc-42'"),
        "MUC broadcast must preserve id: {live_xml}"
    );
    assert!(
        live_xml.contains("eu.siacs.conversations.axolotl") && live_xml.contains("AQID"),
        "MUC broadcast must preserve OMEMO payload: {live_xml}"
    );
    assert!(
        live_xml.contains("from=\"room@muc.example.com/alice_nick\"")
            || live_xml.contains("from='room@muc.example.com/alice_nick'"),
        "MUC broadcast must use server-generated room/nick from: {live_xml}"
    );
    assert!(
        !live_xml.contains("forged@evil.example"),
        "MUC broadcast must strip forged from: {live_xml}"
    );

    // Bob joins later and receives history replay with id & OMEMO intact.
    let outcome = muc
        .join_room(store.as_ref(), &room, &bob_bare, "bob_nick")
        .await
        .must()?;
    assert_eq!(outcome.history_xml.len(), 1);
    let hist = &outcome.history_xml[0];
    assert!(
        hist.contains("id=\"omemo-muc-42\"") || hist.contains("id='omemo-muc-42'"),
        "MUC history must preserve id: {hist}"
    );
    assert!(
        hist.contains("eu.siacs.conversations.axolotl") && hist.contains("AQID"),
        "MUC history must preserve OMEMO payload: {hist}"
    );
    assert!(!hist.contains("forged@evil.example"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_scram_y_flag_rejected_when_plus_advertised_and_allowed_on_ws() -> Result<(), String>
{
    let cred = sasl::derive_credential(b"s3cr3t", b"0123456789abcdef", 4096).must()?;
    let cf_y = sasl::parse_client_first("y,,n=alice,r=clientnonce123456").must()?;

    // Unit-level policy: when PLUS was advertised, `y` MUST be rejected.
    // (Current API before fix has no `plus_advertised` awareness and accepts `y` even with CB.)
    let res_with_cb = sasl::ScramServer::start(
        sasl::Mechanism::ScramSha256,
        &cf_y,
        &cred,
        Some(b"tls-exporter-cb-bytes"),
    );
    assert!(
        res_with_cb.is_err(),
        "SCRAM-SHA-256 with GS2 'y' flag must be rejected when PLUS / channel binding was advertised"
    );

    // When PLUS was NOT advertised (channel_binding = None, e.g. WebSocket), `y` MUST be allowed.
    let res_without_cb = sasl::ScramServer::start(sasl::Mechanism::ScramSha256, &cf_y, &cred, None);
    assert!(
        res_without_cb.is_ok(),
        "SCRAM-SHA-256 with GS2 'y' flag must be allowed when PLUS was not advertised"
    );

    // End-to-end WebSocket check: WS does not advertise PLUS, so GS2 `y` login succeeds.
    let store = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let ctx = Arc::new(make_ctx(
        store,
        Arc::new(Router::new()),
        RuntimeServices::default(),
    )?);
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr: SocketAddr = listener.local_addr().must()?;
    let srv_ctx = Arc::clone(&ctx);
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            stanzad::ws::handle_ws_connection(tcp, "/xmpp-websocket", srv_ctx).await;
        }
    });

    let mut s = TcpStream::connect(ws_addr).await.must()?;
    let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
               Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    let mut http_buf = [0_u8; 512];
    let n = s.read(&mut http_buf).await.must()?;
    assert!(String::from_utf8_lossy(&http_buf[..n]).contains("101 Switching Protocols"));

    async fn ws_send(s: &mut TcpStream, text: &str) -> Result<(), String> {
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

    ws_send(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _open = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let feat = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    assert!(!feat.contains("SCRAM-SHA-256-PLUS"));

    let auth_b64 = BASE64.encode(b"y,,n=alice,r=wsnonce123456");
    ws_send(
        &mut s,
        &format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{auth_b64}</auth>"
        ),
    )
    .await?;
    let challenge = timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
        .await
        .must()?
        .must()?
        .must()?;
    assert!(
        challenge.contains("<challenge"),
        "WS SCRAM with GS2 'y' must return <challenge>, got: {challenge}"
    );
    Ok(())
}

#[test]
fn stage_a_toml_syntax_error_redacts_secrets() -> Result<(), String> {
    let secret = "SUPER_SECRET_TOKEN_987654321";
    // Syntax error (unclosed string / bad token) on the exact same line as a secret.
    let bad_toml = format!(
        "[server]\ndomain = \"example.com\"\n[storage]\nsecret_raft = \"{secret}\" broken_token\n"
    );

    let err = Config::from_toml_str(&bad_toml).must_err()?;
    let disp = format!("{err}");
    let dbg = format!("{err:?}");
    assert!(
        !disp.contains(secret),
        "ConfigError Display leaked secret: {disp}"
    );
    assert!(
        !dbg.contains(secret),
        "ConfigError Debug leaked secret: {dbg}"
    );

    let edit_err = apply_dotted_set(&bad_toml, "server.domain", "other.com").must_err()?;
    assert!(
        !edit_err.contains(secret),
        "apply_dotted_set parse error leaked secret: {edit_err}"
    );

    // Verify real binary `stanzad check --config <file>` leaks nothing on stdout or stderr.
    let dir = tempfile::tempdir().must()?;
    let cfg_path = dir.path().join("bad.toml");
    std::fs::write(&cfg_path, &bad_toml).must()?;
    let bin = env!("CARGO_BIN_EXE_stanzad");
    let out = std::process::Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .output()
        .must()?;
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(secret) && !stderr.contains(secret),
        "stanzad check leaked secret!\nstdout={stdout}\nstderr={stderr}"
    );
    let _ = HashSet::<String>::new();
    let _ = (NS_JABBER_CLIENT, XmlNode::Text(String::new()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage A Round 2: XEP-0082 panic + stanza panic cleanup, TOML type/field
// redaction, MAM/MUC storage rules, and MUC subject permission / anti-spoof.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_r2_mam_timestamp_non_ascii_and_invalid_dates() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let ctx = make_ctx(store, router, RuntimeServices::default())?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let state = SessionState::new(alice.with_resource("laptop").must()?, 1);

    for (label, bad_ts) in [
        ("non-ascii-utf8-boundary", "2026-06-01T00:00:0éZ"),
        ("signed-seconds", "2026-06-01T00:00:+1Z"),
        ("feb-31", "2026-02-31T00:00:00Z"),
        ("non-leap-feb-29", "2026-02-29T00:00:00Z"),
        ("apr-31", "2026-04-31T00:00:00Z"),
    ] {
        let q = parse_el(&format!(
            "<iq xmlns='jabber:client' type='set' id='ts-{label}'>\
             <query xmlns='urn:xmpp:mam:2'>\
               <x xmlns='jabber:x:data' type='submit'>\
                 <field var='start'><value>{bad_ts}</value></field>\
               </x>\
             </query></iq>"
        ))?;
        let replies = handle_mam_iq(&ctx, &state, &q).await;
        assert_eq!(
            replies.len(),
            1,
            "{label}: expected single error reply, got {replies:?}"
        );
        assert!(
            replies[0].contains("bad-request"),
            "{label} ({bad_ts}): expected bad-request, got: {}",
            replies[0]
        );
    }

    // Leap year Feb 29 must be accepted.
    let ok_q = parse_el(
        "<iq xmlns='jabber:client' type='set' id='ts-leap'>\
         <query xmlns='urn:xmpp:mam:2'>\
           <x xmlns='jabber:x:data' type='submit'>\
             <field var='start'><value>2024-02-29T12:00:00Z</value></field>\
           </x>\
         </query></iq>",
    )?;
    let ok_replies = handle_mam_iq(&ctx, &state, &ok_q).await;
    assert_eq!(ok_replies.len(), 1);
    assert!(
        ok_replies[0].contains("<fin"),
        "leap year 2024-02-29 must succeed, got: {}",
        ok_replies[0]
    );
    Ok(())
}

struct PanickingMamStore {
    inner: Arc<MemoryStore>,
}

impl Store for PanickingMamStore {
    fn create_account<'a>(
        &'a self,
        j: &'a BareJid,
        c: stanzad::sasl::ScramCredential,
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
        c: stanzad::sasl::ScramCredential,
        t: i64,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        self.inner.update_password(j, c, t)
    }
    fn upsert_roster_item<'a>(
        &'a self,
        o: &'a BareJid,
        i: stanzad::store::RosterItem,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        self.inner.upsert_roster_item(o, i)
    }
    fn list_roster<'a>(
        &'a self,
        o: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::RosterItem>> {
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
        i: &'a [stanzad::store::OfflineEnqueueItem],
    ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
        self.inner.enqueue_offline_batch(i)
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
        self.inner.list_offline_page(r, a, mc, mb)
    }
    fn drain_offline<'a>(
        &'a self,
        r: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
        self.inner.drain_offline(r)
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
        m: Vec<MamMessage>,
    ) -> stanzad::store::StoreFuture<'a, Vec<i64>> {
        self.inner.append_mam_batch(m)
    }
    fn query_mam<'a>(
        &'a self,
        _q: &'a stanzad::store::MamQuery,
    ) -> stanzad::store::StoreFuture<'a, stanzad::store::MamPage> {
        Box::pin(async move {
            panic!("simulated stanza handler panic");
        })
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
    fn delete_fast_token<'a>(&'a self, h: &'a [u8; 32]) -> stanzad::store::StoreFuture<'a, bool> {
        self.inner.delete_fast_token(h)
    }
    fn prune_expired_fast_tokens<'a>(&'a self, n: i64) -> stanzad::store::StoreFuture<'a, usize> {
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
        u: &'a BareJid,
        a: stanzad::store::MucAffiliation,
        t: i64,
    ) -> stanzad::store::StoreFuture<'a, ()> {
        self.inner.set_muc_affiliation(r, u, a, t)
    }
    fn get_muc_affiliation<'a>(
        &'a self,
        r: &'a BareJid,
        u: &'a BareJid,
    ) -> stanzad::store::StoreFuture<'a, stanzad::store::MucAffiliation> {
        self.inner.get_muc_affiliation(r, u)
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
        l: usize,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
        self.inner.load_muc_history(r, l)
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
        id: &'a str,
    ) -> stanzad::store::StoreFuture<'a, Option<stanzad::store::PepItem>> {
        self.inner.get_pep_item(o, n, id)
    }
    fn list_pep_items<'a>(
        &'a self,
        o: &'a BareJid,
        n: &'a str,
    ) -> stanzad::store::StoreFuture<'a, Vec<stanzad::store::PepItem>> {
        self.inner.list_pep_items(o, n)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_r2_stanza_panic_still_cleans_up_session_and_persists() -> Result<(), String> {
    let mem = Arc::new(MemoryStore::new());
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(b"alice-pass", b"0123456789abcdef", 4096).must()?;
    mem.create_account(&alice, cred, 1).await.must()?;
    mem.upsert_roster_item(
        &alice,
        stanzad::store::RosterItem {
            jid: bob.clone(),
            name: None,
            subscription: stanzad::store::RosterSubscription::Both,
            groups: Vec::new(),
            updated_at_ms: 1,
        },
    )
    .await
    .must()?;

    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    let router = Arc::new(Router::new());
    router.set_sm_registry(Arc::clone(&sm_reg));
    let (bob_h, mut bob_rx) = router.register(bob.with_resource("b1").must()?);

    let store: Arc<dyn Store> = Arc::new(PanickingMamStore {
        inner: Arc::clone(&mem),
    });
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store,
        router: Arc::clone(&router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_reg)),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = listener.local_addr().must()?;
    let srv_ctx = Arc::clone(&ctx);
    let srv_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            stanzad::ws::handle_ws_connection(tcp, "/xmpp-websocket", srv_ctx).await;
        }
    });

    let mut s = TcpStream::connect(ws_addr).await.must()?;
    let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
               Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    let mut hbuf = [0_u8; 512];
    let _ = s.read(&mut hbuf).await.must()?;

    async fn ws_send(s: &mut TcpStream, text: &str) -> Result<(), String> {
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

    // Complete SCRAM-SHA-256 auth + bind + SM enable + initial presence.
    ws_send(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;

    let client_nonce = "panicclientnonce1234";
    let c_first_bare = format!("n=alice,r={client_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    ws_send(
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
    let mut client_key = [0_u8; 32];
    let mut salted = [0_u8; 32];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iters).must()?,
        &salt,
        b"alice-pass",
        &mut salted,
    );
    let sk = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted);
    client_key.copy_from_slice(aws_lc_rs::hmac::sign(&sk, b"Client Key").as_ref());
    let mut proof = [0_u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ sig.as_ref()[i];
    }
    let c_final = format!("{c_final_wo},p={}", BASE64.encode(proof));
    ws_send(
        &mut s,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(c_final.as_bytes())
        ),
    )
    .await?;
    let succ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    assert!(succ.contains("<success"));

    ws_send(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    ws_send(
        &mut s,
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    ws_send(&mut s, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
    let enabled = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    assert!(enabled.contains("<enabled"));
    ws_send(&mut s, "<presence/>").await?;
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Drain Bob's initial available presence.
    while bob_rx.try_recv().is_ok() {}

    // Send 3 unacked messages to Alice.
    for i in 0..3 {
        let _ = router.send_to_bare(
            &alice,
            format!(
                "<message from='bob@example.com/b1' to='alice@example.com/phone' type='chat' id='p{i}'><body>unacked-{i}</body></message>"
            ),
        );
    }
    let mut unacked_seen = 0_usize;
    let mut attempts = 0_usize;
    while unacked_seen < 3 && attempts < 10 {
        attempts += 1;
        let f = timeout(Duration::from_secs(2), stanzad::ws::read_text_frame(&mut s))
            .await
            .must()?
            .must()?
            .must()?;
        if f.contains("unacked-") {
            unacked_seen += 1;
        }
    }
    assert_eq!(unacked_seen, 3);

    // Trigger panic inside dispatch_stanza via MAM query.
    ws_send(
        &mut s,
        "<iq type='set' id='boom'><query xmlns='urn:xmpp:mam:2'/></iq>",
    )
    .await?;
    let _ = timeout(Duration::from_secs(3), srv_task).await.must()?;

    // Verify full cleanup: only Bob remains in active_sessions (Alice removed),
    // Bob received unavailable, and all 3 unacked messages were persisted to DB!
    assert_eq!(
        router.active_sessions(),
        1,
        "Alice must be removed from router after stanza panic"
    );
    let mut saw_unavail = false;
    while let Ok(frame) = bob_rx.try_recv() {
        if let stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } = frame
            && x.contains("unavailable")
        {
            saw_unavail = true;
        }
    }
    assert!(
        saw_unavail,
        "Bob must receive unavailable after Alice stanza panic"
    );
    let off = mem.list_offline(&alice).await.must()?;
    assert_eq!(
        off.len(),
        3,
        "all 3 unacked messages must be persisted to offline DB after stanza panic, got {}",
        off.len()
    );
    drop(bob_h);
    Ok(())
}

#[test]
fn stage_a_r2_toml_type_and_unknown_field_errors_redact_values() -> Result<(), String> {
    let cases = [
        (
            "int-in-secret",
            "[storage]\nsecret_raft = 918273645546372819\n",
            "918273645546372819",
        ),
        (
            "str-in-int",
            "[sm]\nmax_unacked = \"SECRET_IN_INT_FIELD\"\n",
            "SECRET_IN_INT_FIELD",
        ),
        (
            "str-in-bool",
            "[storage]\nallow_insecure_dev_secrets = \"SECRET_IN_BOOL_FIELD\"\n",
            "SECRET_IN_BOOL_FIELD",
        ),
        (
            "str-in-table",
            "storage = \"SECRET_TABLE_STR\"\n",
            "SECRET_TABLE_STR",
        ),
        (
            "secret-as-unknown-field",
            "[storage]\nSECRET_AS_FIELD_NAME = 1\n",
            "SECRET_AS_FIELD_NAME",
        ),
        (
            "secret-after-expected-in-unknown-field",
            "[storage]\n\"expected HUNTER2SECRETVALUE99\" = 1\n",
            "HUNTER2SECRETVALUE99",
        ),
    ];

    let bin = env!("CARGO_BIN_EXE_stanzad");
    let dir = tempfile::tempdir().must()?;

    for (label, raw, secret) in cases {
        let err = Config::from_toml_str(raw).must_err()?;
        let disp = format!("{err}");
        let dbg = format!("{err:?}");
        assert!(
            !disp.contains(secret),
            "{label}: Display leaked secret: {disp}"
        );
        assert!(!dbg.contains(secret), "{label}: Debug leaked secret: {dbg}");

        let path = dir.path().join(format!("{label}.toml"));
        std::fs::write(&path, raw).must()?;
        let out = std::process::Command::new(bin)
            .args(["check", "--config"])
            .arg(&path)
            .output()
            .must()?;
        assert!(!out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "{label}: binary leaked secret!\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // `config set sm.max_unacked <secret>` must also not leak the secret value.
    let base = "[storage]\nallow_insecure_dev_secrets = true\n";
    let set_err = apply_dotted_set(base, "sm.max_unacked", "SECRET_CONFIG_SET_VAL").must_err()?;
    assert!(
        !set_err.contains("SECRET_CONFIG_SET_VAL"),
        "apply_dotted_set leaked secret value: {set_err}"
    );

    // Out-of-range numeric value (e.g. max_unacked = -1) must say out-of-range, not syntax error.
    let neg_err = Config::from_toml_str("[sm]\nmax_unacked = -1\n")
        .must_err()?
        .to_string();
    assert!(
        neg_err.contains("out of allowed range"),
        "expected out-of-range numeric error, got: {neg_err}"
    );
    assert!(
        !neg_err.contains("-1"),
        "out-of-range error must not echo input value: {neg_err}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_r2_mam_and_muc_storage_rules() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let muc = Arc::new(MucManager::new());
    let (batcher, handle) = MamBatcher::spawn(
        Arc::clone(&store) as Arc<dyn Store>,
        64,
        10,
        Duration::from_millis(10),
    );

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let bob_cred = sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&bob, bob_cred, 1).await.must()?;
    let room = BareJid::parse("room@muc.example.com").must()?;
    muc.create_room(store.as_ref(), &room, "Room", &alice, 50)
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &alice, "alice")
        .await
        .must()?;
    let (alice_h, mut alice_rx) = router.register(alice.with_resource("a1").must()?);

    let ctx = make_ctx(
        Arc::clone(&store),
        Arc::clone(&router),
        RuntimeServices {
            mam_batcher: Some(batcher),
            muc: Some(Arc::clone(&muc)),
            ..RuntimeServices::default()
        },
    )?;
    let state = SessionState::new(alice.with_resource("a1").must()?, alice_h.id());

    // 1. 1:1 messages to offline Bob:
    // - no-store: NOT in MAM, NOT offline
    let m_nostore = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='m1'>\
         <body>no-store-body</body><no-store xmlns='urn:xmpp:hints'/></message>",
    )?;
    // - chat-state-only: NOT in MAM, NOT offline
    let m_cs = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='m2'>\
         <composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
    )?;
    // - no-permanent-store: NOT in MAM, STILL stored offline
    let m_noperm = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='m3'>\
         <body>ephemeral-mam</body><no-permanent-store xmlns='urn:xmpp:hints'/></message>",
    )?;
    // - receipt: stored in MAM AND offline
    let m_rcpt = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='m4'>\
         <received xmlns='urn:xmpp:receipts' id='x1'/></message>",
    )?;
    // - marker: stored in MAM AND offline
    let m_mark = parse_el(
        "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='m5'>\
         <displayed xmlns='urn:xmpp:chat-markers:0' id='x1'/></message>",
    )?;
    for m in [&m_nostore, &m_cs, &m_noperm, &m_rcpt, &m_mark] {
        let _ = handle_message(&ctx, &state, m).await;
    }

    // 2. MUC messages: no-store, chat-state-only, no-permanent-store, receipt, marker ->
    // ALL delivered live to Alice, NONE stored in MUC history; normal body IS stored.
    for gc in [
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g1'><body>ns</body><no-store xmlns='urn:xmpp:hints'/></message>",
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g2'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g3'><body>nps</body><no-permanent-store xmlns='urn:xmpp:hints'/></message>",
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g4'><received xmlns='urn:xmpp:receipts' id='r1'/></message>",
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g5'><displayed xmlns='urn:xmpp:chat-markers:0' id='r1'/></message>",
        "<message xmlns='jabber:client' to='room@muc.example.com' type='groupchat' id='g6'><body>kept-in-muc</body></message>",
    ] {
        let el = parse_el(gc)?;
        let _ = handle_message(&ctx, &state, &el).await;
    }

    // All 6 MUC messages must be delivered live.
    let mut live_count = 0_usize;
    while alice_rx.try_recv().is_ok() {
        live_count += 1;
    }
    assert_eq!(live_count, 6, "all 6 MUC messages must be delivered live");

    drop(ctx);
    handle.await.must()?;

    // Offline DB for Bob: only m3 (no-permanent-store), m4 (receipt), m5 (marker).
    let bob_off = store.list_offline(&bob).await.must()?;
    assert_eq!(
        bob_off.len(),
        3,
        "offline DB must contain no-permanent-store + receipt + marker, got: {bob_off:?}"
    );

    // MAM for Bob: only m4 (receipt) and m5 (marker).
    let bob_mam = store
        .query_mam(&stanzad::store::MamQuery {
            owner_jid: bob.clone(),
            with: None,
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 20,
        })
        .await
        .must()?;
    assert_eq!(
        bob_mam.messages.len(),
        2,
        "MAM must exclude no-store, chat-state-only, and no-permanent-store, keeping receipt + marker; got: {:?}",
        bob_mam.messages
    );

    // MUC history: ONLY g6!
    let muc_hist = store.load_muc_history(&room, 50).await.must()?;
    assert_eq!(
        muc_hist.len(),
        1,
        "MUC history must only keep g6, got: {muc_hist:?}"
    );
    assert!(muc_hist[0].stanza_xml.contains("kept-in-muc"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stage_a_r2_muc_subject_permission_and_spoof_stripping() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let muc = Arc::new(MucManager::new());

    let room = BareJid::parse("room@muc.example.com").must()?;
    let owner = BareJid::parse("alice@example.com").must()?;
    let member = BareJid::parse("bob@example.com").must()?;
    muc.create_room(store.as_ref(), &room, "Room", &owner, 50)
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &owner, "alice")
        .await
        .must()?;
    let _ = muc
        .join_room(store.as_ref(), &room, &member, "bob")
        .await
        .must()?;

    let (owner_h, mut owner_rx) = router.register(owner.with_resource("a1").must()?);
    let (member_h, mut member_rx) = router.register(member.with_resource("b1").must()?);
    let ctx = make_ctx(
        Arc::clone(&store),
        Arc::clone(&router),
        RuntimeServices {
            muc: Some(Arc::clone(&muc)),
            ..RuntimeServices::default()
        },
    )?;
    let owner_state = SessionState::new(owner.with_resource("a1").must()?, owner_h.id());
    let member_state = SessionState::new(member.with_resource("b1").must()?, member_h.id());

    // 1. Regular member sends subject-only message -> rejected with forbidden, not broadcast, not in history.
    let subj = parse_el(
        "<message xmlns='jabber:client' type='groupchat' id='subj-1' to='room@muc.example.com'>\
         <subject>unauthorized topic</subject></message>",
    )?;
    let replies = handle_message(&ctx, &member_state, &subj).await;
    assert_eq!(
        replies.len(),
        1,
        "member subject change must return forbidden error"
    );
    assert!(
        replies[0].contains("forbidden"),
        "expected forbidden error for member subject change, got: {}",
        replies[0]
    );
    assert!(
        owner_rx.try_recv().is_err(),
        "member subject change must NOT broadcast"
    );
    assert!(store.load_muc_history(&room, 50).await.must()?.is_empty());

    // 2. Owner sends subject-only message -> succeeds and broadcasts.
    let owner_subj = parse_el(
        "<message xmlns='jabber:client' type='groupchat' id='subj-2' to='room@muc.example.com'>\
         <subject>official topic</subject></message>",
    )?;
    let owner_replies = handle_message(&ctx, &owner_state, &owner_subj).await;
    assert!(owner_replies.is_empty());
    let got_subj = match member_rx.try_recv().must()? {
        stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } => x,
        _ => return Err("expected subject broadcast".into()),
    };
    assert!(got_subj.contains("official topic"));
    let _ = owner_rx.try_recv();

    // 3. Member sends message with spoofed stanza-id (by=room), delay (from=room), and muc#user,
    // plus legitimate origin-id and body -> spoofed children stripped, legitimate preserved.
    let spoofed = parse_el(
        "<message xmlns='jabber:client' type='groupchat' id='sp-1' to='room@muc.example.com'>\
         <body>real body</body>\
         <origin-id xmlns='urn:xmpp:sid:0' id='orig-keep'/>\
         <stanza-id xmlns='urn:xmpp:sid:0' by='room@muc.example.com' id='forged-sid'/>\
         <delay xmlns='urn:xmpp:delay' from='room@muc.example.com' stamp='2000-01-01T00:00:00Z'/>\
         <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='owner'/></x>\
         </message>",
    )?;
    let _ = handle_message(&ctx, &member_state, &spoofed).await;
    let got_clean = match owner_rx.try_recv().must()? {
        stanzad::router::OutboundFrame::Stanza(x)
        | stanzad::router::OutboundFrame::StanzaWithMeta { xml: x, .. } => x,
        _ => return Err("expected clean broadcast".into()),
    };
    assert!(got_clean.contains("real body"));
    assert!(
        got_clean.contains("orig-keep"),
        "origin-id must be preserved: {got_clean}"
    );
    assert!(
        !got_clean.contains("forged-sid"),
        "spoofed stanza-id must be stripped: {got_clean}"
    );
    assert!(
        !got_clean.contains("2000-01-01"),
        "spoofed room delay must be stripped: {got_clean}"
    );
    assert!(
        !got_clean.contains("muc#user"),
        "spoofed muc#user must be stripped: {got_clean}"
    );
    Ok(())
}
