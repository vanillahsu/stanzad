#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use stanzad::config::HttpUploadConfig;
use stanzad::handlers::extdisco::{ExternalService, NS_EXTDISCO, ServiceKind};
use stanzad::handlers::http_upload::NS_HTTP_UPLOAD;
use stanzad::handlers::mam::{DEFAULT_BATCH_SIZE, MamBatcher, NS_MAM};
use stanzad::handlers::pep::NS_PUBSUB;
use stanzad::handlers::push::{NS_PUSH, PUSH_QUEUE_CAPACITY, PushDispatcher};
use stanzad::handlers::sm::{NS_SM, SmRegistry};
use stanzad::handlers::{
    ExtDiscoServiceConfig, HandlerContext, NS_JABBER_CLIENT, RuntimeServices, SessionState,
    XmlElement, XmlNode, carbons, csi, dispatch_stanza,
};
use stanzad::jid::{BareJid, FullJid};
use stanzad::router::Router;
use stanzad::store::{MemoryStore, Store};
use stanzad::test_support::Must;
use zeroize::Zeroizing;

fn elem(ns: &str, name: &str, attrs: Vec<(&str, &str)>, children: Vec<XmlNode>) -> XmlElement {
    XmlElement {
        namespace: ns.to_string(),
        name: name.to_string(),
        attrs: attrs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        children,
    }
}

#[tokio::test]
async fn live_sm_and_csi_dispatch_works() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let services = RuntimeServices {
        sm_registry: Some(Arc::new(SmRegistry::new())),
        ..RuntimeServices::default()
    };
    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store,
        router,
        services,
        write_timeout: stanzad::handlers::DEFAULT_WRITE_TIMEOUT,
        muc_domain: None,
    };
    let alice = FullJid::parse("alice@example.com/phone").must()?;
    let mut state = SessionState::new(alice, 1);

    let enable = elem(NS_SM, "enable", vec![("resume", "true")], vec![]);
    let replies = dispatch_stanza(&ctx, &mut state, &enable).await;
    assert_eq!(replies.len(), 1);
    assert!(replies[0].contains("<enabled"));
    assert!(replies[0].contains("resume=\"true\""));

    let req_ack = elem(NS_SM, "r", vec![], vec![]);
    let ack_replies = dispatch_stanza(&ctx, &mut state, &req_ack).await;
    assert_eq!(ack_replies.len(), 1);
    assert!(ack_replies[0].contains("h='0'") && ack_replies[0].contains("<a "));

    let inactive = elem(csi::NS_CSI, "inactive", vec![], vec![]);
    let _ = dispatch_stanza(&ctx, &mut state, &inactive).await;
    assert!(!state.csi.is_active());

    let active = elem(csi::NS_CSI, "active", vec![], vec![]);
    let _ = dispatch_stanza(&ctx, &mut state, &active).await;
    assert!(state.csi.is_active());
    Ok(())
}

#[tokio::test]
async fn full_iq_dispatch_and_offline_push_fallback_work() -> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let (batcher, batch_handle) = MamBatcher::spawn(
        Arc::clone(&store) as Arc<dyn Store>,
        64,
        DEFAULT_BATCH_SIZE,
        Duration::from_millis(20),
    );
    let (push_disp, mut push_rx) = PushDispatcher::new(PUSH_QUEUE_CAPACITY);
    let push_disp = Arc::new(push_disp);

    let upload_cfg = Arc::new(HttpUploadConfig {
        enabled: true,
        endpoint: "https://s3.example.com".to_string(),
        bucket: "media".to_string(),
        region: "us-east-1".to_string(),
        access_key: "AKIA".to_string(),
        secret_key: "SECRET".to_string(),
        max_file_bytes: 1024 * 1024,
        ..HttpUploadConfig::default()
    });
    let ext_cfg = Arc::new(ExtDiscoServiceConfig {
        services: vec![ExternalService {
            kind: ServiceKind::Turn,
            host: "turn.example.com".to_string(),
            port: 3478,
            transport: "udp".to_string(),
        }],
        turn_secret: Zeroizing::new(b"turn-shared-secret".to_vec()),
        turn_ttl_secs: 600,
    });

    let services = RuntimeServices {
        sm_registry: Some(Arc::new(SmRegistry::new())),
        mam_batcher: Some(batcher),
        push: Some(Arc::clone(&push_disp)),
        http_upload: Some(upload_cfg),
        extdisco: Some(ext_cfg),
        ..RuntimeServices::default()
    };
    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services,
        write_timeout: stanzad::handlers::DEFAULT_WRITE_TIMEOUT,
        muc_domain: None,
    };

    let alice = FullJid::parse("alice@example.com/a1").must()?;
    let bob_bare = BareJid::parse("bob@example.com").must()?;
    let bob_cred = stanzad::sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
    store.create_account(&bob_bare, bob_cred, 1).await.must()?;
    let (h_alice, _rx) = router.register(alice.clone());
    let mut state = SessionState::new(alice, h_alice.id());

    // 1. extdisco
    let ext_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "get"), ("id", "e1")],
        vec![XmlNode::Element(elem(
            NS_EXTDISCO,
            "services",
            vec![],
            vec![],
        ))],
    );
    let r = dispatch_stanza(&ctx, &mut state, &ext_iq).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].contains("turn.example.com"));

    // 2. carbons enable
    let carb_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "set"), ("id", "c1")],
        vec![XmlNode::Element(elem(
            carbons::NS_CARBONS,
            "enable",
            vec![],
            vec![],
        ))],
    );
    let r = dispatch_stanza(&ctx, &mut state, &carb_iq).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].contains("type=\"result\""));

    // 3. http_upload slot
    let up_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "get"), ("id", "u1")],
        vec![XmlNode::Element(elem(
            NS_HTTP_UPLOAD,
            "request",
            vec![("filename", "pic.png"), ("size", "128")],
            vec![],
        ))],
    );
    let r = dispatch_stanza(&ctx, &mut state, &up_iq).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].contains("<slot xmlns=\"urn:xmpp:http:upload:0\">"));

    // 4. push enable for bob + message to offline bob -> offline stored + push wake-up fired
    push_disp.enable(
        bob_bare.clone(),
        BareJid::parse("push.example.com").must()?,
        "n-bob".to_string(),
    );
    let push_en_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "set"), ("id", "p1")],
        vec![XmlNode::Element(elem(
            NS_PUSH,
            "enable",
            vec![("jid", "push.example.com"), ("node", "n-alice")],
            vec![],
        ))],
    );
    let r = dispatch_stanza(&ctx, &mut state, &push_en_iq).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].contains("type=\"result\""));

    // 5. PEP publish OMEMO device list
    let pep_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "set"), ("id", "pep1")],
        vec![XmlNode::Element(elem(
            NS_PUBSUB,
            "pubsub",
            vec![],
            vec![XmlNode::Element(elem(
                NS_PUBSUB,
                "publish",
                vec![("node", "urn:xmpp:omemo:2:devices")],
                vec![XmlNode::Element(elem(
                    NS_PUBSUB,
                    "item",
                    vec![("id", "current")],
                    vec![XmlNode::Element(elem(
                        "urn:xmpp:omemo:2",
                        "devices",
                        vec![],
                        vec![],
                    ))],
                ))],
            ))],
        ))],
    );
    let r = dispatch_stanza(&ctx, &mut state, &pep_iq).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].contains("type=\"result\""));

    // 6. Send chat message to offline bob -> offline queue + MAM batch + push wake-up
    let msg = elem(
        NS_JABBER_CLIENT,
        "message",
        vec![("to", "bob@example.com"), ("type", "chat"), ("id", "m1")],
        vec![XmlNode::Element(elem(
            NS_JABBER_CLIENT,
            "body",
            vec![],
            vec![XmlNode::Text("secret-offline-text".to_string())],
        ))],
    );
    let _ = dispatch_stanza(&ctx, &mut state, &msg).await;

    let offline = store.drain_offline(&bob_bare).await.must()?;
    assert_eq!(offline.len(), 1);
    let push_ev = push_rx.try_recv().must()?;
    assert_eq!(push_ev.recipient, bob_bare);
    assert_eq!(push_ev.pending_count, 1);

    // 7. Query MAM after MamBatcher drains
    let mam_iq = elem(
        NS_JABBER_CLIENT,
        "iq",
        vec![("type", "set"), ("id", "mam1")],
        vec![XmlNode::Element(elem(
            NS_MAM,
            "query",
            vec![("queryid", "q1")],
            vec![],
        ))],
    );
    drop(ctx.services.mam_batcher);
    batch_handle.await.must()?;

    let mam_ctx = HandlerContext::new(
        BareJid::parse("example.com").must()?,
        Arc::clone(&store) as Arc<dyn Store>,
        Arc::clone(&router),
    );
    let r = dispatch_stanza(&mam_ctx, &mut state, &mam_iq).await;
    assert!(r.iter().any(|s| s.contains("secret-offline-text")));
    assert!(r.iter().any(|s| s.contains("<fin")));
    Ok(())
}

#[tokio::test]
async fn muc_join_broadcast_outcast_and_nick_conflict_via_dispatcher() -> Result<(), String> {
    use stanzad::handlers::muc::MucManager;
    use stanzad::router::OutboundFrame;
    use stanzad::store::MucAffiliation;

    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let muc = Arc::new(MucManager::new());

    let room = BareJid::parse("dev@conference.example.com").must()?;
    let alice_bare = BareJid::parse("alice@example.com").must()?;
    let bob_bare = BareJid::parse("bob@example.com").must()?;
    let mallory_bare = BareJid::parse("mallory@example.com").must()?;

    muc.create_room(store.as_ref(), &room, "Dev", &alice_bare, 20)
        .await
        .must()?;
    muc.set_affiliation(
        store.as_ref(),
        &room,
        &alice_bare,
        &mallory_bare,
        MucAffiliation::Outcast,
    )
    .await
    .must()?;

    let ctx = HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services: RuntimeServices {
            muc: Some(Arc::clone(&muc)),
            ..RuntimeServices::default()
        },
        write_timeout: stanzad::handlers::DEFAULT_WRITE_TIMEOUT,
        muc_domain: None,
    };

    let (ha, mut rxa) = router.register(alice_bare.with_resource("a1").must()?);
    let (hb, mut rxb) = router.register(bob_bare.with_resource("b1").must()?);
    let mut sa = SessionState::new(ha.jid().clone(), ha.id());
    let mut sb = SessionState::new(hb.jid().clone(), hb.id());
    let mut sm = SessionState::new(mallory_bare.with_resource("m1").must()?, 99);

    // Alice joins as "alice"
    let join_a = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/alice")],
        vec![],
    );
    let ra = dispatch_stanza(&ctx, &mut sa, &join_a).await;
    assert!(
        ra.iter()
            .any(|s| s.contains("dev@conference.example.com/alice"))
    );

    // Bob tries nick collision "alice" -> <conflict/>
    let collide = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/alice")],
        vec![],
    );
    let rc = dispatch_stanza(&ctx, &mut sb, &collide).await;
    assert!(rc.iter().any(|s| s.contains("conflict")));

    // Bob joins as "bob"
    let join_b = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/bob")],
        vec![],
    );
    let rb = dispatch_stanza(&ctx, &mut sb, &join_b).await;
    assert!(
        rb.iter()
            .any(|s| s.contains("dev@conference.example.com/bob"))
    );

    // Outcast Mallory rejected with <forbidden/>
    let join_m = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/mallory")],
        vec![],
    );
    let rm = dispatch_stanza(&ctx, &mut sm, &join_m).await;
    assert!(rm.iter().any(|s| s.contains("forbidden")));

    // Alice sends groupchat -> both Alice and Bob receive it
    let gc = elem(
        NS_JABBER_CLIENT,
        "message",
        vec![("to", "dev@conference.example.com"), ("type", "groupchat")],
        vec![XmlNode::Element(elem(
            NS_JABBER_CLIENT,
            "body",
            vec![],
            vec![XmlNode::Text("hi room".to_string())],
        ))],
    );
    let _ = dispatch_stanza(&ctx, &mut sa, &gc).await;

    let fa = rxa.try_recv().must()?;
    let fb = rxb.try_recv().must()?;
    assert!(matches!(fa, OutboundFrame::Stanza(ref s) if s.contains("hi room")));
    assert!(matches!(fb, OutboundFrame::Stanza(ref s) if s.contains("hi room")));

    // Bob leaves
    let leave_b = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![
            ("to", "dev@conference.example.com/bob"),
            ("type", "unavailable"),
        ],
        vec![],
    );
    let _ = dispatch_stanza(&ctx, &mut sb, &leave_b).await;
    Ok(())
}

#[tokio::test]
async fn batch1_muc_other_user_cannot_remove_occupant() -> Result<(), String> {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let muc = Arc::new(stanzad::handlers::muc::MucManager::new());
    let services = RuntimeServices {
        muc: Some(muc),
        ..Default::default()
    };
    let domain = BareJid::parse("example.com").must()?;
    let mut ctx_val = HandlerContext::new(domain, store, router);
    ctx_val.services = services;
    let ctx = Arc::new(ctx_val);
    let alice = FullJid::parse("alice@example.com/a").must()?;
    let bob = FullJid::parse("bob@example.com/b").must()?;
    let (ha, mut rxa) = ctx.router.register(alice.clone());
    let (hb, _rxb) = ctx.router.register(bob.clone());
    let mut sa = SessionState::new(alice.clone(), ha.id());
    let mut sb = SessionState::new(bob.clone(), hb.id());

    let room = BareJid::parse("dev@conference.example.com").must()?;
    let owner = alice.to_bare();
    if let Some(ref m) = ctx.services.muc {
        m.create_room(ctx.store.as_ref(), &room, "dev", &owner, 1000)
            .await
            .must()?;
    }

    let join_a = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/alice")],
        vec![],
    );
    let join_b = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![("to", "dev@conference.example.com/bob")],
        vec![],
    );
    let _ = dispatch_stanza(&ctx, &mut sa, &join_a).await;
    let _ = dispatch_stanza(&ctx, &mut sb, &join_b).await;

    // Bob tries to forge unavailable targeting Alice's nick.
    let kick = elem(
        NS_JABBER_CLIENT,
        "presence",
        vec![
            ("to", "dev@conference.example.com/alice"),
            ("type", "unavailable"),
        ],
        vec![],
    );
    let _ = dispatch_stanza(&ctx, &mut sb, &kick).await;
    while rxa.try_recv().is_ok() {}

    let gc = elem(
        NS_JABBER_CLIENT,
        "message",
        vec![("to", "dev@conference.example.com"), ("type", "groupchat")],
        vec![XmlNode::Element(elem(
            NS_JABBER_CLIENT,
            "body",
            vec![],
            vec![XmlNode::Text("still-here".to_string())],
        ))],
    );
    let _ = dispatch_stanza(&ctx, &mut sb, &gc).await;
    assert!(
        rxa.try_recv().is_ok(),
        "alice must remain in the room after bob sends unavailable for alice's nick"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_eviction_while_busy_is_observed() -> Result<(), String> {
    let router = Router::new();
    let alice = BareJid::parse("alice@example.com").must()?;
    let (h, _rx) = router.register(alice.with_resource("a").must()?);
    let evicted = h.eviction_notifier();
    // Trigger eviction BEFORE awaiting evicted.notified().
    for _ in 0..300 {
        let _ = router.send_to_bare(&alice, "<m/>".to_string());
    }
    assert!(!router.is_online(&alice), "slow session must be evicted");
    let waited = tokio::time::timeout(Duration::from_millis(300), evicted.notified()).await;
    assert!(
        waited.is_ok(),
        "eviction signal must be retained even when session is not yet awaiting notified()"
    );
    Ok(())
}

#[tokio::test]
async fn batch1_reconnect_same_resource_reaches_new_session() -> Result<(), String> {
    let router = Router::new();
    let full = FullJid::parse("alice@example.com/phone").must()?;
    let (h1, mut rx1) = router.register(full.clone());
    let ev1 = h1.eviction_notifier();
    let (_h2, mut rx2) = router.register(full.clone());

    assert!(router.send_to_full(&full, "<m/>".to_string()));
    assert!(
        rx2.try_recv().is_ok(),
        "new session must receive stanza; old got {:?}",
        rx1.try_recv()
    );
    let old_evicted = tokio::time::timeout(Duration::from_millis(200), ev1.notified()).await;
    assert!(
        old_evicted.is_ok(),
        "replaced duplicate full-JID session must be evicted"
    );
    Ok(())
}
