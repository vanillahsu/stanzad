//! Integration & real-binary CLI tests for Change 18
//! (`18-online-user-admin-unix-socket`).

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use stanzad::admin_socket::{
    AdminClientOutcome, AdminCredential, AdminRequest, bind_admin_socket, handle_admin_request,
    send_admin_request, spawn_admin_listener,
};
use stanzad::config::{Config, MAX_UNIX_SUN_PATH_BYTES};
use stanzad::handlers::sm::{SmLimits, SmRegistry};
use stanzad::handlers::{HandlerContext, RuntimeServices, XmlElement, parse_single_xml_element};
use stanzad::jid::BareJid;
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::store::{MemoryStore, Store, StoreError, StoreFuture};
use stanzad::test_support::{Must, MustErr};

fn parse_el(xml: &str) -> Result<XmlElement, String> {
    parse_single_xml_element(xml).ok_or_else(|| format!("invalid XML: {xml}"))
}

async fn ws_send_masked(s: &mut tokio::net::TcpStream, text: &str) -> Result<(), String> {
    let payload = text.as_bytes();
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x81);
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    s.write_all(&frame).await.must()?;
    s.flush().await.must()?;
    Ok(())
}

async fn ws_connect_and_auth(
    addr: std::net::SocketAddr,
    username: &str,
    password: &str,
) -> Result<(tokio::net::TcpStream, String), String> {
    let mut s = tokio::net::TcpStream::connect(addr).await.must()?;
    let req = "GET /xmpp-websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
               Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: xmpp\r\n\r\n";
    s.write_all(req.as_bytes()).await.must()?;
    let mut hbuf = [0_u8; 512];
    let n = s.read(&mut hbuf).await.must()?;
    if n == 0 {
        return Err("EOF during WS upgrade".to_string());
    }
    ws_send_masked(
        &mut s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;

    let c_first_bare = format!("n={username},r=adm123456789");
    let c_first = format!("n,,{c_first_bare}");
    ws_send_masked(
        &mut s,
        &format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>{}</auth>",
            BASE64.encode(c_first.as_bytes())
        ),
    )
    .await?;
    let ch = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    if ch.contains("<failure") {
        return Ok((s, ch));
    }
    let ch_el = parse_el(&ch)?;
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
        &mut s,
        &format!(
            "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{}</response>",
            BASE64.encode(c_final.as_bytes())
        ),
    )
    .await?;
    let res = stanzad::ws::read_text_frame(&mut s).await.must()?.must()?;
    Ok((s, res))
}

async fn ws_bind(s: &mut tokio::net::TcpStream, resource: &str) -> Result<String, String> {
    ws_send_masked(
        s,
        "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
    )
    .await?;
    let _ = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    let _ = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    ws_send_masked(
        s,
        &format!(
            "<iq xmlns='jabber:client' type='set' id='bind-1'>\
             <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>{resource}</resource></bind></iq>"
        ),
    )
    .await?;
    let reply = stanzad::ws::read_text_frame(s).await.must()?.must()?;
    Ok(reply)
}

#[test]
fn admin_config_validates_sun_path_limit_and_scram_iterations() -> Result<(), String> {
    // Default scram_iterations is 600_000.
    let cfg_def = Config::from_toml_str(
        r#"
[server]
domain = "example.com"
[storage]
allow_insecure_dev_secrets = true
"#,
    )
    .must()?;
    assert_eq!(cfg_def.auth.scram_iterations, 600_000);
    assert!(cfg_def.admin.enabled);

    // scram_iterations < 4096 rejected.
    let err_iter = Config::from_toml_str(
        r#"
[server]
domain = "example.com"
[storage]
allow_insecure_dev_secrets = true
[auth]
scram_iterations = 1000
"#,
    )
    .must_err()?;
    assert!(err_iter.to_string().contains("4096"));

    // Overlong sun_path prints path, OS limit, and remediation options.
    let long_sock = format!("/tmp/{}/admin.sock", "a".repeat(MAX_UNIX_SUN_PATH_BYTES));
    let err_path = Config::from_toml_str(&format!(
        r#"
[server]
domain = "example.com"
[storage]
allow_insecure_dev_secrets = true
[admin]
socket_path = "{long_sock}"
"#
    ))
    .must_err()?;
    let msg = err_path.to_string();
    assert!(msg.contains(&long_sock), "must print path: {msg}");
    assert!(
        msg.contains(&MAX_UNIX_SUN_PATH_BYTES.to_string()),
        "must print OS limit: {msg}"
    );
    assert!(msg.contains("socket_path"), "must explain override: {msg}");
    assert!(
        msg.contains("enabled = false"),
        "must explain disable option: {msg}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_user_passwd_race_against_login_bind_and_resume_leaves_zero_old_sessions()
-> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    router.set_sm_registry(Arc::clone(&sm_reg));

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(
            &alice,
            sasl::generate_credential(b"old-pw", 4096).must()?,
            1,
        )
        .await
        .must()?;
    store
        .create_account(&bob, sasl::generate_credential(b"bob-pw", 4096).must()?, 1)
        .await
        .must()?;

    let services = RuntimeServices {
        sm_registry: Some(Arc::clone(&sm_reg)),
        dummy_scram_iterations: 4096,
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.must()?;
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
        stop_rx.clone(),
    );

    // Keep Bob logged in the entire time; Alice's password change MUST NOT affect Bob.
    let (mut bob_s, bob_auth) = ws_connect_and_auth(ws_addr, "bob", "bob-pw").await?;
    assert!(bob_auth.contains("<success "));
    let bob_bind = ws_bind(&mut bob_s, "desktop").await?;
    assert!(bob_bind.contains("bob@example.com/desktop"));

    // Repeat 15 rounds of concurrent old-password login/bind/resume racing against `user_passwd`.
    for round in 0..15 {
        let cur_pw = format!("pw-{round}");
        let next_pw = format!("pw-{}", round + 1);
        store
            .update_password(
                &alice,
                sasl::generate_credential(cur_pw.as_bytes(), 4096).must()?,
                100 + round as i64,
            )
            .await
            .must()?;

        // Pre-authenticate one connection with `cur_pw` BEFORE `user_passwd` (simulating in-flight bind race).
        let (mut pre_authed, auth_res) = ws_connect_and_auth(ws_addr, "alice", &cur_pw).await?;
        assert!(auth_res.contains("<success "));

        // Also establish an SM session so we can race `<resume>` too.
        let (mut sm_conn, sm_auth) = ws_connect_and_auth(ws_addr, "alice", &cur_pw).await?;
        assert!(sm_auth.contains("<success "));
        let _ = ws_bind(&mut sm_conn, &format!("sm-{round}")).await?;
        ws_send_masked(
            &mut sm_conn,
            "<enable xmlns='urn:xmpp:sm:3' resume='true'/>",
        )
        .await?;
        let enabled = stanzad::ws::read_text_frame(&mut sm_conn)
            .await
            .must()?
            .must()?;
        let sm_id = parse_el(&enabled)?.attr("id").must()?.to_string();

        // Spawn racing old-password login+bind, pre-authed bind, and pre-authed resume concurrently with `user_passwd`.
        let next_cred = sasl::generate_credential(next_pw.as_bytes(), 4096).must()?;
        let ctx_pw = Arc::clone(&ctx);
        let passwd_task = tokio::spawn(async move {
            handle_admin_request(
                &ctx_pw,
                AdminRequest::UserPasswd {
                    jid: "alice@example.com".to_string(),
                    credential: AdminCredential::from_scram(&next_cred),
                },
                0,
            )
            .await
        });

        let cur_pw_clone = cur_pw.clone();
        let race_login = tokio::spawn(async move {
            if let Ok((mut s, res)) = ws_connect_and_auth(ws_addr, "alice", &cur_pw_clone).await
                && res.contains("<success ")
            {
                let _ = ws_bind(&mut s, "race-new").await;
            }
        });
        let race_bind = tokio::spawn(async move {
            let _ = ws_bind(&mut pre_authed, "race-pre").await;
        });
        let sm_id_clone = sm_id.clone();
        let cur_pw_clone2 = cur_pw.clone();
        let race_resume = tokio::spawn(async move {
            if let Ok((mut s, res)) = ws_connect_and_auth(ws_addr, "alice", &cur_pw_clone2).await
                && res.contains("<success ")
            {
                let _ = ws_send_masked(
                    &mut s,
                    "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>",
                )
                .await;
                let _ = stanzad::ws::read_text_frame(&mut s).await;
                let _ = stanzad::ws::read_text_frame(&mut s).await;
                let _ = ws_send_masked(
                    &mut s,
                    &format!("<resume xmlns='urn:xmpp:sm:3' previd='{sm_id_clone}' h='0'/>"),
                )
                .await;
                let _ = stanzad::ws::read_text_frame(&mut s).await;
            }
        });

        let resp = passwd_task.await.must()?;
        assert_eq!(
            resp.status, "ok",
            "round {round} user_passwd failed: {resp:?}"
        );
        let _ = race_login.await;
        let _ = race_bind.await;
        let _ = race_resume.await;
        drop(sm_conn);
        tokio::time::sleep(Duration::from_millis(20)).await;

        // ZERO Alice sessions may remain online after `user_passwd`!
        assert!(
            !router.is_online(&alice),
            "round {round}: old-password Alice session survived user_passwd!"
        );
        // Old password MUST fail login now.
        let (_s_old, old_res) = ws_connect_and_auth(ws_addr, "alice", &cur_pw).await?;
        assert!(
            old_res.contains("<not-authorized/>"),
            "round {round}: old password must be rejected, got {old_res}"
        );
        // New password MUST succeed login now.
        let (_s_new, new_res) = ws_connect_and_auth(ws_addr, "alice", &next_pw).await?;
        assert!(
            new_res.contains("<success "),
            "round {round}: new password must succeed, got {new_res}"
        );
        // Bob MUST still be online and unaffected.
        assert!(router.is_online(&bob), "Bob must remain online");
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_user_passwd_zero_message_loss_active_hibernated_and_mid_catchup()
-> Result<(), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    router.set_sm_registry(Arc::clone(&sm_reg));

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(&alice, sasl::generate_credential(b"pw1", 4096).must()?, 1)
        .await
        .must()?;
    store
        .create_account(&bob, sasl::generate_credential(b"bob-pw", 4096).must()?, 1)
        .await
        .must()?;

    let services = RuntimeServices {
        sm_registry: Some(Arc::clone(&sm_reg)),
        dummy_scram_iterations: 4096,
        ..RuntimeServices::default()
    };
    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services,
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = ws_listener.local_addr().must()?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ws_handle = stanzad::ws::spawn_ws_listener(
        ws_listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(64)),
        false,
        stanzad::proxy_proto::TrustedProxies::default(),
        Duration::from_secs(2),
        stop_rx,
    );

    // Pre-seed 5 offline messages (will be mid-catch-up / unacked on SM login).
    for i in 0..5 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!(
                    "<message xmlns='jabber:client' from='bob@example.com/b1' to='alice@example.com' type='chat' id='off-{i}'><body>off-{i}</body></message>"
                ),
                1_700_000_000_000 + i,
            )
            .await
            .must()?;
    }

    // 1. Active SM session (`phone`): enables SM, sends <presence/> (triggers offline catch-up),
    //    does NOT ack any of the 5 offline messages, and receives 3 live unacked messages.
    let (mut phone, auth1) = ws_connect_and_auth(ws_addr, "alice", "pw1").await?;
    assert!(auth1.contains("<success "));
    let _ = ws_bind(&mut phone, "phone").await?;
    ws_send_masked(&mut phone, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
    let _ = stanzad::ws::read_text_frame(&mut phone)
        .await
        .must()?
        .must()?;
    ws_send_masked(&mut phone, "<presence xmlns='jabber:client'/>").await?;
    // Read just 2 frames so catch-up is mid-flight and unacked!
    for _ in 0..2 {
        let _ = stanzad::ws::read_text_frame(&mut phone).await.must()?;
    }
    for i in 0..3 {
        let _ = router.send_message_or_pending(
            &stanzad::jid::Jid::Full(stanzad::jid::FullJid::parse("alice@example.com/phone").must()?),
            &bob,
            format!(
                "<message xmlns='jabber:client' from='bob@example.com/b1' to='alice@example.com/phone' type='chat' id='live-{i}'><body>live-{i}</body></message>"
            ),
            stanzad::store::now_epoch_ms(),
            stanzad::store::next_receive_seq(),
        );
    }

    // 2. Hibernated SM session (`tablet`): enables SM, drops abruptly to hibernate, then receives 2 pending messages.
    let (mut tablet, auth2) = ws_connect_and_auth(ws_addr, "alice", "pw1").await?;
    assert!(auth2.contains("<success "));
    let _ = ws_bind(&mut tablet, "tablet").await?;
    ws_send_masked(&mut tablet, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
    let _ = stanzad::ws::read_text_frame(&mut tablet)
        .await
        .must()?
        .must()?;
    drop(tablet);
    tokio::time::sleep(Duration::from_millis(80)).await;
    for i in 0..2 {
        let _ = router.send_message_or_pending(
            &stanzad::jid::Jid::Full(stanzad::jid::FullJid::parse("alice@example.com/tablet").must()?),
            &bob,
            format!(
                "<message xmlns='jabber:client' from='bob@example.com/b1' to='alice@example.com/tablet' type='chat' id='hib-{i}'><body>hib-{i}</body></message>"
            ),
            stanzad::store::now_epoch_ms(),
            stanzad::store::next_receive_seq(),
        );
    }

    // Execute `user_passwd` -> kicks `phone` + revokes `tablet`, persisting EVERYTHING offline!
    let new_cred = sasl::generate_credential(b"pw2", 4096).must()?;
    let resp = handle_admin_request(
        &ctx,
        AdminRequest::UserPasswd {
            jid: "alice@example.com".to_string(),
            credential: AdminCredential::from_scram(&new_cred),
        },
        0,
    )
    .await;
    assert_eq!(resp.status, "ok", "user_passwd failed: {resp:?}");
    assert_eq!(resp.kicked_active, 1);
    assert_eq!(resp.revoked_hibernated, 1);
    drop(phone);

    // Wait briefly for `phone`'s drain & persist to complete.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let offline = store.list_offline(&alice).await.must()?;
    let all_xml: String = offline
        .iter()
        .map(|m| m.stanza_xml.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for i in 0..5 {
        assert!(
            all_xml.contains(&format!("off-{i}")),
            "missing unacked/mid-catch-up offline msg off-{i} after user_passwd"
        );
    }
    for i in 0..3 {
        assert!(
            all_xml.contains(&format!("live-{i}")),
            "missing active unacked msg live-{i} after user_passwd"
        );
    }
    for i in 0..2 {
        assert!(
            all_xml.contains(&format!("hib-{i}")),
            "missing hibernated pending msg hib-{i} after user_passwd"
        );
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;
    Ok(())
}

struct FailOfflineBatchStore {
    inner: MemoryStore,
}

impl Store for FailOfflineBatchStore {
    fn create_account<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: sasl::ScramCredential,
        created_at_ms: i64,
    ) -> StoreFuture<'a, ()> {
        self.inner.create_account(jid, credential, created_at_ms)
    }
    fn get_account<'a>(
        &'a self,
        jid: &'a BareJid,
    ) -> StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
        self.inner.get_account(jid)
    }
    fn update_password<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: sasl::ScramCredential,
        updated_at_ms: i64,
    ) -> StoreFuture<'a, ()> {
        self.inner.update_password(jid, credential, updated_at_ms)
    }
    fn upsert_roster_item<'a>(
        &'a self,
        o: &'a BareJid,
        item: stanzad::store::RosterItem,
    ) -> StoreFuture<'a, ()> {
        self.inner.upsert_roster_item(o, item)
    }
    fn list_roster<'a>(
        &'a self,
        o: &'a BareJid,
    ) -> StoreFuture<'a, Vec<stanzad::store::RosterItem>> {
        self.inner.list_roster(o)
    }
    fn delete_roster_item<'a>(&'a self, o: &'a BareJid, c: &'a BareJid) -> StoreFuture<'a, bool> {
        self.inner.delete_roster_item(o, c)
    }
    fn enqueue_offline<'a>(
        &'a self,
        _: &'a BareJid,
        _: &'a BareJid,
        _: String,
        _: i64,
    ) -> StoreFuture<'a, i64> {
        Box::pin(std::future::ready(Err(StoreError::Backend(
            "disk full".into(),
        ))))
    }
    fn enqueue_offline_batch<'a>(
        &'a self,
        _: &'a [stanzad::store::OfflineEnqueueItem],
    ) -> StoreFuture<'a, Vec<i64>> {
        Box::pin(std::future::ready(Err(StoreError::Backend(
            "disk full".into(),
        ))))
    }
    fn list_offline<'a>(
        &'a self,
        r: &'a BareJid,
    ) -> StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
        self.inner.list_offline(r)
    }
    fn delete_offline_ids<'a>(&'a self, r: &'a BareJid, ids: &'a [i64]) -> StoreFuture<'a, usize> {
        self.inner.delete_offline_ids(r, ids)
    }
    fn drain_offline<'a>(
        &'a self,
        r: &'a BareJid,
    ) -> StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
        self.inner.drain_offline(r)
    }
    fn append_mam_batch<'a>(
        &'a self,
        m: Vec<stanzad::store::MamMessage>,
    ) -> StoreFuture<'a, Vec<i64>> {
        self.inner.append_mam_batch(m)
    }
    fn query_mam<'a>(
        &'a self,
        q: &'a stanzad::store::MamQuery,
    ) -> StoreFuture<'a, stanzad::store::MamPage> {
        self.inner.query_mam(q)
    }
    fn store_fast_token<'a>(&'a self, t: stanzad::store::FastTokenRecord) -> StoreFuture<'a, ()> {
        self.inner.store_fast_token(t)
    }
    fn list_fast_tokens<'a>(
        &'a self,
        o: &'a BareJid,
    ) -> StoreFuture<'a, Vec<stanzad::store::FastTokenRecord>> {
        self.inner.list_fast_tokens(o)
    }
    fn delete_fast_token<'a>(&'a self, h: &'a [u8; 32]) -> StoreFuture<'a, bool> {
        self.inner.delete_fast_token(h)
    }
    fn prune_expired_fast_tokens<'a>(&'a self, now_ms: i64) -> StoreFuture<'a, usize> {
        self.inner.prune_expired_fast_tokens(now_ms)
    }
    fn upsert_muc_room<'a>(&'a self, r: stanzad::store::MucRoom) -> StoreFuture<'a, ()> {
        self.inner.upsert_muc_room(r)
    }
    fn get_muc_room<'a>(
        &'a self,
        j: &'a BareJid,
    ) -> StoreFuture<'a, Option<stanzad::store::MucRoom>> {
        self.inner.get_muc_room(j)
    }
    fn set_muc_affiliation<'a>(
        &'a self,
        r: &'a BareJid,
        u: &'a BareJid,
        a: stanzad::store::MucAffiliation,
        updated_at_ms: i64,
    ) -> StoreFuture<'a, ()> {
        self.inner.set_muc_affiliation(r, u, a, updated_at_ms)
    }
    fn get_muc_affiliation<'a>(
        &'a self,
        r: &'a BareJid,
        u: &'a BareJid,
    ) -> StoreFuture<'a, stanzad::store::MucAffiliation> {
        self.inner.get_muc_affiliation(r, u)
    }
    fn append_muc_history<'a>(
        &'a self,
        e: stanzad::store::MucHistoryEntry,
    ) -> StoreFuture<'a, i64> {
        self.inner.append_muc_history(e)
    }
    fn load_muc_history<'a>(
        &'a self,
        r: &'a BareJid,
        l: usize,
    ) -> StoreFuture<'a, Vec<stanzad::store::MucHistoryEntry>> {
        self.inner.load_muc_history(r, l)
    }
    fn put_pep_item<'a>(&'a self, i: stanzad::store::PepItem) -> StoreFuture<'a, ()> {
        self.inner.put_pep_item(i)
    }
    fn get_pep_item<'a>(
        &'a self,
        o: &'a BareJid,
        n: &'a str,
        id: &'a str,
    ) -> StoreFuture<'a, Option<stanzad::store::PepItem>> {
        self.inner.get_pep_item(o, n, id)
    }
    fn list_pep_items<'a>(
        &'a self,
        o: &'a BareJid,
        n: &'a str,
    ) -> StoreFuture<'a, Vec<stanzad::store::PepItem>> {
        self.inner.list_pep_items(o, n)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_user_passwd_partial_failure_still_kicks_and_reports_breakdown() -> Result<(), String>
{
    let store = Arc::new(FailOfflineBatchStore {
        inner: MemoryStore::new(),
    });
    let router = Arc::new(Router::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    router.set_sm_registry(Arc::clone(&sm_reg));

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(&alice, sasl::generate_credential(b"pw1", 4096).must()?, 1)
        .await
        .must()?;

    // Store a FAST token for Alice and verify `user_passwd` revokes it.
    store
        .store_fast_token(stanzad::store::FastTokenRecord {
            token_hash: [0xAB; 32],
            bare_jid: alice.clone(),
            created_at_ms: 1_000,
            expires_at_ms: 9_999_999_999_999,
        })
        .await
        .must()?;

    // Put a hibernated session with 1 unacked message into SmRegistry.
    let full = stanzad::jid::FullJid::parse("alice@example.com/p1").must()?;
    let (mut sess, _enabled) = stanzad::handlers::sm::SmSession::enable_with_limits(
        full.clone(),
        true,
        SmLimits::default(),
    )
    .must()?;
    let _ = sess
        .record_outbound_entry(stanzad::handlers::sm::SmOutboundEntry::new(
            "<message xmlns='jabber:client' type='chat' id='pf1'><body>hi</body></message>"
                .to_string(),
            bob,
            1_700_000_000_000,
            None,
        ))
        .must()?;
    let _ = sm_reg.hibernate(sess, std::time::Instant::now());
    assert!(sm_reg.has_hibernated_for_full_jid(&full));

    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_reg)),
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let new_cred = sasl::generate_credential(b"pw2", 4096).must()?;
    let resp = handle_admin_request(
        &ctx,
        AdminRequest::UserPasswd {
            jid: "alice@example.com".to_string(),
            credential: AdminCredential::from_scram(&new_cred),
        },
        0,
    )
    .await;
    assert_eq!(resp.status, "partial_failure");
    assert_eq!(resp.code, "partial_failure");
    assert!(resp.message.contains("password updated"));
    assert!(resp.message.contains("failed to persist"));
    // Hibernated session MUST still have been evicted despite offline write failure,
    // AND FAST tokens MUST have been revoked!
    assert!(!sm_reg.has_hibernated_for_full_jid(&full));
    assert!(
        store.list_fast_tokens(&alice).await.must()?.is_empty(),
        "FAST tokens must be revoked on user_passwd"
    );
    Ok(())
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").must()?;
    Ok(l.local_addr().must()?.port())
}

fn run_stanzad_user_cmd_with_extra(
    bin: &str,
    sub: &str,
    jid: &str,
    cfg_path: &Path,
    extra: &[&str],
    password: &str,
) -> Result<std::process::Output, String> {
    let mut child = Command::new(bin)
        .args(["user", sub, jid, "--config", cfg_path.to_str().must()?])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .must()?;
    if let Some(mut stdin) = child.stdin.take() {
        // Child may exit before reading stdin (e.g. domain mismatch), causing BrokenPipe.
        if let Err(err) = stdin.write_all(format!("{password}\n").as_bytes())
            && err.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(format!("failed to write password to stdin: {err}"));
        }
    }
    child.wait_with_output().must()
}

fn run_stanzad_user_cmd(
    bin: &str,
    sub: &str,
    jid: &str,
    cfg_path: &Path,
    password: &str,
) -> Result<std::process::Output, String> {
    run_stanzad_user_cmd_with_extra(bin, sub, jid, cfg_path, &[], password)
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_cli_binary_online_offline_stale_perm_indeterminate_and_disabled()
-> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_stanzad");
    let dir = tempfile::tempdir().must()?;
    let data_dir = dir.path().join("data");
    let sock_path = dir.path().join("adm").join("a.sock");
    let cfg_path = dir.path().join("stanzad.toml");

    let c2s_port = free_port()?;
    let raft_port = free_port()?;
    let api_port = free_port()?;

    let write_cfg = |admin_enabled: bool, custom_sock: &Path| -> Result<(), String> {
        let content = format!(
            r#"
[server]
domain = "example.com"
bind = "127.0.0.1:{c2s_port}"

[metrics]
enabled = false

[storage]
data_dir = "{}"
raft_addr = "127.0.0.1:{raft_port}"
api_addr = "127.0.0.1:{api_port}"
listen_addr_raft = "127.0.0.1"
listen_addr_api = "127.0.0.1"
secret_raft = "cli-test-raft-secret-0123456789ab"
secret_api = "cli-test-api-secret-0123456789abc"

[auth]
scram_iterations = 4096

[admin]
enabled = {admin_enabled}
socket_path = "{}"
"#,
            data_dir.display(),
            custom_sock.display()
        );
        std::fs::write(&cfg_path, content).must()?;
        Ok(())
    };

    // 1. Socket does not exist (server stopped) -> offline direct DB fallback
    //    refuses to silently create a brand-new DB without --init-db, and works with --init-db!
    write_cfg(true, &sock_path)?;
    let secret_pw_1 = "SuperSecretOfflinePw99!";
    let out_refused =
        run_stanzad_user_cmd(bin, "add", "offline@example.com", &cfg_path, secret_pw_1)?;
    assert!(!out_refused.status.success());
    assert!(
        String::from_utf8_lossy(&out_refused.stderr).contains("--init-db"),
        "expected --init-db guidance: {}",
        String::from_utf8_lossy(&out_refused.stderr)
    );
    let out1 = run_stanzad_user_cmd_with_extra(
        bin,
        "add",
        "offline@example.com",
        &cfg_path,
        &["--init-db"],
        secret_pw_1,
    )?;
    let combined1 = format!(
        "{}{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out1.status.success(),
        "offline user add failed: {combined1}"
    );
    assert!(
        String::from_utf8_lossy(&out1.stdout).contains("created account"),
        "expected clear success message on stdout: {combined1}"
    );
    assert!(
        !combined1.contains(secret_pw_1),
        "password leaked: {combined1}"
    );

    // Duplicate offline user add -> distinct already_exists error + non-zero exit.
    let out_dup = run_stanzad_user_cmd(bin, "add", "offline@example.com", &cfg_path, secret_pw_1)?;
    let err_dup = String::from_utf8_lossy(&out_dup.stderr);
    assert!(!out_dup.status.success());
    assert!(
        err_dup.contains("already_exists"),
        "expected already_exists: {err_dup}"
    );

    // Cross-domain JID -> domain_mismatch + non-zero exit.
    let out_dom = run_stanzad_user_cmd(bin, "add", "x@other.org", &cfg_path, secret_pw_1)?;
    assert!(!out_dom.status.success());
    assert!(String::from_utf8_lossy(&out_dom.stderr).contains("domain mismatch"));

    // 2. Stale socket on disk (in a valid 0700 directory) -> server startup cleans it up and binds cleanly!
    let sock_parent = sock_path.parent().must()?;
    std::fs::create_dir_all(sock_parent).must()?;
    std::fs::set_permissions(sock_parent, std::fs::Permissions::from_mode(0o700)).must()?;
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock_path).must()?;
    }
    assert!(sock_path.exists());

    // Start real `stanzad server` binary!
    let mut srv = Command::new(bin)
        .args(["server", "--config", cfg_path.to_str().must()?])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .must()?;

    // Wait for admin socket to be ready.
    let mut ready = false;
    for _ in 0..80 {
        if std::os::unix::net::UnixStream::connect(&sock_path).is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "stanzad server did not bind admin socket in time");

    // Verify parent dir is 0700 and socket file is 0600.
    let dir_mode = std::fs::metadata(sock_path.parent().must()?)
        .must()?
        .permissions()
        .mode()
        & 0o777;
    let sock_mode = std::fs::metadata(&sock_path).must()?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "admin dir must be 0700");
    assert_eq!(sock_mode, 0o600, "admin socket must be 0600");

    // 3. Online `user add` & `user passwd` against running server!
    let secret_pw_2 = "OnlineSecretPass88!";
    let out_add = run_stanzad_user_cmd(bin, "add", "online@example.com", &cfg_path, secret_pw_2)?;
    let add_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_add.stdout),
        String::from_utf8_lossy(&out_add.stderr)
    );
    assert!(
        out_add.status.success(),
        "online user add failed: {add_out}"
    );
    assert!(
        !add_out.contains(secret_pw_2),
        "password leaked in CLI output"
    );

    let secret_pw_3 = "RotatedSecretPass77!";
    let out_pw = run_stanzad_user_cmd(bin, "passwd", "online@example.com", &cfg_path, secret_pw_3)?;
    let pw_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_pw.stdout),
        String::from_utf8_lossy(&out_pw.stderr)
    );
    assert!(
        out_pw.status.success(),
        "online user passwd failed: {pw_out}"
    );
    assert!(
        !pw_out.contains(secret_pw_3),
        "password leaked in CLI output"
    );

    // Online `user passwd` on missing account -> not_found + non-zero.
    let out_nf = run_stanzad_user_cmd(bin, "passwd", "nobody@example.com", &cfg_path, secret_pw_3)?;
    assert!(!out_nf.status.success());
    assert!(String::from_utf8_lossy(&out_nf.stderr).contains("not_found"));

    // 4. Server running with `[admin] enabled = false` -> CLI hits DB lock and exits non-zero cleanly!
    write_cfg(false, &sock_path)?;
    let out_dis = run_stanzad_user_cmd(bin, "add", "locked@example.com", &cfg_path, secret_pw_2)?;
    let dis_err = String::from_utf8_lossy(&out_dis.stderr);
    assert!(!out_dis.status.success());
    assert!(
        dis_err.contains("failed to open database directly"),
        "expected clear DB lock error, got: {dis_err}"
    );
    assert!(
        !dis_err.contains("panicked") && !dis_err.contains("RUST_BACKTRACE"),
        "stderr must not contain panic/backtrace noise: {dis_err}"
    );

    // Stop server cleanly.
    // SAFETY: sending SIGTERM to our own spawned child process.
    unsafe {
        libc::kill(srv.id() as libc::pid_t, libc::SIGTERM);
    }
    let _ = srv.wait();

    // 5. Permission denied on socket -> CLI refuses to fall back to direct DB!
    let perm_sock = dir.path().join("perm.sock");
    let _perm_listener = std::os::unix::net::UnixListener::bind(&perm_sock).must()?;
    std::fs::set_permissions(&perm_sock, std::fs::Permissions::from_mode(0o000)).must()?;
    write_cfg(true, &perm_sock)?;
    let out_perm = run_stanzad_user_cmd(bin, "add", "noperm@example.com", &cfg_path, secret_pw_2)?;
    let perm_err = String::from_utf8_lossy(&out_perm.stderr);
    assert!(!out_perm.status.success());
    assert!(
        perm_err.contains("permission denied") && perm_err.contains("not falling back"),
        "expected permission denied without fallback, got: {perm_err}"
    );

    // 6. Indeterminate reply (server reads request then closes without reply) -> CLI exits non-zero, no fallback!
    let ind_sock = dir.path().join("ind.sock");
    let ind_listener = tokio::net::UnixListener::bind(&ind_sock).must()?;
    let ind_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = ind_listener.accept().await {
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            drop(stream); // Close without replying!
        }
    });
    write_cfg(true, &ind_sock)?;
    let out_ind = run_stanzad_user_cmd(bin, "add", "indet@example.com", &cfg_path, secret_pw_2)?;
    let _ = ind_task.await;
    let ind_err = String::from_utf8_lossy(&out_ind.stderr);
    assert!(!out_ind.status.success());
    assert!(
        ind_err.contains("indeterminate") && ind_err.contains("not falling back"),
        "expected indeterminate warning without fallback, got: {ind_err}"
    );

    // 7. Non-socket file at socket path (inside a valid 0700 dir) -> bind_admin_socket refuses without unlinking!
    let ns_dir = dir.path().join("ns_dir");
    std::fs::create_dir(&ns_dir).must()?;
    std::fs::set_permissions(&ns_dir, std::fs::Permissions::from_mode(0o700)).must()?;
    let regular_file = ns_dir.join("not-a-sock");
    std::fs::write(&regular_file, b"keep-me").must()?;
    let bind_err = bind_admin_socket(&regular_file).must_err()?;
    assert!(bind_err.contains("non-socket"), "got: {bind_err}");
    assert!(regular_file.exists(), "regular file must NOT be unlinked");

    // 8. Live socket client helper sanity check.
    let unit_sock = dir.path().join("u").join("s.sock");
    let unit_listener = bind_admin_socket(&unit_sock).must()?;
    let (u_stop_tx, u_stop_rx) = tokio::sync::watch::channel(false);
    let u_ctx = Arc::new(HandlerContext::new(
        BareJid::parse("example.com").must()?,
        Arc::new(MemoryStore::new()),
        Arc::new(Router::new()),
    ));
    let u_handle = spawn_admin_listener(unit_listener, unit_sock.clone(), u_ctx, 4, u_stop_rx);
    let cred = sasl::generate_credential(b"unit-pw", 4096).must()?;
    let res = send_admin_request(
        &unit_sock,
        &AdminRequest::UserAdd {
            jid: "unit@example.com".to_string(),
            credential: AdminCredential::from_scram(&cred),
        },
    )
    .await;
    assert!(matches!(res, AdminClientOutcome::Response(ref r) if r.status == "ok"));
    let _ = u_stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), u_handle).await;
    Ok(())
}

#[test]
fn admin_r2_a1_existing_dir_not_chmodded_and_symlink_or_bare_name_rejected() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;

    // 1. Existing 0755 directory MUST NOT be chmodded; bind_admin_socket must fail and leave 0755 intact.
    let shared_dir = dir.path().join("shared_run");
    std::fs::create_dir(&shared_dir).must()?;
    std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).must()?;
    let sock_in_shared = shared_dir.join("stanzad.sock");
    let err = bind_admin_socket(&sock_in_shared).must_err()?;
    let mode_after = std::fs::metadata(&shared_dir).must()?.permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o755,
        "existing 0755 parent dir must NEVER be modified (got {mode_after:04o})"
    );
    assert!(
        err.contains("0755") || err.contains("755") || err.contains("0700"),
        "error should explain current permissions & fix: {err}"
    );

    // 2. Symlink parent directory MUST be rejected.
    let real_0700 = dir.path().join("real_0700");
    std::fs::create_dir(&real_0700).must()?;
    std::fs::set_permissions(&real_0700, std::fs::Permissions::from_mode(0o700)).must()?;
    let link_dir = dir.path().join("link_dir");
    std::os::unix::fs::symlink(&real_0700, &link_dir).must()?;
    let sym_err = bind_admin_socket(&link_dir.join("s.sock")).must_err()?;
    assert!(
        sym_err.to_ascii_lowercase().contains("symlink"),
        "symlink parent must be rejected clearly: {sym_err}"
    );

    // 3. Bare filename without parent directory ("admin.sock") rejected at config check.
    let bare_err = Config::from_toml_str(
        r#"
[server]
domain = "example.com"
[storage]
allow_insecure_dev_secrets = true
[admin]
socket_path = "admin.sock"
"#,
    )
    .must_err()?;
    assert!(
        bare_err.to_string().contains("directory"),
        "bare socket filename must explain missing directory: {bare_err}"
    );

    // 4. MAX_ITERATIONS check in AdminCredential::to_scram.
    let bad_cred = AdminCredential {
        salt_b64: BASE64.encode([1_u8; 16]),
        iterations: stanzad::sasl::MAX_ITERATIONS + 1,
        stored_key_b64: BASE64.encode([2_u8; 32]),
        server_key_b64: BASE64.encode([3_u8; 32]),
    };
    assert!(
        bad_cred.to_scram().is_err(),
        "iterations > MAX_ITERATIONS must be rejected"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_r2_a2_active_unacked_persisted_before_ok_and_failure_returns_partial()
-> Result<(), String> {
    // Part 1: 50 unacked messages on active SM session MUST already be in DB the instant `user_passwd` returns `ok` (zero sleep!).
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let sm_reg = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    router.set_sm_registry(Arc::clone(&sm_reg));
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .create_account(&alice, sasl::generate_credential(b"pw1", 4096).must()?, 1)
        .await
        .must()?;

    let ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&store) as Arc<dyn Store>,
        router: Arc::clone(&router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&sm_reg)),
            dummy_scram_iterations: 4096,
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_addr = ws_listener.local_addr().must()?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ws_handle = stanzad::ws::spawn_ws_listener(
        ws_listener,
        "/xmpp-websocket".to_string(),
        Arc::clone(&ctx),
        Arc::new(tokio::sync::Semaphore::new(64)),
        false,
        stanzad::proxy_proto::TrustedProxies::default(),
        Duration::from_secs(2),
        stop_rx,
    );

    let (mut phone, auth) = ws_connect_and_auth(ws_addr, "alice", "pw1").await?;
    assert!(auth.contains("<success "));
    let _ = ws_bind(&mut phone, "phone").await?;
    ws_send_masked(&mut phone, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
    let _ = stanzad::ws::read_text_frame(&mut phone)
        .await
        .must()?
        .must()?;

    for i in 0..50 {
        let _ = router.send_message_or_pending(
            &stanzad::jid::Jid::Full(
                stanzad::jid::FullJid::parse("alice@example.com/phone").must()?,
            ),
            &bob,
            format!(
                "<message xmlns='jabber:client' from='bob@example.com/b1' to='alice@example.com/phone' type='chat' id='u-{i}'><body>u-{i}</body></message>"
            ),
            stanzad::store::now_epoch_ms(),
            stanzad::store::next_receive_seq(),
        );
    }
    // Wait until at least 1 message is written to the socket so SM unacked has entries.
    let _ = stanzad::ws::read_text_frame(&mut phone).await.must()?;

    let new_cred = sasl::generate_credential(b"pw2", 4096).must()?;
    let resp = handle_admin_request(
        &ctx,
        AdminRequest::UserPasswd {
            jid: "alice@example.com".to_string(),
            credential: AdminCredential::from_scram(&new_cred),
        },
        0,
    )
    .await;
    assert_eq!(resp.status, "ok");
    // ZERO sleep: all 50 messages MUST ALREADY be in offline_messages!
    let count_immediately = store.count_offline(&alice).await.must()?;
    assert_eq!(
        count_immediately, 50,
        "all 50 unacked active-session messages must already be persisted when user_passwd returns ok (got {count_immediately})"
    );
    drop(phone);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;

    // Part 2: Active SM session whose offline persistence FAILS must cause `partial_failure`.
    let fail_store = Arc::new(FailOfflineBatchStore {
        inner: MemoryStore::new(),
    });
    let fail_router = Arc::new(Router::new());
    let fail_sm = Arc::new(SmRegistry::with_limits(SmLimits::default()));
    fail_router.set_sm_registry(Arc::clone(&fail_sm));
    fail_store
        .create_account(&alice, sasl::generate_credential(b"pw1", 4096).must()?, 1)
        .await
        .must()?;
    let fail_ctx = Arc::new(HandlerContext {
        domain: BareJid::parse("example.com").must()?,
        store: Arc::clone(&fail_store) as Arc<dyn Store>,
        router: Arc::clone(&fail_router),
        services: RuntimeServices {
            sm_registry: Some(Arc::clone(&fail_sm)),
            dummy_scram_iterations: 4096,
            ..RuntimeServices::default()
        },
        write_timeout: Duration::from_secs(5),
        muc_domain: None,
    });
    let ws_l2 = TcpListener::bind("127.0.0.1:0").await.must()?;
    let ws_a2 = ws_l2.local_addr().must()?;
    let (s_tx2, s_rx2) = tokio::sync::watch::channel(false);
    let ws_h2 = stanzad::ws::spawn_ws_listener(
        ws_l2,
        "/xmpp-websocket".to_string(),
        Arc::clone(&fail_ctx),
        Arc::new(tokio::sync::Semaphore::new(64)),
        false,
        stanzad::proxy_proto::TrustedProxies::default(),
        Duration::from_secs(2),
        s_rx2,
    );
    let (mut p2, a2) = ws_connect_and_auth(ws_a2, "alice", "pw1").await?;
    assert!(a2.contains("<success "));
    let _ = ws_bind(&mut p2, "p2").await?;
    ws_send_masked(&mut p2, "<enable xmlns='urn:xmpp:sm:3' resume='true'/>").await?;
    let _ = stanzad::ws::read_text_frame(&mut p2).await.must()?.must()?;
    let _ = fail_router.send_message_or_pending(
        &stanzad::jid::Jid::Full(stanzad::jid::FullJid::parse("alice@example.com/p2").must()?),
        &bob,
        "<message xmlns='jabber:client' from='bob@example.com/b1' to='alice@example.com/p2' type='chat' id='fail-act'><body>fail</body></message>".to_string(),
        stanzad::store::now_epoch_ms(),
        stanzad::store::next_receive_seq(),
    );
    let _ = stanzad::ws::read_text_frame(&mut p2).await.must()?;
    let resp2 = handle_admin_request(
        &fail_ctx,
        AdminRequest::UserPasswd {
            jid: "alice@example.com".to_string(),
            credential: AdminCredential::from_scram(&new_cred),
        },
        0,
    )
    .await;
    assert_eq!(
        resp2.status, "partial_failure",
        "active session persist failure must return partial_failure, got: {resp2:?}"
    );
    drop(p2);
    let _ = s_tx2.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_h2).await;
    Ok(())
}

#[tokio::test]
async fn admin_r2_a3_revoke_fast_tokens_clears_all_account_tokens() -> Result<(), String> {
    let store = MemoryStore::new();
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    store
        .store_fast_token(stanzad::store::FastTokenRecord {
            token_hash: [1_u8; 32],
            bare_jid: alice.clone(),
            expires_at_ms: 9_999_999_999,
            created_at_ms: 1,
        })
        .await
        .must()?;
    store
        .store_fast_token(stanzad::store::FastTokenRecord {
            token_hash: [2_u8; 32],
            bare_jid: alice.clone(),
            expires_at_ms: 9_999_999_999,
            created_at_ms: 2,
        })
        .await
        .must()?;
    store
        .store_fast_token(stanzad::store::FastTokenRecord {
            token_hash: [3_u8; 32],
            bare_jid: bob.clone(),
            expires_at_ms: 9_999_999_999,
            created_at_ms: 3,
        })
        .await
        .must()?;

    let revoked = stanzad::admin_socket::revoke_fast_tokens(&store, &alice)
        .await
        .must()?;
    assert_eq!(revoked, 2);
    assert!(store.list_fast_tokens(&alice).await.must()?.is_empty());
    assert_eq!(store.list_fast_tokens(&bob).await.must()?.len(), 1);
    Ok(())
}
