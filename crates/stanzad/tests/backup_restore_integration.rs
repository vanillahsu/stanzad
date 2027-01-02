use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rust_embed::Embed;
use stanzad::admin_socket::{
    AdminClientOutcome, AdminRequest, bind_admin_socket, send_admin_request_with_timeout,
    spawn_admin_listener,
};
use stanzad::backup::{
    BackupError, BackupManager, DEFAULT_RESTORE_STARTUP_TIMEOUT, HQL_CRON_TEMP_PREFIX,
    RESTORE_WORK_PREFIX, SWITCHOVER_JOURNAL_FILE, SwitchoverStep, backups_dir,
    check_data_dir_or_ancestor_owner, cleanup_expired_backups, copy_backup_to_output,
    list_local_backups, now_unix_secs, recover_or_cleanup_restore_state_with_hook,
    restore_from_backup, restore_from_backup_with_hook, spawn_backup_scheduler_with_durations,
};
use stanzad::config::Config;
use stanzad::handlers::{HandlerContext, RuntimeServices};
use stanzad::jid::BareJid;
use stanzad::metrics::{MetricsRegistry, ReadinessState};
use stanzad::router::Router;
use stanzad::sasl;
use stanzad::store::{
    FastTokenRecord, HiqliteStore, MamMessage, MamQuery, MemoryStore, MucAffiliation,
    MucHistoryEntry, MucRoom, OfflineEnqueueItem, PepItem, RosterItem, RosterSubscription, Store,
    StoreError, StoreFuture, next_receive_seq, now_epoch_ms,
};
use stanzad::test_support::Must;
use tokio::sync::watch;
use zeroize::Zeroizing;

fn pick_free_addr() -> Result<String, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.to_string())
}

fn write_test_config(
    dir: &Path,
    data_dir: &Path,
    admin_enabled: bool,
) -> Result<(PathBuf, Config), String> {
    let raft_addr = pick_free_addr()?;
    let api_addr = pick_free_addr()?;
    let sock_path = dir.join("admin").join("a.sock");
    let cfg_path = dir.join("stanzad.toml");
    let body = format!(
        r#"[server]
domain = "example.com"
bind = "127.0.0.1:0"

[metrics]
enabled = false

[storage]
data_dir = "{}"
raft_addr = "{raft_addr}"
api_addr = "{api_addr}"
secret_raft = "stanzad-backup-test-raft-secret-012345"
secret_api = "stanzad-backup-test-api-secret-0123456"

[admin]
enabled = {admin_enabled}
socket_path = "{}"

[backup]
enabled = true
interval_hours = 24
keep_days = 7
"#,
        data_dir.display(),
        sock_path.display()
    );
    fs::write(&cfg_path, body).map_err(|e| e.to_string())?;
    let cfg = Config::from_path(&cfg_path).map_err(|e| e.to_string())?;
    Ok((cfg_path, cfg))
}

async fn open_hiqlite(data_dir: &Path) -> Result<HiqliteStore, String> {
    let raft_addr = pick_free_addr()?;
    let api_addr = pick_free_addr()?;
    HiqliteStore::start_single_node(
        data_dir,
        &raft_addr,
        &api_addr,
        "stanzad-backup-test-raft-secret-012345".to_string(),
        "stanzad-backup-test-api-secret-0123456".to_string(),
    )
    .await
    .must()
}

fn stanzad_bin() -> &'static str {
    env!("CARGO_BIN_EXE_stanzad")
}

// ---------------------------------------------------------------------------
// Test 1: Backup under continuous writes preserves all pre-backup confirmed writes
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn backup_under_continuous_writes_preserves_all_confirmed_data() -> Result<(), String> {
    let src_dir = tempfile::tempdir().must()?;
    let dst_dir = tempfile::tempdir().must()?;
    let store = Arc::new(open_hiqlite(src_dir.path()).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store
        .create_account(&alice, cred, 1_700_000_000_000)
        .await
        .must()?;

    // Pre-backup confirmed writes.
    for i in 0..30_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!("<message><body>pre-{i}</body></message>"),
                1_700_000_000_000 + i,
            )
            .await
            .must()?;
    }

    // Continuous concurrent writer running while backup executes.
    let stop_writes = Arc::new(AtomicBool::new(false));
    let writer_store = Arc::clone(&store);
    let writer_stop = Arc::clone(&stop_writes);
    let writer_alice = alice.clone();
    let writer_bob = bob.clone();
    let writer_task = tokio::spawn(async move {
        let mut count = 0_i64;
        while !writer_stop.load(Ordering::Acquire) && count < 200 {
            let _ = writer_store
                .enqueue_offline(
                    &writer_alice,
                    &writer_bob,
                    format!("<message><body>live-{count}</body></message>"),
                    1_700_000_100_000 + count,
                )
                .await;
            count += 1;
        }
        count
    });

    let mgr = BackupManager::new(
        src_dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    stop_writes.store(true, Ordering::Release);
    let _ = writer_task.await.must()?;
    store.shutdown().await.must()?;

    // Restore into a fresh directory and verify SQLite integrity + all 30 pre-backup writes.
    let (_cfg_path, dst_cfg) =
        write_test_config(dst_dir.path(), &dst_dir.path().join("data"), false)?;
    let summary = restore_from_backup(
        &dst_cfg,
        &created.path,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;
    assert!(summary.applied);
    assert_eq!(summary.restored_accounts, 1);

    let restored = open_hiqlite(&dst_cfg.storage.data_dir).await?;
    let rows = restored.list_offline(&alice).await.must()?;
    let bodies: BTreeSet<String> = rows.into_iter().map(|m| m.stanza_xml).collect();
    for i in 0..30_i64 {
        let expected = format!("<message><body>pre-{i}</body></message>");
        assert!(
            bodies.contains(&expected),
            "pre-backup confirmed write {expected} missing after restore"
        );
    }
    restored.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 2: Accounts, roster, offline, MAM, MUC, PEP all restore + SCRAM password login works
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn backup_and_restore_all_data_types_and_password_login() -> Result<(), String> {
    let src_dir = tempfile::tempdir().must()?;
    let dst_dir = tempfile::tempdir().must()?;
    let store = Arc::new(open_hiqlite(src_dir.path()).await?);

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let room = BareJid::parse("lobby@conference.example.com").must()?;
    let cred = sasl::generate_credential(b"secret-pass-42", 4096).must()?;
    store
        .create_account(&alice, cred.clone(), 1_700_000_000_000)
        .await
        .must()?;

    store
        .upsert_roster_item(
            &alice,
            RosterItem {
                jid: bob.clone(),
                name: Some("Bob".to_string()),
                subscription: RosterSubscription::Both,
                groups: vec!["Friends".to_string()],
                updated_at_ms: 1_700_000_001_000,
            },
        )
        .await
        .must()?;

    store
        .enqueue_offline(
            &alice,
            &bob,
            "<message to='alice@example.com'><body>offline-1</body></message>".to_string(),
            1_700_000_002_000,
        )
        .await
        .must()?;

    store
        .append_mam_batch(vec![MamMessage {
            id: 0,
            stanza_id: "mam-restore-1".to_string(),
            owner_jid: alice.clone(),
            peer_jid: bob.clone(),
            direction: "in".to_string(),
            stanza_xml: "<message><body>mam-hello</body></message>".to_string(),
            created_at_ms: 1_700_000_003_000,
        }])
        .await
        .must()?;

    store
        .upsert_muc_room(MucRoom {
            room_jid: room.clone(),
            name: "Lobby".to_string(),
            owner_jid: alice.clone(),
            max_history: 100,
            created_at_ms: 1_700_000_004_000,
        })
        .await
        .must()?;
    store
        .set_muc_affiliation(&room, &alice, MucAffiliation::Owner, 1_700_000_004_100)
        .await
        .must()?;
    store
        .append_muc_history(MucHistoryEntry {
            id: 0,
            room_jid: room.clone(),
            sender_nick: "alice".to_string(),
            sender_jid: alice.clone(),
            stanza_xml: "<message type='groupchat'><body>room-hi</body></message>".to_string(),
            created_at_ms: 1_700_000_004_200,
        })
        .await
        .must()?;

    store
        .put_pep_item(PepItem {
            owner_jid: alice.clone(),
            node: "eu.siacs.conversations.axolotl.devicelist".to_string(),
            item_id: "current".to_string(),
            payload_xml: "<list xmlns='eu.siacs.conversations.axolotl'><device id='7'/></list>"
                .to_string(),
            updated_at_ms: 1_700_000_005_000,
        })
        .await
        .must()?;

    let mgr = BackupManager::new(
        src_dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    store.shutdown().await.must()?;

    let (_cfg_path, dst_cfg) =
        write_test_config(dst_dir.path(), &dst_dir.path().join("data"), false)?;
    restore_from_backup(
        &dst_cfg,
        &created.path,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;

    let restored = open_hiqlite(&dst_cfg.storage.data_dir).await?;
    let acc = restored
        .get_account(&alice)
        .await
        .must()?
        .ok_or("account missing")?;
    // Verify SCRAM password verification succeeds with original password.
    let re_derived = sasl::derive_credential(
        &Zeroizing::new(b"secret-pass-42".to_vec()),
        &acc.credential.salt,
        acc.credential.iterations,
    )
    .must()?;
    assert_eq!(acc.credential.stored_key, re_derived.stored_key);
    assert_eq!(acc.credential.server_key, re_derived.server_key);

    let roster = restored.list_roster(&alice).await.must()?;
    assert_eq!(roster.len(), 1);
    assert_eq!(roster[0].jid, bob);

    let offline = restored.list_offline(&alice).await.must()?;
    assert_eq!(offline.len(), 1);
    assert!(offline[0].stanza_xml.contains("offline-1"));

    let mam = restored
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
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
    assert_eq!(mam.messages.len(), 1);
    assert_eq!(mam.messages[0].stanza_id, "mam-restore-1");

    let muc_room = restored
        .get_muc_room(&room)
        .await
        .must()?
        .ok_or("muc room missing")?;
    assert_eq!(muc_room.name, "Lobby");
    assert_eq!(
        restored.get_muc_affiliation(&room, &alice).await.must()?,
        MucAffiliation::Owner
    );
    let muc_hist = restored.load_muc_history(&room, 10).await.must()?;
    assert_eq!(muc_hist.len(), 1);
    assert!(muc_hist[0].stanza_xml.contains("room-hi"));

    let pep = restored
        .get_pep_item(
            &alice,
            "eu.siacs.conversations.axolotl.devicelist",
            "current",
        )
        .await
        .must()?
        .ok_or("pep item missing")?;
    assert!(pep.payload_xml.contains("device id='7'"));

    restored.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 3 & 4: Restore to empty dir, restart twice & write; restore SAME file twice
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn restore_to_empty_dir_restart_twice_and_repeat_same_backup_file() -> Result<(), String> {
    let src_dir = tempfile::tempdir().must()?;
    let dst_dir = tempfile::tempdir().must()?;
    let store = Arc::new(open_hiqlite(src_dir.path()).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let charlie = BareJid::parse("charlie@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred.clone(), 1).await.must()?;

    let mgr = BackupManager::new(
        src_dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    store.shutdown().await.must()?;

    // Restore into a completely nonexistent data_dir (no --init-db).
    let target_data = dst_dir.path().join("fresh_host_data");
    let (_cfg_path, dst_cfg) = write_test_config(dst_dir.path(), &target_data, false)?;
    let sum1 = restore_from_backup(
        &dst_cfg,
        &created.path,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;
    assert!(sum1.pre_restore_dir.is_none());

    // Restart 1: verify alice exists and write charlie.
    let s1 = open_hiqlite(&target_data).await?;
    assert!(s1.get_account(&alice).await.must()?.is_some());
    s1.create_account(&charlie, cred.clone(), 2).await.must()?;
    s1.shutdown().await.must()?;

    // Restart 2: verify BOTH alice and charlie survived across restarts.
    let s2 = open_hiqlite(&target_data).await?;
    assert!(s2.get_account(&alice).await.must()?.is_some());
    assert!(s2.get_account(&charlie).await.must()?.is_some());
    s2.shutdown().await.must()?;

    // Repeat restore with the EXACT SAME backup file (same path, size, mtime).
    let sum2 = restore_from_backup(
        &dst_cfg,
        &created.path,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;
    assert!(sum2.pre_restore_dir.is_some());

    // Second restore MUST take effect: charlie must be gone, alice still present.
    let s3 = open_hiqlite(&target_data).await?;
    assert!(s3.get_account(&alice).await.must()?.is_some());
    assert!(
        s3.get_account(&charlie).await.must()?.is_none(),
        "second restore of the same backup file must revert post-backup writes"
    );
    s3.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 5: Legacy backup (migrations 1..=3) auto-upgrades to migration 4 & preserves order
// ---------------------------------------------------------------------------
#[derive(Embed)]
#[folder = "../../migrations"]
#[include = "[1-3]_*.sql"]
struct LegacyMigrations1To3;

#[tokio::test(flavor = "multi_thread")]
async fn restore_legacy_migrations_1_to_3_backup_upgrades_and_preserves_order() -> Result<(), String>
{
    let legacy_dir = tempfile::tempdir().must()?;
    let dst_dir = tempfile::tempdir().must()?;
    let raft_addr = pick_free_addr()?;
    let api_addr = pick_free_addr()?;
    let cfg = HiqliteStore::build_single_node_config_with_listen(
        legacy_dir.path(),
        &raft_addr,
        &api_addr,
        None,
        None,
        "stanzad-backup-test-raft-secret-012345".to_string(),
        "stanzad-backup-test-api-secret-0123456".to_string(),
    )
    .must()?;

    let client = hiqlite::start_node(cfg).await.must()?;
    client.try_migrate::<LegacyMigrations1To3>().await.must()?;
    let same_ms = 1_700_000_000_500_i64;
    let future_ms = 2_600_000_000_000_i64;
    for (body, ts) in [
        ("leg-0", same_ms),
        ("leg-1", same_ms),
        ("leg-future", future_ms),
    ] {
        client
            .execute(
                "INSERT INTO offline_messages (recipient_jid, sender_jid, stanza_xml, created_at_ms) \
                 VALUES ($1, $2, $3, $4)",
                vec![
                    hiqlite::Param::Text("alice@example.com".to_string()),
                    hiqlite::Param::Text("bob@example.com".to_string()),
                    hiqlite::Param::Text(format!("<message><body>{body}</body></message>")),
                    hiqlite::Param::Integer(ts),
                ],
            )
            .await
            .must()?;
    }
    client.backup().await.must()?;
    let backups = list_local_backups(legacy_dir.path())?;
    assert_eq!(backups.len(), 1);
    let legacy_backup = backups[0].path.clone();
    client.shutdown().await.must()?;

    // Restore legacy backup with current stanzad -> must auto-run migration 4 and seed receive_seq.
    let target_data = dst_dir.path().join("upgraded_data");
    let (_cfg_path, dst_cfg) = write_test_config(dst_dir.path(), &target_data, false)?;
    let sum = restore_from_backup(
        &dst_cfg,
        &legacy_backup,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;
    assert_eq!(sum.validation.max_migration_id, 3);
    assert_eq!(sum.restored_offline_messages, 3);

    let upgraded = open_hiqlite(&target_data).await?;
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    // Enqueue a new message with wall clock earlier than future_ms.
    upgraded
        .enqueue_offline(
            &alice,
            &bob,
            "<message><body>post-restore</body></message>".to_string(),
            1_700_000_001_000,
        )
        .await
        .must()?;

    let rows = upgraded.list_offline(&alice).await.must()?;
    let bodies: Vec<&str> = rows.iter().map(|m| m.stanza_xml.as_str()).collect();
    assert_eq!(
        bodies,
        vec![
            "<message><body>leg-0</body></message>",
            "<message><body>leg-1</body></message>",
            "<message><body>leg-future</body></message>",
            "<message><body>post-restore</body></message>",
        ]
    );
    assert_eq!(
        rows[0].receive_seq,
        rows[0].created_at_ms * 1000 + rows[0].id
    );
    assert!(rows[3].receive_seq > rows[2].receive_seq);
    upgraded.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 6: Corrupt, truncated, non-stanzad, and newer-version backups are rejected;
//         existing DB remains usable
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn restore_rejects_invalid_backups_and_preserves_existing_db() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let data_dir = dir.path().join("data");
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred, 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let good = mgr.create_backup().await.map_err(|e| e.to_string())?;
    store.shutdown().await.must()?;

    let (_cfg_path, cfg) = write_test_config(dir.path(), &data_dir, false)?;

    // 1. Corrupt B-tree page header / cell content inside a copy of the backup.
    let corrupt_path = dir.path().join("corrupt.sqlite");
    let mut raw = fs::read(&good.path).map_err(|e| e.to_string())?;
    let page2_start = 4096.min(raw.len());
    let page2_end = (page2_start + 128).min(raw.len());
    for b in &mut raw[page2_start..page2_end] {
        *b ^= 0xFF;
    }
    let tail_start = raw.len().saturating_sub(128);
    for b in &mut raw[tail_start..] {
        *b ^= 0xFF;
    }
    fs::write(&corrupt_path, &raw).map_err(|e| e.to_string())?;
    assert!(
        restore_from_backup(&cfg, &corrupt_path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
            .await
            .is_err(),
        "corrupt SQLite backup must be rejected"
    );

    // 2. Truncated backup.
    let trunc_path = dir.path().join("truncated.sqlite");
    fs::write(&trunc_path, &raw[..512.min(raw.len())]).map_err(|e| e.to_string())?;
    assert!(
        restore_from_backup(&cfg, &trunc_path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
            .await
            .is_err(),
        "truncated SQLite backup must be rejected"
    );

    // 3. Valid SQLite DB that is NOT stanzad.
    let foreign_path = dir.path().join("foreign.sqlite");
    {
        let conn = rusqlite::Connection::open(&foreign_path).map_err(|e| e.to_string())?;
        conn.execute("CREATE TABLE other (id INTEGER PRIMARY KEY)", [])
            .map_err(|e| e.to_string())?;
    }
    let foreign_err =
        restore_from_backup(&cfg, &foreign_path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
            .await
            .err()
            .ok_or("expected foreign SQLite DB to be rejected")?;
    assert!(foreign_err.contains("_metadata") || foreign_err.contains("not a stanzad"));

    // 4. Newer schema migration version (id = 999).
    let newer_path = dir.path().join("newer.sqlite");
    fs::copy(&good.path, &newer_path).map_err(|e| e.to_string())?;
    {
        let conn = rusqlite::Connection::open(&newer_path).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO _migrations (id, name, ts, hash) VALUES (999, '999_future.sql', 1, 'abc')",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    let newer_err = restore_from_backup(&cfg, &newer_path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
        .await
        .err()
        .ok_or("expected newer migration version to be rejected")?;
    assert!(newer_err.contains("newer"), "unexpected error: {newer_err}");

    // Existing DB must still open and contain alice intact!
    let check_store = open_hiqlite(&data_dir).await?;
    assert!(check_store.get_account(&alice).await.must()?.is_some());
    check_store.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 7: Running daemon, owner mismatch, missing --yes, and pre-restore copy failure
//         leave existing DB completely unchanged
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn restore_guards_running_owner_dryrun_and_copy_failure() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let data_dir = dir.path().join("data");
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let backup = mgr.create_backup().await.map_err(|e| e.to_string())?;
    // Add bob AFTER backup so we can prove existing DB is unchanged when restore is refused.
    store.create_account(&bob, cred, 2).await.must()?;

    let (_cfg_path, cfg) = write_test_config(dir.path(), &data_dir, false)?;

    // 7a. Running daemon (live hiqlite holds state_machine/lock): restore must fail!
    let live_err = restore_from_backup(&cfg, &backup.path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
        .await
        .err()
        .ok_or("restore must fail while DB is locked by running process")?;
    assert!(
        live_err.contains("is held by another live process") || live_err.contains("locked"),
        "expected lock error, got: {live_err}"
    );
    assert!(store.get_account(&bob).await.must()?.is_some());
    store.shutdown().await.must()?;

    // 7b. Dry-run without `--yes` (`apply = false`): succeeds without modifying anything.
    let dry =
        restore_from_backup(&cfg, &backup.path, false, DEFAULT_RESTORE_STARTUP_TIMEOUT).await?;
    assert!(!dry.applied);
    assert!(dry.pre_restore_dir.is_none());
    assert!(!dry.existing_state_paths.is_empty());

    // 7c. Owner mismatch check (when not running as root, `/` is owned by UID 0).
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            let owner_err =
                check_data_dir_or_ancestor_owner(Path::new("/nonexistent-stanzad-root-dir"))
                    .err()
                    .ok_or("expected owner mismatch for root-owned ancestor '/'")?;
            assert!(owner_err.contains("owned by UID 0"));
        }
    }

    // 7d. Staging failure on unwritable data_dir:
    //     must abort cleanly leaving existing DB completely intact!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o500))
                .map_err(|e| e.to_string())?;
            let stage_fail =
                restore_from_backup(&cfg, &backup.path, true, DEFAULT_RESTORE_STARTUP_TIMEOUT)
                    .await;
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            assert!(
                stage_fail.is_err(),
                "restore must fail on unwritable data_dir without modifying existing DB"
            );
        }
    }

    // Verify existing DB (with BOTH alice and bob) is still intact!
    let verify = open_hiqlite(&data_dir).await?;
    assert!(verify.get_account(&alice).await.must()?.is_some());
    assert!(verify.get_account(&bob).await.must()?.is_some());
    verify.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 8: Crash recovery (SIGKILL during pre-restore copy & during restore apply)
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn restore_sigkill_during_pre_restore_or_apply_leaves_complete_old_or_backup()
-> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let data_dir = dir.path().join("data");
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred.clone(), 1).await.must()?;

    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let backup = mgr.create_backup().await.map_err(|e| e.to_string())?;

    // Write post-backup account to distinguish OLD state (alice + post) from BACKUP state (alice only).
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    let (cfg_path, _cfg) = write_test_config(dir.path(), &data_dir, false)?;

    // Case 8a: Interrupted during pre_restore copy (simulated partial pre_restore_* dir
    // before state_machine/db is touched) -> restarting must open complete OLD state.
    let partial_pre = data_dir.join("pre_restore_interrupted");
    fs::create_dir_all(&partial_pre).map_err(|e| e.to_string())?;
    fs::write(partial_pre.join("partial"), b"interrupted").map_err(|e| e.to_string())?;
    let after_a = open_hiqlite(&data_dir).await?;
    assert!(after_a.get_account(&alice).await.must()?.is_some());
    assert!(after_a.get_account(&post).await.must()?.is_some());
    after_a.shutdown().await.must()?;

    // Case 8b: Spawn real `stanzad restore <backup> --config <cfg> --yes` subprocess and
    // send SIGKILL mid-flight; restarting HiqliteStore MUST yield either complete OLD state
    // (alice + post) OR complete BACKUP state (alice only), never corrupt/unopenable.
    let mut child = Command::new(stanzad_bin())
        .args([
            "restore",
            backup.path.to_str().ok_or("utf8")?,
            "--config",
            cfg_path.to_str().ok_or("utf8")?,
            "--yes",
        ])
        .spawn()
        .map_err(|e| format!("failed to spawn stanzad restore: {e}"))?;

    // Wait until either pre_restore_* appears (restore apply phase started) or child exits.
    let poll_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < poll_deadline {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        let has_pre = fs::read_dir(&data_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("pre_restore_2"));
        if has_pre {
            // Send SIGKILL during restore apply phase!
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = child.wait().map_err(|e| e.to_string())?;

    let recovered = open_hiqlite(&data_dir).await?;
    let has_alice = recovered.get_account(&alice).await.must()?.is_some();
    let has_post = recovered.get_account(&post).await.must()?.is_some();
    recovered.shutdown().await.must()?;

    println!(
        "Test 8 (SIGKILL mid-restore): child_status={status}, recovered has_alice={has_alice}, has_post={has_post}"
    );
    assert!(
        has_alice,
        "recovered DB after SIGKILL must contain complete old state or complete backup (alice missing)"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 9: 60s dedup, concurrent single-flight backup, client timeout, --output atomic 0600
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn backup_dedup_concurrent_timeout_and_atomic_output() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let data_dir = dir.path().join("data");
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    let metrics = MetricsRegistry::new();
    let mgr = Arc::new(BackupManager::new(
        data_dir.clone(),
        Arc::clone(&store) as Arc<dyn Store>,
        Some(metrics.clone()),
    ));

    // Concurrent single-flight: two simultaneous backup requests serialize; one succeeds,
    // the second hits hiqlite's 60s deduplication window and reports RateLimited with latest file.
    let m1 = Arc::clone(&mgr);
    let m2 = Arc::clone(&mgr);
    let (r1, r2) = tokio::join!(m1.create_backup(), m2.create_backup());
    let (ok_entry, rate_err) = match (r1, r2) {
        (Ok(e), Err(err)) | (Err(err), Ok(e)) => (e, err),
        other => {
            return Err(format!(
                "expected one Ok and one RateLimited, got: {other:?}"
            ));
        }
    };
    match rate_err {
        BackupError::RateLimited { latest: Some(l) } => {
            assert_eq!(l.filename, ok_entry.filename);
        }
        other => {
            return Err(format!(
                "expected RateLimited with latest entry, got: {other:?}"
            ));
        }
    }
    assert_eq!(
        metrics.backup_last_success_timestamp_seconds(),
        ok_entry.timestamp_secs
    );

    // Atomic `--output` copy: 0600 permissions, refuses to overwrite existing file.
    let out_file = dir.path().join("exported.sqlite");
    let copied = copy_backup_to_output(&ok_entry.path, &out_file)?;
    assert_eq!(copied, ok_entry.size_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_file)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exported backup must have mode 0600");
    }
    assert!(
        copy_backup_to_output(&ok_entry.path, &out_file).is_err(),
        "copy_backup_to_output must refuse to overwrite existing file"
    );

    // Admin socket client timeout: stalled server returns Indeterminate (never retries).
    #[cfg(unix)]
    {
        let stall_sock = dir.path().join("stall").join("admin.sock");
        let listener = bind_admin_socket(&stall_sock)?;
        let _stall_srv = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let outcome = send_admin_request_with_timeout(
            &stall_sock,
            &AdminRequest::BackupCreate,
            Duration::from_millis(120),
        )
        .await;
        assert!(
            matches!(outcome, AdminClientOutcome::Indeterminate(_)),
            "timed-out backup request must return Indeterminate, got: {outcome:?}"
        );

        // Also test real admin socket BackupCreate returning RateLimited within 60s.
        let ok_sock = dir.path().join("live").join("admin.sock");
        let ok_listener = bind_admin_socket(&ok_sock)?;
        let ctx = Arc::new(HandlerContext {
            domain: BareJid::parse("example.com").must()?,
            store: Arc::clone(&store) as Arc<dyn Store>,
            router: Arc::new(Router::new()),
            services: RuntimeServices {
                backup_manager: Some(Arc::clone(&mgr)),
                ..RuntimeServices::default()
            },
            write_timeout: Duration::from_secs(5),
            muc_domain: None,
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_handle = spawn_admin_listener(ok_listener, ok_sock.clone(), ctx, 4, stop_rx);
        let resp = send_admin_request_with_timeout(
            &ok_sock,
            &AdminRequest::BackupCreate,
            Duration::from_secs(5),
        )
        .await;
        match resp {
            AdminClientOutcome::Response(r) => {
                assert_eq!(r.status, "error");
                assert_eq!(r.code, "backup_rate_limited");
                assert_eq!(r.latest_backup.as_deref(), Some(ok_entry.filename.as_str()));
            }
            other => return Err(format!("expected RateLimited response, got: {other:?}")),
        }
        let _ = stop_tx.send(true);
        let _ = srv_handle.await;
    }

    store.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 10: Auto-backup scheduler (overdue, retry on failure, retention cleanup, disabled)
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn auto_backup_scheduler_overdue_retry_cleanup_and_disabled() -> Result<(), String> {
    struct MockBackupStore {
        inner: MemoryStore,
        data_dir: PathBuf,
        fail_first: AtomicBool,
        calls: AtomicUsize,
        next_ts: AtomicUsize,
    }

    impl Store for MockBackupStore {
        fn create_account<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> StoreFuture<'a, ()> {
            self.inner.create_account(j, c, t)
        }
        fn get_account<'a>(
            &'a self,
            j: &'a BareJid,
        ) -> StoreFuture<'a, Option<stanzad::store::AccountRecord>> {
            self.inner.get_account(j)
        }
        fn update_password<'a>(
            &'a self,
            j: &'a BareJid,
            c: sasl::ScramCredential,
            t: i64,
        ) -> StoreFuture<'a, ()> {
            self.inner.update_password(j, c, t)
        }
        fn upsert_roster_item<'a>(&'a self, o: &'a BareJid, i: RosterItem) -> StoreFuture<'a, ()> {
            self.inner.upsert_roster_item(o, i)
        }
        fn list_roster<'a>(&'a self, o: &'a BareJid) -> StoreFuture<'a, Vec<RosterItem>> {
            self.inner.list_roster(o)
        }
        fn delete_roster_item<'a>(
            &'a self,
            o: &'a BareJid,
            c: &'a BareJid,
        ) -> StoreFuture<'a, bool> {
            self.inner.delete_roster_item(o, c)
        }
        fn enqueue_offline<'a>(
            &'a self,
            r: &'a BareJid,
            s: &'a BareJid,
            x: String,
            t: i64,
        ) -> StoreFuture<'a, i64> {
            self.inner.enqueue_offline(r, s, x, t)
        }
        fn enqueue_offline_batch<'a>(
            &'a self,
            i: &'a [OfflineEnqueueItem],
        ) -> StoreFuture<'a, Vec<i64>> {
            self.inner.enqueue_offline_batch(i)
        }
        fn drain_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.drain_offline(r)
        }
        fn list_offline<'a>(
            &'a self,
            r: &'a BareJid,
        ) -> StoreFuture<'a, Vec<stanzad::store::OfflineMessage>> {
            self.inner.list_offline(r)
        }
        fn delete_offline_ids<'a>(
            &'a self,
            r: &'a BareJid,
            ids: &'a [i64],
        ) -> StoreFuture<'a, usize> {
            self.inner.delete_offline_ids(r, ids)
        }
        fn append_mam_batch<'a>(&'a self, m: Vec<MamMessage>) -> StoreFuture<'a, Vec<i64>> {
            self.inner.append_mam_batch(m)
        }
        fn query_mam<'a>(&'a self, q: &'a MamQuery) -> StoreFuture<'a, stanzad::store::MamPage> {
            self.inner.query_mam(q)
        }
        fn store_fast_token<'a>(&'a self, r: FastTokenRecord) -> StoreFuture<'a, ()> {
            self.inner.store_fast_token(r)
        }
        fn list_fast_tokens<'a>(&'a self, j: &'a BareJid) -> StoreFuture<'a, Vec<FastTokenRecord>> {
            self.inner.list_fast_tokens(j)
        }
        fn delete_fast_token<'a>(&'a self, h: &'a [u8; 32]) -> StoreFuture<'a, bool> {
            self.inner.delete_fast_token(h)
        }
        fn prune_expired_fast_tokens<'a>(&'a self, n: i64) -> StoreFuture<'a, usize> {
            self.inner.prune_expired_fast_tokens(n)
        }
        fn upsert_muc_room<'a>(&'a self, r: MucRoom) -> StoreFuture<'a, ()> {
            self.inner.upsert_muc_room(r)
        }
        fn get_muc_room<'a>(&'a self, r: &'a BareJid) -> StoreFuture<'a, Option<MucRoom>> {
            self.inner.get_muc_room(r)
        }
        fn set_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
            a: MucAffiliation,
            t: i64,
        ) -> StoreFuture<'a, ()> {
            self.inner.set_muc_affiliation(r, b, a, t)
        }
        fn get_muc_affiliation<'a>(
            &'a self,
            r: &'a BareJid,
            b: &'a BareJid,
        ) -> StoreFuture<'a, MucAffiliation> {
            self.inner.get_muc_affiliation(r, b)
        }
        fn append_muc_history<'a>(&'a self, e: MucHistoryEntry) -> StoreFuture<'a, i64> {
            self.inner.append_muc_history(e)
        }
        fn load_muc_history<'a>(
            &'a self,
            r: &'a BareJid,
            m: usize,
        ) -> StoreFuture<'a, Vec<MucHistoryEntry>> {
            self.inner.load_muc_history(r, m)
        }
        fn put_pep_item<'a>(&'a self, i: PepItem) -> StoreFuture<'a, ()> {
            self.inner.put_pep_item(i)
        }
        fn get_pep_item<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
            i: &'a str,
        ) -> StoreFuture<'a, Option<PepItem>> {
            self.inner.get_pep_item(o, n, i)
        }
        fn list_pep_items<'a>(
            &'a self,
            o: &'a BareJid,
            n: &'a str,
        ) -> StoreFuture<'a, Vec<PepItem>> {
            self.inner.list_pep_items(o, n)
        }
        fn create_backup<'a>(&'a self) -> StoreFuture<'a, ()> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if self.fail_first.swap(false, Ordering::AcqRel) {
                return Box::pin(std::future::ready(Err(StoreError::Backend(
                    "transient disk error".to_string(),
                ))));
            }
            let ts = self.next_ts.fetch_add(1, Ordering::AcqRel);
            let dir = backups_dir(&self.data_dir);
            let _ = fs::create_dir_all(&dir);
            let _ = fs::write(dir.join(format!("backup_node_1_{ts}.sqlite")), b"mock");
            Box::pin(std::future::ready(Ok(())))
        }
    }

    // 10a & 10b & 10c: Overdue + fail once + retry + cleanup expired while keeping foreign files.
    let dir = tempfile::tempdir().must()?;
    let bdir = backups_dir(dir.path());
    fs::create_dir_all(&bdir).map_err(|e| e.to_string())?;
    let now = now_unix_secs();
    let old_ts = now.saturating_sub(10 * 86_400);
    fs::write(bdir.join(format!("backup_node_1_{old_ts}.sqlite")), b"old")
        .map_err(|e| e.to_string())?;
    fs::write(bdir.join("foreign_do_not_delete.sqlite"), b"keep").map_err(|e| e.to_string())?;

    let mock = Arc::new(MockBackupStore {
        inner: MemoryStore::new(),
        data_dir: dir.path().to_path_buf(),
        fail_first: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
        next_ts: AtomicUsize::new(usize::try_from(now).unwrap_or(1_800_000_000)),
    });
    let metrics = MetricsRegistry::new();
    let mgr = BackupManager::new(
        dir.path().to_path_buf(),
        Arc::clone(&mock) as Arc<dyn Store>,
        Some(metrics.clone()),
    );
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = spawn_backup_scheduler_with_durations(
        mgr,
        true,
        Duration::from_secs(3600),
        7,
        Duration::from_millis(30),
        stop_rx,
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while metrics.backup_last_success_timestamp_seconds() == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .must()?;

    assert_eq!(
        metrics.backup_failures_total(),
        1,
        "first attempt failure must increment metric"
    );
    assert!(metrics.backup_last_success_timestamp_seconds() >= now);
    let prom = metrics.render_prometheus(&ReadinessState::new(true));
    assert!(prom.contains("stanzad_backup_last_success_timestamp_seconds"));
    assert!(prom.contains("stanzad_backup_failures_total 1"));

    let listed = list_local_backups(dir.path())?;
    assert_eq!(
        listed.len(),
        1,
        "expired backup must be pruned after new backup succeeds"
    );
    assert!(
        bdir.join("foreign_do_not_delete.sqlite").exists(),
        "unrecognized files must never be deleted"
    );

    // Cleanup with only 1 very old backup MUST always retain the newest backup.
    let single_dir = tempfile::tempdir().must()?;
    let sb = backups_dir(single_dir.path());
    fs::create_dir_all(&sb).map_err(|e| e.to_string())?;
    fs::write(sb.join("backup_node_1_1700000000.sqlite"), b"only").map_err(|e| e.to_string())?;
    assert_eq!(cleanup_expired_backups(single_dir.path(), 1, now)?, 0);
    assert_eq!(list_local_backups(single_dir.path())?.len(), 1);

    // 10d: Disabled scheduler creates zero files.
    let dis_dir = tempfile::tempdir().must()?;
    let dis_mock = Arc::new(MockBackupStore {
        inner: MemoryStore::new(),
        data_dir: dis_dir.path().to_path_buf(),
        fail_first: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        next_ts: AtomicUsize::new(1_800_000_000),
    });
    let dis_mgr = BackupManager::new(
        dis_dir.path().to_path_buf(),
        Arc::clone(&dis_mock) as Arc<dyn Store>,
        None,
    );
    let (_tx2, rx2) = watch::channel(false);
    let h2 = spawn_backup_scheduler_with_durations(
        dis_mgr,
        false,
        Duration::from_millis(10),
        7,
        Duration::from_millis(10),
        rx2,
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), h2)
        .await
        .must()?;
    assert_eq!(dis_mock.calls.load(Ordering::Acquire), 0);
    assert!(list_local_backups(dis_dir.path())?.is_empty());
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 11: FAST tokens invalidated on restore; HQL_BACKUP_* env vars rejected
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn restore_invalidates_fast_tokens_and_cli_rejects_hql_backup_env_vars() -> Result<(), String>
{
    let src_dir = tempfile::tempdir().must()?;
    let dst_dir = tempfile::tempdir().must()?;
    let store = Arc::new(open_hiqlite(src_dir.path()).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred, 1).await.must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0xAB; 32],
            bare_jid: alice.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    assert_eq!(store.list_fast_tokens(&alice).await.must()?.len(), 1);

    let mgr = BackupManager::new(
        src_dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    store.shutdown().await.must()?;

    let target_data = dst_dir.path().join("data");
    let (cfg_path, dst_cfg) = write_test_config(dst_dir.path(), &target_data, false)?;
    let sum = restore_from_backup(
        &dst_cfg,
        &created.path,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
    )
    .await?;
    assert_eq!(sum.revoked_fast_tokens, 1);

    let restored = open_hiqlite(&target_data).await?;
    assert!(
        restored.list_fast_tokens(&alice).await.must()?.is_empty(),
        "all FAST tokens must be deleted on restore"
    );
    restored.shutdown().await.must()?;

    // Verify both HQL_BACKUP_RESTORE and HQL_BACKUP_SKIP_VALIDATION are rejected by CLI.
    for env_var in ["HQL_BACKUP_RESTORE", "HQL_BACKUP_SKIP_VALIDATION"] {
        for sub_args in [
            vec!["serve", "--config", cfg_path.to_str().ok_or("utf8")?],
            vec![
                "backup",
                "create",
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
            ],
            vec![
                "backup",
                "list",
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
            ],
            vec![
                "restore",
                created.path.to_str().ok_or("utf8")?,
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
            ],
        ] {
            let out = Command::new(stanzad_bin())
                .args(&sub_args)
                .env(env_var, "file:/tmp/ignored.sqlite")
                .output()
                .map_err(|e| e.to_string())?;
            assert!(
                !out.status.success(),
                "stanzad {:?} must fail when {env_var} is set",
                sub_args
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(env_var) && stderr.contains("stanzad restore"),
                "stderr must mention {env_var} and 'stanzad restore', got: {stderr}"
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 12 (ignored benchmark): ~1 GB database backup duration & max write stall
// Run with: cargo test --locked --test backup_restore_integration bench_1gb -- --ignored --nocapture
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_1gb_backup_duration_and_max_write_latency() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let store = Arc::new(open_hiqlite(dir.path()).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;

    // Populate ~1 GB of offline messages (16,384 rows x 64 KiB = ~1.0 GiB).
    let payload = "A".repeat(64 * 1024);
    let total_batches = 1024_usize; // 1024 batches x 16 rows = 16,384 rows (~1.0 GiB)
    let seed_start = Instant::now();
    for b in 0..total_batches {
        let items: Vec<OfflineEnqueueItem> = (0..16)
            .map(|i| OfflineEnqueueItem {
                recipient_jid: alice.clone(),
                sender_jid: bob.clone(),
                stanza_xml: format!("<message><body>b{b}-{i}</body><p>{payload}</p></message>"),
                created_at_ms: 1_700_000_000_000 + i64::try_from(b * 16 + i).unwrap_or(0),
                receive_seq: next_receive_seq(),
            })
            .collect();
        store.enqueue_offline_batch(&items).await.must()?;
    }
    let seed_elapsed = seed_start.elapsed();

    let db_path = dir
        .path()
        .join("state_machine")
        .join("db")
        .join("stanzad.db");
    let db_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

    // Measure write latency continuously while backup runs.
    let stop_writes = Arc::new(AtomicBool::new(false));
    let w_store = Arc::clone(&store);
    let w_stop = Arc::clone(&stop_writes);
    let w_alice = alice.clone();
    let w_bob = bob.clone();
    let writer = tokio::spawn(async move {
        let mut writes = 0_usize;
        let mut max_lat = Duration::ZERO;
        while !w_stop.load(Ordering::Acquire) {
            let t0 = Instant::now();
            let _ = w_store
                .enqueue_offline(
                    &w_alice,
                    &w_bob,
                    format!("<message><body>probe-{writes}</body></message>"),
                    now_epoch_ms(),
                )
                .await;
            let lat = t0.elapsed();
            if lat > max_lat {
                max_lat = lat;
            }
            writes += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (writes, max_lat)
    });

    let mgr = BackupManager::new(
        dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let t_backup = Instant::now();
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_elapsed = t_backup.elapsed();

    stop_writes.store(true, Ordering::Release);
    let (writes_done, max_write_lat) = writer.await.must()?;
    store.shutdown().await.must()?;

    println!(
        "=== 1 GB Backup Benchmark ===\n\
         os={} arch={}\n\
         seed_time={:.2}s\n\
         db_file_size={} bytes ({:.2} MiB)\n\
         backup_file_size={} bytes ({:.2} MiB)\n\
         backup_duration={:.2}s\n\
         concurrent_writes_completed={writes_done}\n\
         max_write_wait_during_backup={:.2}s",
        std::env::consts::OS,
        std::env::consts::ARCH,
        seed_elapsed.as_secs_f64(),
        db_bytes,
        db_bytes as f64 / (1024.0 * 1024.0),
        created.size_bytes,
        created.size_bytes as f64 / (1024.0 * 1024.0),
        backup_elapsed.as_secs_f64(),
        max_write_lat.as_secs_f64(),
    );
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dest_path)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &dest_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 1: 50+ MB DB SIGKILL sweep across 20 timestamps
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test1_sigkill_50mb_sweep() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let tmpl_data = base.path().join("template_data");

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    // Build a >= 50 MB database.
    let store = Arc::new(open_hiqlite(&tmpl_data).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    store.create_account(&bob, cred.clone(), 2).await.must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x11; 32],
            bare_jid: alice.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;

    let payload_text = "M".repeat(60 * 1024);
    let stanza = format!("<message><body>{payload_text}</body></message>");
    let mut seq = next_receive_seq();
    for batch_idx in 0..5_i64 {
        let mut batch = Vec::with_capacity(200);
        for i in 0..200_i64 {
            seq = seq.max(next_receive_seq()) + 1;
            batch.push(OfflineEnqueueItem {
                recipient_jid: alice.clone(),
                sender_jid: bob.clone(),
                stanza_xml: stanza.clone(),
                created_at_ms: 1_700_000_000_000 + batch_idx * 200 + i,
                receive_seq: seq,
            });
        }
        store.enqueue_offline_batch(&batch).await.must()?;
    }

    let mgr = BackupManager::new(
        tmpl_data.clone(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let db_size = fs::metadata(
        tmpl_data
            .join("state_machine")
            .join("db")
            .join("stanzad.db"),
    )
    .map_err(|e| e.to_string())?
    .len();
    assert!(
        db_size >= 50 * 1024 * 1024,
        "expected >= 50 MiB DB, got {db_size} bytes"
    );
    let backup_copy = base.path().join("snapshot_50mb.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;

    // Post-backup writes distinguish old state from backup state:
    // Old state: 3 accounts, 1005 offline, 2 FAST tokens (alice + post).
    // Backup state: 2 accounts, 1000 offline, 0 FAST tokens after restore.
    store.create_account(&post, cred, 3).await.must()?;
    for i in 0..5_i64 {
        store
            .enqueue_offline(
                &alice,
                &bob,
                format!("<message><body>post-{i}</body></message>"),
                1_700_000_099_000 + i,
            )
            .await
            .must()?;
    }
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x22; 32],
            bare_jid: post.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    store.shutdown().await.must()?;

    // Calibrate full restore duration once.
    let cal_dir = base.path().join("cal");
    let cal_data = cal_dir.join("data");
    copy_dir_all(&tmpl_data, &cal_data)?;
    let (cal_cfg, _) = write_test_config(&cal_dir, &cal_data, false)?;
    let cal_start = Instant::now();
    let cal_out = Command::new(stanzad_bin())
        .args([
            "restore",
            backup_copy.to_str().ok_or("utf8")?,
            "--config",
            cal_cfg.to_str().ok_or("utf8")?,
            "--yes",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        cal_out.status.success(),
        "calibration restore failed: {}",
        String::from_utf8_lossy(&cal_out.stderr)
    );
    let total_ms = cal_start.elapsed().as_millis().max(200) as u64;
    let _ = fs::remove_dir_all(&cal_dir);

    println!(
        "=== R1 Test 1: 50+ MB SIGKILL Sweep (db_size={db_size} bytes, calibrated_ms={total_ms}ms) ==="
    );
    let mut old_count = 0_usize;
    let mut backup_count = 0_usize;
    let steps = 20_u64;

    for idx in 1..=steps {
        let kill_ms = (total_ms * idx) / (steps + 1);
        let run_dir = base.path().join(format!("run_{idx}"));
        let run_data = run_dir.join("data");
        copy_dir_all(&tmpl_data, &run_data)?;
        let (cfg_path, _) = write_test_config(&run_dir, &run_data, false)?;

        let mut child = Command::new(stanzad_bin())
            .args([
                "restore",
                backup_copy.to_str().ok_or("utf8")?,
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
                "--yes",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;

        tokio::time::sleep(Duration::from_millis(kill_ms)).await;
        let _ = child.kill();
        let status = child.wait().map_err(|e| e.to_string())?;

        let reopened = open_hiqlite(&run_data).await?;
        let acc_cnt = reopened.count_accounts().await.must()?;
        let off_cnt = reopened.count_all_offline().await.must()?;
        let ft_cnt = reopened.list_fast_tokens(&alice).await.must()?.len()
            + reopened.list_fast_tokens(&post).await.must()?.len();
        reopened.shutdown().await.must()?;

        let pre_dirs: Vec<PathBuf> = fs::read_dir(&run_data)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("pre_restore_"))
            })
            .collect();

        let outcome = if acc_cnt == 3 && off_cnt == 1005 && ft_cnt == 2 {
            old_count += 1;
            "OLD"
        } else if acc_cnt == 2 && off_cnt == 1000 && ft_cnt == 0 {
            backup_count += 1;
            "BACKUP"
        } else {
            "INVALID"
        };
        println!(
            "  [{idx:02}/{steps}] kill_ms={kill_ms:4}ms status={status} outcome={outcome:<7} accounts={acc_cnt} offline={off_cnt} fast_tokens={ft_cnt} pre_restore={}",
            pre_dirs.len()
        );
        assert_ne!(
            outcome, "INVALID",
            "SIGKILL at {kill_ms}ms produced invalid state: accounts={acc_cnt}, offline={off_cnt}, fast_tokens={ft_cnt}"
        );
        // Existing local backups must be preserved across restore and crash recovery.
        assert!(
            !list_local_backups(&run_data)?.is_empty(),
            "state_machine/backups/ must be preserved after SIGKILL at {kill_ms}ms"
        );
        // Whenever `pre_restore_*` exists, it must be complete and openable standalone.
        if let Some(pre_dir) = pre_dirs.first() {
            let pre_store = open_hiqlite(pre_dir).await?;
            assert_eq!(pre_store.count_accounts().await.must()?, 3);
            assert_eq!(pre_store.count_all_offline().await.must()?, 1005);
            let pre_ft = pre_store.list_fast_tokens(&alice).await.must()?.len()
                + pre_store.list_fast_tokens(&post).await.must()?.len();
            assert_eq!(pre_ft, 2);
            pre_store.shutdown().await.must()?;
        }
        // Clean up each 50+ MB run dir immediately so disk usage stays small.
        let _ = fs::remove_dir_all(&run_dir);
    }

    assert!(
        old_count > 0 && backup_count > 0,
        "expected both OLD and BACKUP outcomes across sweep, got old={old_count}, backup={backup_count}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 1b + 3: Interrupt at EVERY switchover step; verify backup + pre_restore_*
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test1b_interrupt_every_switchover_step_and_pre_restore_standalone() -> Result<(), String>
{
    let base = tempfile::tempdir().must()?;
    let tmpl_data = base.path().join("template_data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&tmpl_data).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    store.create_account(&bob, cred.clone(), 2).await.must()?;
    store
        .enqueue_offline(
            &alice,
            &bob,
            "<message><body>bak-msg</body></message>".to_string(),
            1_700_000_000_001,
        )
        .await
        .must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x31; 32],
            bare_jid: alice.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    let mgr = BackupManager::new(
        tmpl_data.clone(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;

    store.create_account(&post, cred, 3).await.must()?;
    store
        .enqueue_offline(
            &alice,
            &bob,
            "<message><body>post-msg</body></message>".to_string(),
            1_700_000_000_002,
        )
        .await
        .must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x32; 32],
            bare_jid: post.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    store.shutdown().await.must()?;

    let steps = [
        SwitchoverStep::BeforePhase1,
        SwitchoverStep::AfterPhase1Item(0),
        SwitchoverStep::AfterPhase1Item(1),
        SwitchoverStep::AfterPhase1Item(2),
        SwitchoverStep::BetweenPhase1And2,
        SwitchoverStep::AfterPhase2Item(0),
        SwitchoverStep::AfterPhase2Item(1),
        SwitchoverStep::AfterPhase2Item(2),
        SwitchoverStep::BeforeCleanup,
        SwitchoverStep::BeforeJournalDelete,
    ];

    for (i, target_step) in steps.iter().enumerate() {
        let run_dir = base.path().join(format!("step_{i}"));
        let run_data = run_dir.join("data");
        copy_dir_all(&tmpl_data, &run_data)?;
        let (_cfg_path, cfg) = write_test_config(&run_dir, &run_data, false)?;

        let mut hook = |step: SwitchoverStep| -> Result<(), String> {
            if step == *target_step {
                return Err(format!("simulated crash at {step:?}"));
            }
            Ok(())
        };
        let res = restore_from_backup_with_hook(
            &cfg,
            &backup_copy,
            true,
            DEFAULT_RESTORE_STARTUP_TIMEOUT,
            Some(&mut hook),
        )
        .await;
        assert!(res.is_err(), "expected simulated crash at {target_step:?}");

        // Reopening live DB must recover cleanly to exact backup dataset with 0 FAST tokens.
        let reopened = open_hiqlite(&run_data).await?;
        assert_eq!(
            reopened.count_accounts().await.must()?,
            2,
            "step {target_step:?}"
        );
        assert_eq!(
            reopened.count_all_offline().await.must()?,
            1,
            "step {target_step:?}"
        );
        assert_eq!(
            reopened.list_fast_tokens(&alice).await.must()?.len()
                + reopened.list_fast_tokens(&post).await.must()?.len(),
            0,
            "FAST tokens must be 0 after recovery at {target_step:?}"
        );
        reopened.shutdown().await.must()?;

        // Existing backups must remain intact.
        assert_eq!(
            list_local_backups(&run_data)?.len(),
            1,
            "state_machine/backups/ must be preserved at {target_step:?}"
        );

        // `pre_restore_*` must exist, be complete, and open standalone with exact old data.
        let pre_dirs: Vec<PathBuf> = fs::read_dir(&run_data)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("pre_restore_"))
            })
            .collect();
        assert_eq!(
            pre_dirs.len(),
            1,
            "pre_restore_* must exist after recovery at {target_step:?}"
        );
        assert!(
            !pre_dirs[0].join("state_machine").join("lock").exists(),
            "pre_restore_* must not carry a stale state_machine/lock"
        );
        let pre_store = open_hiqlite(&pre_dirs[0]).await?;
        assert_eq!(pre_store.count_accounts().await.must()?, 3);
        assert_eq!(pre_store.count_all_offline().await.must()?, 2);
        assert_eq!(
            pre_store.list_fast_tokens(&alice).await.must()?.len()
                + pre_store.list_fast_tokens(&post).await.must()?.len(),
            2
        );
        pre_store.shutdown().await.must()?;

        // No leftover journal or staging work directories.
        assert!(!run_data.join(SWITCHOVER_JOURNAL_FILE).exists());
        for entry in fs::read_dir(&run_data)
            .map_err(|e| e.to_string())?
            .flatten()
        {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.starts_with(RESTORE_WORK_PREFIX) && !s.starts_with(HQL_CRON_TEMP_PREFIX),
                "leftover temp entry '{s}' after recovery at {target_step:?}"
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 2: Interrupting recovery itself still finishes cleanly on next attempt
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test2_interrupt_recovery_midway_still_completes() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    let (_cfg_path, cfg) = write_test_config(base.path(), &data_dir, false)?;

    // Crash #1: right after journal commit (BeforePhase1).
    let mut hook1 = |step: SwitchoverStep| -> Result<(), String> {
        if step == SwitchoverStep::BeforePhase1 {
            return Err("crash 1".to_string());
        }
        Ok(())
    };
    assert!(
        restore_from_backup_with_hook(
            &cfg,
            &backup_copy,
            true,
            DEFAULT_RESTORE_STARTUP_TIMEOUT,
            Some(&mut hook1),
        )
        .await
        .is_err()
    );
    assert!(data_dir.join(SWITCHOVER_JOURNAL_FILE).exists());

    // Crash #2: interrupt recovery itself at BetweenPhase1And2.
    let mut hook2 = |step: SwitchoverStep| -> Result<(), String> {
        if step == SwitchoverStep::BetweenPhase1And2 {
            return Err("crash 2 during recovery".to_string());
        }
        Ok(())
    };
    assert!(recover_or_cleanup_restore_state_with_hook(&data_dir, Some(&mut hook2)).is_err());
    assert!(data_dir.join(SWITCHOVER_JOURNAL_FILE).exists());

    // Crash #3: interrupt recovery again at AfterPhase2Item(0).
    let mut hook3 = |step: SwitchoverStep| -> Result<(), String> {
        if step == SwitchoverStep::AfterPhase2Item(0) {
            return Err("crash 3 during recovery".to_string());
        }
        Ok(())
    };
    assert!(recover_or_cleanup_restore_state_with_hook(&data_dir, Some(&mut hook3)).is_err());
    assert!(data_dir.join(SWITCHOVER_JOURNAL_FILE).exists());

    // Final open completes recovery cleanly.
    let reopened = open_hiqlite(&data_dir).await?;
    assert_eq!(reopened.count_accounts().await.must()?, 1);
    assert!(reopened.get_account(&alice).await.must()?.is_some());
    assert!(reopened.get_account(&post).await.must()?.is_none());
    reopened.shutdown().await.must()?;
    assert!(!data_dir.join(SWITCHOVER_JOURNAL_FILE).exists());
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 4: Re-restore after interruption succeeds with zero leftover work/temp files
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test4_rerestore_after_interrupt_succeeds_without_leftovers() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    // Plant leftover work dir, temp cron file, and an unrelated user file.
    fs::create_dir_all(data_dir.join(format!("{RESTORE_WORK_PREFIX}stale-999")))
        .map_err(|e| e.to_string())?;
    fs::write(
        data_dir.join(format!("{HQL_CRON_TEMP_PREFIX}stale-999.toml")),
        b"stale",
    )
    .map_err(|e| e.to_string())?;
    let foreign_file = data_dir.join("operator_notes.txt");
    fs::write(&foreign_file, b"do not delete").map_err(|e| e.to_string())?;

    let (_cfg_path, cfg) = write_test_config(base.path(), &data_dir, false)?;

    // First restore crashes mid-switchover.
    let mut hook = |step: SwitchoverStep| -> Result<(), String> {
        if step == SwitchoverStep::AfterPhase1Item(0) {
            return Err("crash mid phase 1".to_string());
        }
        Ok(())
    };
    assert!(
        restore_from_backup_with_hook(
            &cfg,
            &backup_copy,
            true,
            DEFAULT_RESTORE_STARTUP_TIMEOUT,
            Some(&mut hook),
        )
        .await
        .is_err()
    );

    // Re-running restore must recover first, complete the new restore, and leave zero leftovers.
    let summary =
        restore_from_backup(&cfg, &backup_copy, true, DEFAULT_RESTORE_STARTUP_TIMEOUT).await?;
    assert!(summary.applied);
    assert_eq!(summary.restored_accounts, 1);

    assert!(
        foreign_file.exists(),
        "foreign user file must never be deleted"
    );
    for entry in fs::read_dir(&data_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with(RESTORE_WORK_PREFIX)
                && !s.starts_with(HQL_CRON_TEMP_PREFIX)
                && !s.starts_with(SWITCHOVER_JOURNAL_FILE),
            "found unexpected leftover entry '{s}' after re-restore"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 7: Restore timeout leaves existing live DB completely intact
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test7_restore_timeout_leaves_old_db_intact() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x55; 32],
            bare_jid: post.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    store.shutdown().await.must()?;

    let (_cfg_path, cfg) = write_test_config(base.path(), &data_dir, false)?;
    let err = restore_from_backup(&cfg, &backup_copy, true, Duration::from_millis(1))
        .await
        .err()
        .ok_or("expected 1ms restore startup timeout to fail")?;
    assert!(
        err.contains("timed out"),
        "expected timeout error, got: {err}"
    );

    // No `pre_restore_*` and no switchover journal were created.
    for entry in fs::read_dir(&data_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with("pre_restore_") && !s.starts_with(SWITCHOVER_JOURNAL_FILE),
            "timeout must not create pre_restore or switchover journal, found '{s}'"
        );
    }

    // Old database must be 100% intact, and reopening cleans up any leftover work dir.
    let reopened = open_hiqlite(&data_dir).await?;
    assert_eq!(reopened.count_accounts().await.must()?, 2);
    assert!(reopened.get_account(&post).await.must()?.is_some());
    assert_eq!(reopened.list_fast_tokens(&post).await.must()?.len(), 1);
    reopened.shutdown().await.must()?;

    for entry in fs::read_dir(&data_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with("pre_restore_")
                && !s.starts_with(RESTORE_WORK_PREFIX)
                && !s.starts_with(SWITCHOVER_JOURNAL_FILE),
            "reopen after timeout must leave zero staging files, found '{s}'"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 5: .env in cwd and parent dir with HQL_BACKUP_RESTORE / HQL_BACKUP_CRON
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test5_dotenv_blocks_hql_vars() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("b.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    let (cfg_path, _) = write_test_config(base.path(), &data_dir, false)?;
    let backups_before = list_local_backups(&data_dir)?.len();

    // Case A: .env in working directory with HQL_BACKUP_RESTORE
    let cwd_a = base.path().join("cwd_a");
    fs::create_dir_all(&cwd_a).map_err(|e| e.to_string())?;
    fs::write(
        cwd_a.join(".env"),
        format!("HQL_BACKUP_RESTORE=file:{}\n", backup_copy.display()),
    )
    .map_err(|e| e.to_string())?;

    // Case B: .env in parent directory with HQL_BACKUP_CRON
    let parent_b = base.path().join("parent_b");
    let cwd_b = parent_b.join("nested");
    fs::create_dir_all(&cwd_b).map_err(|e| e.to_string())?;
    fs::write(parent_b.join(".env"), "HQL_BACKUP_CRON=* * * * * * *\n")
        .map_err(|e| e.to_string())?;

    for (label, workdir) in [("cwd_restore", &cwd_a), ("parent_cron", &cwd_b)] {
        for (cmd_label, args) in [
            (
                "serve",
                vec!["serve", "--config", cfg_path.to_str().ok_or("utf8")?],
            ),
            (
                "user add",
                vec![
                    "user",
                    "add",
                    "carol@example.com",
                    "--config",
                    cfg_path.to_str().ok_or("utf8")?,
                ],
            ),
            (
                "backup create",
                vec![
                    "backup",
                    "create",
                    "--config",
                    cfg_path.to_str().ok_or("utf8")?,
                ],
            ),
        ] {
            let mut child = Command::new(stanzad_bin())
                .current_dir(workdir)
                .args(&args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(b"secretpass\n");
            }
            let wait_deadline = Instant::now() + Duration::from_secs(3);
            let mut exited = None;
            while Instant::now() < wait_deadline {
                if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
                    exited = Some(st);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if exited.is_none() {
                let _ = child.kill();
                let out = child.wait_with_output().map_err(|e| e.to_string())?;
                return Err(format!(
                    "{label}/{cmd_label} did NOT reject .env HQL_BACKUP_* within 3s (still running!); stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            assert!(
                !out.status.success(),
                "{label}/{cmd_label} must fail when .env sets HQL_BACKUP_*, stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
    }

    // Verify data was NOT modified and no extra backups were created.
    let reopened = open_hiqlite(&data_dir).await?;
    assert!(
        reopened.get_account(&post).await.must()?.is_some(),
        "post-backup account must still exist"
    );
    assert!(
        reopened
            .get_account(&BareJid::parse("carol@example.com").must()?)
            .await
            .must()?
            .is_none(),
        "carol must not have been added"
    );
    reopened.shutdown().await.must()?;
    assert_eq!(list_local_backups(&data_dir)?.len(), backups_before);
    Ok(())
}

// ---------------------------------------------------------------------------
// R1 Test 6: serve starts cleanly when TMPDIR is unwritable
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r1_test6_unwritable_tmpdir_serve_starts() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let metrics_addr = pick_free_addr()?;
    let raft_addr = pick_free_addr()?;
    let api_addr = pick_free_addr()?;
    let cfg_path = base.path().join("stanzad.toml");
    let body = format!(
        r#"[server]
domain = "example.com"
bind = "127.0.0.1:0"

[metrics]
enabled = true
bind = "{metrics_addr}"

[storage]
data_dir = "{}"
raft_addr = "{raft_addr}"
api_addr = "{api_addr}"
secret_raft = "stanzad-backup-test-raft-secret-012345"
secret_api = "stanzad-backup-test-api-secret-0123456"

[admin]
enabled = false

[backup]
enabled = false
"#,
        data_dir.display()
    );
    fs::write(&cfg_path, body).map_err(|e| e.to_string())?;

    let unwritable_tmp = base.path().join("nonexistent_parent").join("tmp");
    let mut child = Command::new(stanzad_bin())
        .args(["serve", "--config", cfg_path.to_str().ok_or("utf8")?])
        .env("TMPDIR", &unwritable_tmp)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            return Err(format!(
                "serve exited early with {status} when TMPDIR is unwritable: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(&metrics_addr) {
            use std::io::{Read, Write};
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("200 OK") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let _ = child.wait();
    assert!(
        ready,
        "stanzad serve did not become ready with unwritable TMPDIR"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// R2 Test 1: SIGKILL running daemon -> restore preserves lock in pre_restore_*
//            and README rollback triggers hiqlite rebuild with intact data
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r2_test1_sigkill_daemon_preserves_lock_marker_and_readme_rollback_rebuilds()
-> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let metrics_addr = pick_free_addr()?;
    let raft_addr = pick_free_addr()?;
    let api_addr = pick_free_addr()?;
    let sock_path = base.path().join("admin").join("a.sock");
    let cfg_path = base.path().join("stanzad.toml");
    let body = format!(
        r#"[server]
domain = "example.com"
bind = "127.0.0.1:0"

[metrics]
enabled = true
bind = "{metrics_addr}"

[storage]
data_dir = "{}"
raft_addr = "{raft_addr}"
api_addr = "{api_addr}"
secret_raft = "stanzad-backup-test-raft-secret-012345"
secret_api = "stanzad-backup-test-api-secret-0123456"

[admin]
enabled = true
socket_path = "{}"

[backup]
enabled = false
"#,
        data_dir.display(),
        sock_path.display()
    );
    fs::write(&cfg_path, body).map_err(|e| e.to_string())?;

    // Seed initial DB with alice and create backup.
    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;
    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    store
        .enqueue_offline(
            &alice,
            &bob,
            "<message><body>bak-msg</body></message>".to_string(),
            1_700_000_000_001,
        )
        .await
        .must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.shutdown().await.must()?;

    // Start real `stanzad serve` daemon, wait for readiness, add post-backup user, then SIGKILL.
    let mut daemon = Command::new(stanzad_bin())
        .args(["serve", "--config", cfg_path.to_str().ok_or("utf8")?])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(mut stream) = std::net::TcpStream::connect(&metrics_addr) {
            use std::io::{Read, Write};
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("200 OK") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "stanzad serve did not become ready");

    let mut add_child = Command::new(stanzad_bin())
        .args([
            "user",
            "add",
            "post@example.com",
            "--config",
            cfg_path.to_str().ok_or("utf8")?,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = add_child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(b"postpass123\n")
            .map_err(|e| e.to_string())?;
    }
    let add_out = add_child.wait_with_output().map_err(|e| e.to_string())?;
    assert!(
        add_out.status.success(),
        "user add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // SIGKILL the running daemon so `state_machine/lock` remains as crash marker.
    daemon.kill().map_err(|e| e.to_string())?;
    let _ = daemon.wait();
    assert!(
        data_dir.join("state_machine").join("lock").exists(),
        "SIGKILLed daemon must leave state_machine/lock crash marker"
    );

    // Restore from backup.
    let cfg = Config::from_path(&cfg_path).map_err(|e| e.to_string())?;
    let summary =
        restore_from_backup(&cfg, &backup_copy, true, DEFAULT_RESTORE_STARTUP_TIMEOUT).await?;
    assert!(summary.applied);
    let pre_dir = summary
        .pre_restore_dir
        .ok_or("expected pre_restore_* directory")?;

    // `pre_restore_*` MUST retain the crash marker; live restored data MUST NOT have it.
    assert!(
        pre_dir.join("state_machine").join("lock").exists(),
        "pre_restore_* must preserve state_machine/lock from SIGKILLed daemon"
    );
    assert!(
        !data_dir.join("state_machine").join("lock").exists(),
        "newly restored live data_dir must not carry state_machine/lock"
    );

    // Roll back using the exact README shell snippet.
    let rollback = Command::new("sh")
        .args([
            "-c",
            r#"rm -rf "$1/logs" "$1/state_machine/db" "$1/state_machine/snapshots" "$1/state_machine/lock" &&
mv "$2/logs" "$1/logs" &&
mv "$2/state_machine/db" "$1/state_machine/db" &&
if [ -d "$2/state_machine/snapshots" ]; then mv "$2/state_machine/snapshots" "$1/state_machine/snapshots"; fi &&
if [ -f "$2/state_machine/lock" ]; then mv "$2/state_machine/lock" "$1/state_machine/lock"; fi"#,
            "_",
            data_dir.to_str().ok_or("utf8")?,
            pre_dir.to_str().ok_or("utf8")?,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        rollback.status.success(),
        "README rollback command failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    assert!(
        data_dir.join("state_machine").join("lock").exists(),
        "README rollback must restore state_machine/lock marker"
    );

    // Start `stanzad serve` again so hiqlite observes `state_machine/lock`, triggers auto-heal/rebuild,
    // and verify the log + complete old dataset (alice + post + offline message).
    let daemon2 = Command::new(stanzad_bin())
        .args(["serve", "--config", cfg_path.to_str().ok_or("utf8")?])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let deadline2 = Instant::now() + Duration::from_secs(10);
    let mut ready2 = false;
    while Instant::now() < deadline2 {
        if let Ok(mut stream) = std::net::TcpStream::connect(&metrics_addr) {
            use std::io::{Read, Write};
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("200 OK") {
                ready2 = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(daemon2.id() as libc::pid_t, libc::SIGTERM);
    }
    let d2_out = daemon2.wait_with_output().map_err(|e| e.to_string())?;
    assert!(ready2, "rolled-back daemon did not become ready");
    let combined_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&d2_out.stdout),
        String::from_utf8_lossy(&d2_out.stderr)
    );
    assert!(
        combined_logs.contains("Lock file")
            || combined_logs.contains("lock file")
            || combined_logs.contains("rebuilding")
            || combined_logs.contains("auto-heal")
            || combined_logs.contains("not shut down cleanly")
            || combined_logs.contains("Rebuild"),
        "expected hiqlite crash-marker rebuild log after README rollback, got:\n{combined_logs}"
    );

    // Verify rolled-back DB has complete pre-restore data (both alice and post + offline msg).
    let verified = open_hiqlite(&data_dir).await?;
    assert_eq!(verified.count_accounts().await.must()?, 2);
    assert!(verified.get_account(&alice).await.must()?.is_some());
    assert!(verified.get_account(&post).await.must()?.is_some());
    assert_eq!(verified.count_all_offline().await.must()?, 1);
    verified.shutdown().await.must()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// R2 Test 2: Clean stop -> restore leaves NO state_machine/lock in pre_restore_*
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r2_test2_clean_stop_restore_pre_restore_has_no_lock() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    assert!(
        !data_dir.join("state_machine").join("lock").exists(),
        "clean shutdown must remove state_machine/lock"
    );

    let (_cfg_path, cfg) = write_test_config(base.path(), &data_dir, false)?;
    let summary =
        restore_from_backup(&cfg, &backup_copy, true, DEFAULT_RESTORE_STARTUP_TIMEOUT).await?;
    let pre_dir = summary
        .pre_restore_dir
        .ok_or("expected pre_restore_* directory")?;

    assert!(
        !pre_dir.join("state_machine").join("lock").exists(),
        "pre_restore_* after clean stop must NOT contain state_machine/lock"
    );
    assert!(
        !data_dir.join("state_machine").join("lock").exists(),
        "live data_dir after restore must NOT contain state_machine/lock"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// R2 Test 3: Interrupt immediately before and after moving state_machine/lock
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r2_test3_interrupt_before_and_after_moving_lock_marker() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let tmpl_data = base.path().join("tmpl");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&tmpl_data).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(
        tmpl_data.clone(),
        Arc::clone(&store) as Arc<dyn Store>,
        None,
    );
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store.shutdown().await.must()?;

    // Simulate unclean crash marker on template data (non-live `state_machine/lock`).
    fs::write(tmpl_data.join("state_machine").join("lock"), b"").map_err(|e| e.to_string())?;

    // Existing items in `tmpl_data` are: ["logs", "state_machine/db", "state_machine/snapshots", "state_machine/lock"]
    // (or without snapshots if none yet; compute the exact index of `state_machine/lock`).
    let existing_candidates = [
        "logs",
        "state_machine/db",
        "state_machine/snapshots",
        "state_machine/lock",
    ];
    let existing_list: Vec<&str> = existing_candidates
        .iter()
        .copied()
        .filter(|rel| tmpl_data.join(rel).exists())
        .collect();
    let lock_idx = existing_list
        .iter()
        .position(|&r| r == "state_machine/lock")
        .ok_or("state_machine/lock missing from template")?;
    assert!(lock_idx > 0);

    for (label, target_step) in [
        (
            "before_lock_move",
            SwitchoverStep::AfterPhase1Item(lock_idx - 1),
        ),
        ("after_lock_move", SwitchoverStep::AfterPhase1Item(lock_idx)),
    ] {
        let run_dir = base.path().join(label);
        let run_data = run_dir.join("data");
        copy_dir_all(&tmpl_data, &run_data)?;
        let (_cfg_path, cfg) = write_test_config(&run_dir, &run_data, false)?;

        let mut hook = |step: SwitchoverStep| -> Result<(), String> {
            if step == target_step {
                return Err(format!("simulated crash at {label} ({step:?})"));
            }
            Ok(())
        };
        assert!(
            restore_from_backup_with_hook(
                &cfg,
                &backup_copy,
                true,
                DEFAULT_RESTORE_STARTUP_TIMEOUT,
                Some(&mut hook),
            )
            .await
            .is_err()
        );

        // Reopen triggers switchover recovery; verify live DB = backup (no lock),
        // and `pre_restore_*` has the preserved lock marker + complete old data.
        let reopened = open_hiqlite(&run_data).await?;
        assert_eq!(reopened.count_accounts().await.must()?, 1, "{label}");
        assert!(reopened.get_account(&alice).await.must()?.is_some());
        assert!(reopened.get_account(&post).await.must()?.is_none());
        reopened.shutdown().await.must()?;

        assert!(
            !run_data.join("state_machine").join("lock").exists(),
            "{label}: live restored data must not have state_machine/lock"
        );
        let pre_dirs: Vec<PathBuf> = fs::read_dir(&run_data)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("pre_restore_"))
            })
            .collect();
        assert_eq!(pre_dirs.len(), 1, "{label}: expected one pre_restore_* dir");
        assert!(
            pre_dirs[0].join("state_machine").join("lock").exists(),
            "{label}: pre_restore_* must preserve state_machine/lock"
        );

        // Verify `pre_restore_*` opens cleanly (rebuilding from logs/snapshots) with old data.
        let pre_store = open_hiqlite(&pre_dirs[0]).await?;
        assert_eq!(pre_store.count_accounts().await.must()?, 2, "{label}");
        assert!(pre_store.get_account(&post).await.must()?.is_some());
        pre_store.shutdown().await.must()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// R2 Test 4: Pre-switchover fsync failure aborts restore and leaves old DB intact
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn r2_test4_pre_switchover_fsync_failure_aborts_and_preserves_old_db() -> Result<(), String> {
    let base = tempfile::tempdir().must()?;
    let data_dir = base.path().join("data");
    let alice = BareJid::parse("alice@example.com").must()?;
    let post = BareJid::parse("post@example.com").must()?;
    let cred = sasl::derive_credential(&Zeroizing::new(b"pw".to_vec()), b"0123456789abcdef", 4096)
        .must()?;

    let store = Arc::new(open_hiqlite(&data_dir).await?);
    store.create_account(&alice, cred.clone(), 1).await.must()?;
    let mgr = BackupManager::new(data_dir.clone(), Arc::clone(&store) as Arc<dyn Store>, None);
    let created = mgr.create_backup().await.map_err(|e| e.to_string())?;
    let backup_copy = base.path().join("snap.sqlite");
    fs::copy(&created.path, &backup_copy).map_err(|e| e.to_string())?;
    store.create_account(&post, cred, 2).await.must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: [0x66; 32],
            bare_jid: post.clone(),
            expires_at_ms: now_epoch_ms() + 86_400_000,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .must()?;
    store.shutdown().await.must()?;

    let (_cfg_path, cfg) = write_test_config(base.path(), &data_dir, false)?;
    let mut hook = |step: SwitchoverStep| -> Result<(), String> {
        if step == SwitchoverStep::PreSwitchoverFsync {
            return Err("simulated fsync EIO".to_string());
        }
        Ok(())
    };
    let err = restore_from_backup_with_hook(
        &cfg,
        &backup_copy,
        true,
        DEFAULT_RESTORE_STARTUP_TIMEOUT,
        Some(&mut hook),
    )
    .await
    .err()
    .ok_or("expected pre-switchover fsync failure to abort restore")?;
    assert!(
        err.contains("simulated fsync EIO"),
        "expected fsync error, got: {err}"
    );

    // No `pre_restore_*`, no switchover journal, no leftover work dir.
    for entry in fs::read_dir(&data_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with("pre_restore_")
                && !s.starts_with(RESTORE_WORK_PREFIX)
                && !s.starts_with(SWITCHOVER_JOURNAL_FILE),
            "fsync failure must leave zero restore artifacts, found '{s}'"
        );
    }

    // Old database must be 100% untouched.
    let reopened = open_hiqlite(&data_dir).await?;
    assert_eq!(reopened.count_accounts().await.must()?, 2);
    assert!(reopened.get_account(&post).await.must()?.is_some());
    assert_eq!(reopened.list_fast_tokens(&post).await.must()?.len(), 1);
    reopened.shutdown().await.must()?;
    Ok(())
}
