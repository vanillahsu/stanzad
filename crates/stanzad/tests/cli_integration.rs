#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use stanzad::jid::BareJid;
use stanzad::sasl;
use stanzad::store::{HiqliteStore, Store};
use stanzad::test_support::Must;
use tempfile::{NamedTempFile, tempdir};

fn stanzad_bin() -> &'static str {
    env!("CARGO_BIN_EXE_stanzad")
}

#[test]
fn version_exits_zero_and_prints_version() -> Result<(), String> {
    let output = Command::new(stanzad_bin()).arg("version").output().must()?;
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).must()?;
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    Ok(())
}

#[test]
fn unknown_subcommand_exits_two() -> Result<(), String> {
    let output = Command::new(stanzad_bin())
        .arg("unknown-cmd")
        .output()
        .must()?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).must()?;
    assert!(stderr.contains("Usage:"));
    Ok(())
}

#[test]
fn check_accepts_valid_config_and_rejects_unknown_field() -> Result<(), String> {
    let valid_file = NamedTempFile::new().must()?;
    std::fs::write(
        valid_file.path(),
        "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n[storage]\nallow_insecure_dev_secrets = true\n",
    )
    .must()?;

    let ok_out = Command::new(stanzad_bin())
        .args(["check", "--config"])
        .arg(valid_file.path())
        .output()
        .must()?;
    assert_eq!(ok_out.status.code(), Some(0));

    let bad_file = NamedTempFile::new().must()?;
    std::fs::write(bad_file.path(), "[server]\nunknown_key = 123\n").must()?;

    let bad_out = Command::new(stanzad_bin())
        .args(["check", "--config"])
        .arg(bad_file.path())
        .output()
        .must()?;
    assert_eq!(bad_out.status.code(), Some(2));
    let stderr = String::from_utf8(bad_out.stderr).must()?;
    assert!(stderr.contains("unknown field"));

    Ok(())
}

fn free_addr() -> Result<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    Ok(addr.to_string())
}

fn run_user_cmd_with_stdin(
    args: &[&str],
    config_path: &std::path::Path,
    password: &str,
) -> Result<std::process::Output, String> {
    let mut child = Command::new(stanzad_bin())
        .args(args)
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .must()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(format!("{password}\n").as_bytes()).must()?;
    }
    child.wait_with_output().must()
}

#[tokio::test]
async fn user_add_duplicate_and_passwd_cli_flow() -> Result<(), String> {
    let data_dir = tempdir().must()?;
    let raft_addr = free_addr()?;
    let api_addr = free_addr()?;
    let cfg_file = NamedTempFile::new().must()?;
    let cfg_toml = format!(
        "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n\
         [storage]\ndata_dir = \"{}\"\nraft_addr = \"{}\"\napi_addr = \"{}\"\n\
         secret_raft = \"cli-test-raft-secret-0123456789\"\n\
         secret_api = \"cli-test-api-secret-0123456789a\"\n",
        data_dir.path().display(),
        raft_addr,
        api_addr,
    );
    std::fs::write(cfg_file.path(), cfg_toml).must()?;

    // Add alice@example.com (initializing brand-new offline DB explicitly)
    let add_out = run_user_cmd_with_stdin(
        &["user", "add", "alice@example.com", "--init-db"],
        cfg_file.path(),
        "old-secret-pw",
    )?;
    assert_eq!(
        add_out.status.code(),
        Some(0),
        "user add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // Duplicate user add must fail with non-zero exit code.
    let dup_out = run_user_cmd_with_stdin(
        &["user", "add", "alice@example.com"],
        cfg_file.path(),
        "another-pw",
    )?;
    assert_ne!(dup_out.status.code(), Some(0));

    // Rotate password.
    let passwd_out = run_user_cmd_with_stdin(
        &["user", "passwd", "alice@example.com"],
        cfg_file.path(),
        "new-secret-pw",
    )?;
    assert_eq!(
        passwd_out.status.code(),
        Some(0),
        "user passwd failed: {}",
        String::from_utf8_lossy(&passwd_out.stderr)
    );

    // Verify stored SCRAM credential matches only the new password.
    let store = HiqliteStore::start_single_node(
        data_dir.path(),
        &raft_addr,
        &api_addr,
        "cli-test-raft-secret-0123456789".to_string(),
        "cli-test-api-secret-0123456789a".to_string(),
    )
    .await
    .must()?;

    let alice = BareJid::parse("alice@example.com").must()?;
    let record = store
        .get_account(&alice)
        .await
        .must()?
        .ok_or_else(|| "expected alice account in hiqlite store".to_string())?;
    store.shutdown().await.must()?;

    assert!(record.credential.iterations >= sasl::MIN_ITERATIONS);
    assert!(!record.credential.salt.is_empty());
    assert_eq!(record.credential.stored_key.len(), 32);
    assert_eq!(record.credential.server_key.len(), 32);

    let old_derived = sasl::derive_credential(
        b"old-secret-pw",
        &record.credential.salt,
        record.credential.iterations,
    )
    .must()?;
    assert!(
        verify_slices_are_equal(&old_derived.stored_key, &record.credential.stored_key).is_err()
    );

    let new_derived = sasl::derive_credential(
        b"new-secret-pw",
        &record.credential.salt,
        record.credential.iterations,
    )
    .must()?;
    assert!(
        verify_slices_are_equal(&new_derived.stored_key, &record.credential.stored_key).is_ok()
    );
    assert!(
        verify_slices_are_equal(&new_derived.server_key, &record.credential.server_key).is_ok()
    );

    Ok(())
}

#[test]
fn check_warns_on_relative_data_dir_and_not_on_absolute() -> Result<(), String> {
    let rel_file = NamedTempFile::new().must()?;
    std::fs::write(
        rel_file.path(),
        "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n\
         [storage]\ndata_dir = \"data/hiqlite\"\nallow_insecure_dev_secrets = true\n",
    )
    .must()?;
    let rel_out = Command::new(stanzad_bin())
        .args(["check", "--config"])
        .arg(rel_file.path())
        .output()
        .must()?;
    assert_eq!(rel_out.status.code(), Some(0));
    let rel_stderr = String::from_utf8(rel_out.stderr).must()?;
    assert!(
        rel_stderr.contains("relative path"),
        "expected relative path warning on stderr, got: {rel_stderr}"
    );

    let abs_dir = tempdir().must()?;
    let abs_file = NamedTempFile::new().must()?;
    std::fs::write(
        abs_file.path(),
        format!(
            "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n\
             [storage]\ndata_dir = \"{}\"\nallow_insecure_dev_secrets = true\n",
            abs_dir.path().display()
        ),
    )
    .must()?;
    let abs_out = Command::new(stanzad_bin())
        .args(["check", "--config"])
        .arg(abs_file.path())
        .output()
        .must()?;
    assert_eq!(abs_out.status.code(), Some(0));
    let abs_stderr = String::from_utf8(abs_out.stderr).must()?;
    assert!(
        !abs_stderr.contains("relative path"),
        "unexpected relative path warning for absolute data_dir: {abs_stderr}"
    );
    Ok(())
}

#[test]
fn offline_user_add_refuses_empty_dir_without_init_db_and_succeeds_with_it() -> Result<(), String> {
    let parent = tempdir().must()?;
    let missing_dir = parent.path().join("no-such-db");
    let raft_addr = free_addr()?;
    let api_addr = free_addr()?;
    let cfg_file = NamedTempFile::new().must()?;
    let cfg_toml = format!(
        "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n\
         [storage]\ndata_dir = \"{}\"\nraft_addr = \"{}\"\napi_addr = \"{}\"\n\
         secret_raft = \"init-db-raft-secret-0123456789\"\n\
         secret_api = \"init-db-api-secret-0123456789a\"\n",
        missing_dir.display(),
        raft_addr,
        api_addr,
    );
    std::fs::write(cfg_file.path(), cfg_toml).must()?;

    // Without --init-db: MUST fail non-zero, print clear error, and NOT create DB dir.
    let refused = run_user_cmd_with_stdin(
        &["user", "add", "alice@example.com"],
        cfg_file.path(),
        "test-pw-123",
    )?;
    assert_ne!(
        refused.status.code(),
        Some(0),
        "expected offline user add without --init-db to fail"
    );
    let refused_err = String::from_utf8(refused.stderr).must()?;
    assert!(
        refused_err.contains("--init-db"),
        "expected --init-db guidance in stderr, got: {refused_err}"
    );
    assert!(
        !missing_dir.exists(),
        "refused user add must not create data_dir"
    );

    // With --init-db: MUST initialize DB and succeed.
    let ok = run_user_cmd_with_stdin(
        &["user", "add", "alice@example.com", "--init-db"],
        cfg_file.path(),
        "test-pw-123",
    )?;
    assert_eq!(
        ok.status.code(),
        Some(0),
        "expected offline user add --init-db to succeed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(missing_dir.exists());
    Ok(())
}

#[test]
fn tuning_json_and_config_schema_and_set_cli_flow() -> Result<(), String> {
    // 1. tuning --json
    let tuning_out = Command::new(stanzad_bin())
        .args(["tuning", "--json"])
        .output()
        .must()?;
    assert_eq!(tuning_out.status.code(), Some(0));
    let tuning_json: serde_json::Value = serde_json::from_slice(&tuning_out.stdout).must()?;
    assert!(tuning_json.is_array());

    // 2. config schema (redacted)
    let schema_out = Command::new(stanzad_bin())
        .args(["config", "schema"])
        .output()
        .must()?;
    assert_eq!(schema_out.status.code(), Some(0));
    let schema_str = String::from_utf8(schema_out.stdout).must()?;
    assert!(!schema_str.contains(stanzad::config::DEV_SECRET_RAFT));
    assert!(!schema_str.contains(stanzad::config::DEV_SECRET_API));

    // 3. config set preserves comments, sets 0640, and leaves file unchanged on invalid key
    let dir = tempdir().must()?;
    let cfg_path = dir.path().join("stanzad.toml");
    let original = "\
# keep this comment
[server]
domain = \"example.com\"
bind = \"127.0.0.1:5222\"
max_connections = 128

[storage]
allow_insecure_dev_secrets = true
";
    std::fs::write(&cfg_path, original).must()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o640)).must()?;
    }

    let ok_set = Command::new(stanzad_bin())
        .args(["config", "set", "server.max_connections", "256", "--config"])
        .arg(&cfg_path)
        .output()
        .must()?;
    assert_eq!(ok_set.status.code(), Some(0));
    let after_ok = std::fs::read_to_string(&cfg_path).must()?;
    assert!(after_ok.contains("# keep this comment"));
    assert!(after_ok.contains("max_connections = 256"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).must()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    let bad_set = Command::new(stanzad_bin())
        .args(["config", "set", "server.unknown_field", "99", "--config"])
        .arg(&cfg_path)
        .output()
        .must()?;
    assert_eq!(bad_set.status.code(), Some(2));
    let after_bad = std::fs::read_to_string(&cfg_path).must()?;
    assert_eq!(after_bad, after_ok);

    Ok(())
}
