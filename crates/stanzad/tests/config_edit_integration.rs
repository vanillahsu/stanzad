#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use stanzad::config_edit::set_config_key;
use stanzad::test_support::Must;

#[test]
fn b3_preserves_trailing_inline_comment() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "\
# Header comment
[server]
domain = \"example.com\"
bind = \"127.0.0.1:5222\"
max_connections = 100  # keep this inline comment

[storage]
allow_insecure_dev_secrets = true
";
    fs::write(&path, original).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let updated = fs::read_to_string(&path).must()?;
    assert!(
        updated.contains("max_connections = 512  # keep this inline comment"),
        "expected inline comment preserved, got:\n{updated}"
    );
    Ok(())
}

#[test]
fn b3_preserves_crlf_line_endings() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "# Header\r\n[server]\r\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\r\nmax_connections = 100\r\n\r\n[storage]\r\nallow_insecure_dev_secrets = true\r\n";
    fs::write(&path, original).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let updated = fs::read_to_string(&path).must()?;
    assert!(updated.contains("max_connections = 512\r\n"));
    let stripped = updated.replace("\r\n", "");
    assert!(
        !stripped.contains('\n'),
        "found bare LF in CRLF file: {updated:?}"
    );
    Ok(())
}

#[test]
fn b3_preserves_utf8_bom() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let mut original = Vec::from(b"\xEF\xBB\xBF".as_slice());
    original.extend_from_slice(
        b"# BOM header\n[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100\n\n[storage]\nallow_insecure_dev_secrets = true\n",
    );
    fs::write(&path, &original).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let updated = fs::read(&path).must()?;
    assert!(
        updated.starts_with(b"\xEF\xBB\xBF"),
        "UTF-8 BOM was stripped"
    );
    let text = String::from_utf8(updated[3..].to_vec()).must()?;
    assert!(text.contains("max_connections = 512"));
    Ok(())
}

#[test]
#[cfg(unix)]
fn b3_preserves_original_file_mode() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original).must()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let mode = fs::metadata(&path).must()?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected mode 0o600 preserved, got {mode:#o}");
    Ok(())
}

#[test]
fn b3_noop_edit_is_byte_for_byte_identical() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let mut original = Vec::from(b"\xEF\xBB\xBF".as_slice());
    original.extend_from_slice(
        b"# Header\r\n[server]\r\ndomain = \"example.com\"  # dom\r\nbind = \"127.0.0.1:5222\"\r\nmax_connections = 100  # max\r\n\r\n[storage]\r\nallow_insecure_dev_secrets = true\r\n\r\n",
    );
    fs::write(&path, &original).must()?;

    set_config_key(&path, "server.max_connections", "100")?;
    let updated = fs::read(&path).must()?;
    assert_eq!(updated, original, "no-op edit modified file bytes");
    Ok(())
}

#[test]
fn b3_concurrent_external_modification_is_refused() -> Result<(), String> {
    use stanzad::config_edit::{FileFingerprint, write_atomic_preserving};

    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original).must()?;

    let (fp, orig_meta) = FileFingerprint::capture(&path)?;

    // Simulate another process editing the file concurrently.
    let external = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 999\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, external).must()?;

    let attempted = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 512\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    let err = write_atomic_preserving(&path, attempted.as_bytes(), &fp, &orig_meta)
        .err()
        .ok_or_else(|| "expected concurrent modification error".to_string())?;
    assert!(
        err.contains("concurrent modification"),
        "unexpected error: {err}"
    );
    assert_eq!(fs::read_to_string(&path).must()?, external);
    Ok(())
}

#[test]
#[cfg(unix)]
fn b3_unpreservable_owner_aborts_without_modifying_target() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    use stanzad::config_edit::{FileFingerprint, write_atomic_preserving};

    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original).must()?;

    // Skip if running as root (root can always fchown).
    let my_uid = fs::metadata(&path).must()?.uid();
    if my_uid == 0 {
        return Ok(());
    }

    let (fp, mut orig_meta) = FileFingerprint::capture(&path)?;
    // Choose a different UID that non-root cannot fchown to.
    orig_meta.uid = 0;

    let attempted = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 512\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    let err = write_atomic_preserving(&path, attempted.as_bytes(), &fp, &orig_meta)
        .err()
        .ok_or_else(|| "expected ownership preservation error".to_string())?;
    assert!(err.contains("ownership"), "unexpected error: {err}");
    assert_eq!(fs::read_to_string(&path).must()?, original);
    Ok(())
}

/// Asserts that `after` equals `before` with `old_val` replaced by `new_val` at
/// the single occurrence inside `after`/`before`, verifying every single byte
/// outside the edited value is byte-for-byte identical.
fn assert_only_value_changed(before: &[u8], after: &[u8], old_val: &[u8], new_val: &[u8]) {
    let pos = before
        .windows(old_val.len())
        .position(|w| w == old_val)
        .unwrap_or(usize::MAX);
    assert_ne!(pos, usize::MAX, "old value not found in before bytes");
    let mut expected = Vec::with_capacity(before.len() - old_val.len() + new_val.len());
    expected.extend_from_slice(&before[..pos]);
    expected.extend_from_slice(new_val);
    expected.extend_from_slice(&before[pos + old_val.len()..]);
    assert_eq!(
        after,
        expected.as_slice(),
        "bytes outside changed value differed!\nexpected: {:?}\nactual:   {:?}",
        String::from_utf8_lossy(&expected),
        String::from_utf8_lossy(after)
    );
}

#[test]
fn a1_lf_utf8_chinese_and_accent_byte_exact() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "# 日誌等級：é\n[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original.as_bytes()).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let after = fs::read(&path).must()?;
    assert_only_value_changed(original.as_bytes(), &after, b"100", b"512");
    Ok(())
}

#[test]
fn a1_crlf_utf8_chinese_and_accent_byte_exact() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "# 日誌等級：é\r\n[server]\r\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\r\nmax_connections = 100  # 連線數 é\r\n\r\n[storage]\r\nallow_insecure_dev_secrets = true\r\n";
    fs::write(&path, original.as_bytes()).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let after = fs::read(&path).must()?;
    assert_only_value_changed(original.as_bytes(), &after, b"100", b"512");
    Ok(())
}

#[test]
fn a1_bom_crlf_utf8_chinese_and_accent_byte_exact() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let mut original = Vec::from(b"\xEF\xBB\xBF".as_slice());
    original.extend_from_slice(
        "# 日誌等級：é\r\n[server]\r\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\r\nmax_connections = 100  # 連線數 é\r\n\r\n[storage]\r\nallow_insecure_dev_secrets = true\r\n".as_bytes(),
    );
    fs::write(&path, &original).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let after = fs::read(&path).must()?;
    assert_only_value_changed(&original, &after, b"100", b"512");
    Ok(())
}

#[test]
fn a1_mixed_line_endings_utf8_byte_exact() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    // Mix of CRLF and LF lines with non-ASCII UTF-8.
    let original = "# 日誌等級：é\r\n[server]\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\r\n\n[storage]\r\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original.as_bytes()).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let after = fs::read(&path).must()?;
    assert_only_value_changed(original.as_bytes(), &after, b"100", b"512");
    Ok(())
}

#[test]
fn a1_no_trailing_newline_utf8_byte_exact() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "# 日誌等級：é\n[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\n\n[storage]\nallow_insecure_dev_secrets = true";
    assert!(!original.ends_with('\n'));
    fs::write(&path, original.as_bytes()).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    let after = fs::read(&path).must()?;
    assert_only_value_changed(original.as_bytes(), &after, b"100", b"512");
    Ok(())
}

#[test]
#[cfg(unix)]
fn a4_edit_cleans_up_temp_file_on_missing_editor_and_non_utf8() -> Result<(), String> {
    use stanzad::config_edit::edit_config_interactive_with_editor;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    let original = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original).must()?;

    // 1. Nonexistent editor must fail and leave zero .stanzad-edit-*.toml files.
    let err = edit_config_interactive_with_editor(&path, "/nonexistent/editor-binary-xyz")
        .err()
        .ok_or_else(|| "expected editor launch failure".to_string())?;
    assert!(err.contains("failed to launch editor"), "got: {err}");
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .must()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".stanzad-edit-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover temp files after editor launch failure: {leftovers:?}"
    );

    // 2. Editor writes invalid UTF-8 bytes -> must fail and clean up temp file.
    let script_path = dir.path().join("write_bad_utf8.sh");
    fs::write(&script_path, "#!/bin/sh\nprintf '\\377\\376' > \"$1\"\n").must()?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).must()?;

    let err2 =
        edit_config_interactive_with_editor(&path, script_path.to_str().ok_or("bad script path")?)
            .err()
            .ok_or_else(|| "expected invalid UTF-8 failure".to_string())?;
    assert!(err2.contains("UTF-8"), "got: {err2}");
    let leftovers2: Vec<_> = fs::read_dir(dir.path())
        .must()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".stanzad-edit-"))
        .collect();
    assert!(
        leftovers2.is_empty(),
        "leftover temp files after non-UTF-8 edit: {leftovers2:?}"
    );
    Ok(())
}

#[test]
fn a4_empty_or_whitespace_visual_and_editor_fall_back_properly() -> Result<(), String> {
    // Run `stanzad config edit` via the real binary with VISUAL="" / "   " and
    // a real EDITOR script that touches a marker file and leaves config unchanged.
    let bin = env!("CARGO_BIN_EXE_stanzad");
    let dir = tempfile::tempdir().must()?;
    let cfg_path = dir.path().join("stanzad.toml");
    let marker = dir.path().join("editor_invoked");
    let original = "[server]\ndomain = \"example.com\"\nbind = \"127.0.0.1:5222\"\n\n[storage]\nallow_insecure_dev_secrets = true\n";
    fs::write(&cfg_path, original).must()?;

    let script = dir.path().join("ok_editor.sh");
    fs::write(
        &script,
        format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", marker.display()),
    )
    .must()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).must()?;
    }

    for empty_visual in ["", "   \t  "] {
        let _ = fs::remove_file(&marker);
        let out = std::process::Command::new(bin)
            .args(["config", "edit", "--config"])
            .arg(&cfg_path)
            .env("VISUAL", empty_visual)
            .env("EDITOR", &script)
            .output()
            .must()?;
        assert!(
            out.status.success(),
            "VISUAL={empty_visual:?} must fall back to EDITOR, got status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            marker.exists(),
            "EDITOR script must have been invoked when VISUAL={empty_visual:?}"
        );
    }

    // Empty/whitespace VISUAL and EDITOR both fall back to `vi`.
    assert_eq!(
        stanzad::config_edit::resolve_editor(Some(""), Some("")),
        "vi"
    );
    assert_eq!(
        stanzad::config_edit::resolve_editor(Some("   "), Some("\t \n")),
        "vi"
    );
    assert_eq!(
        stanzad::config_edit::resolve_editor(Some("   "), Some("  nano  ")),
        "nano"
    );
    assert_eq!(
        stanzad::config_edit::resolve_editor(Some(" nvim "), Some("nano")),
        "nvim"
    );
    Ok(())
}

#[test]
fn a1_insert_new_key_in_mixed_eol_preserves_prefix_and_suffix_eols() -> Result<(), String> {
    let dir = tempfile::tempdir().must()?;
    let path = dir.path().join("stanzad.toml");
    // Mixed LF/CRLF with Chinese + accented UTF-8; insert a brand-new key
    // `server.direct_tls_bind` inside `[server]` so every line inside `[storage]`
    // shifts down by 1 index in the output!
    let original = "# 日誌等級：é\r\n[server]\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\r\n\n[storage]\r\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original.as_bytes()).must()?;

    set_config_key(&path, "server.max_connections", "512")?;
    // Sanity check in-place edit still works.
    let mid = fs::read_to_string(&path).must()?;
    assert!(mid.contains("max_connections = 512"));

    // Now write original back and insert a BRAND-NEW key `logging.level`.
    let original_with_empty_logging = "# 日誌等級：é\r\n[server]\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\r\n\n[logging]\n\n[storage]\r\nallow_insecure_dev_secrets = true\n";
    fs::write(&path, original_with_empty_logging.as_bytes()).must()?;

    set_config_key(&path, "logging.level", "debug")?;
    let after = fs::read_to_string(&path).must()?;

    // Prefix lines before `[logging]` must keep exact original mixed EOLs.
    let expected_prefix = "# 日誌等級：é\r\n[server]\ndomain = \"example.com\"\r\nbind = \"127.0.0.1:5222\"\nmax_connections = 100  # 連線數 é\r\n\n[logging]\n";
    assert!(
        after.starts_with(expected_prefix),
        "prefix bytes differed!\nexpected prefix: {expected_prefix:?}\nactual:          {after:?}"
    );
    // Suffix lines after inserted `level = "debug"` must keep exact original mixed EOLs
    // (NOT shifted onto the wrong index's EOL!).
    let expected_suffix = "\n[storage]\r\nallow_insecure_dev_secrets = true\n";
    assert!(
        after.ends_with(expected_suffix),
        "suffix bytes differed!\nexpected suffix: {expected_suffix:?}\nactual:          {after:?}"
    );
    assert!(after.contains("level = \"debug\""));
    Ok(())
}
