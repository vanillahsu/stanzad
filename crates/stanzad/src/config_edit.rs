//! Comment-preserving atomic TOML configuration editing via `toml_edit`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use toml_edit::{DocumentMut, Item, Table, value};

use crate::config::Config;

/// Updates a dotted key inside a TOML document while preserving all comments,
/// whitespace, and unrelated ordering.
pub fn apply_dotted_set(source: &str, dotted_key: &str, raw_value: &str) -> Result<String, String> {
    let parts: Vec<&str> = dotted_key.split('.').collect();
    if parts.is_empty() || parts.iter().any(|p| p.trim().is_empty()) {
        return Err(format!("invalid dotted key: '{dotted_key}'"));
    }

    let mut doc: DocumentMut = source
        .parse()
        .map_err(|e| format!("failed to parse TOML for editing: {e}"))?;

    let mut table = doc.as_table_mut();
    for segment in &parts[..parts.len() - 1] {
        let entry = table.entry(segment).or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(false);
            Item::Table(t)
        });
        table = entry
            .as_table_mut()
            .ok_or_else(|| format!("key segment '{segment}' is not a TOML table"))?;
    }

    let leaf = parts[parts.len() - 1];
    table[leaf] = parse_toml_scalar_item(raw_value);
    let updated = doc.to_string();

    // Validate the full configuration before anything touches disk.
    Config::from_toml_str(&updated).map_err(|e| format!("{e}"))?;
    Ok(updated)
}

fn parse_toml_scalar_item(raw: &str) -> Item {
    if raw == "true" {
        return value(true);
    }
    if raw == "false" {
        return value(false);
    }
    if let Ok(int_val) = raw.parse::<i64>() {
        return value(int_val);
    }
    if let Ok(float_val) = raw.parse::<f64>() {
        return value(float_val);
    }
    value(raw)
}

/// Resolves symlinks on `path` so atomic rename replaces the true target file.
pub fn resolve_target_path(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path)
        .map_err(|e| format!("failed to resolve config path '{}': {e}", path.display()))
}

/// Atomically writes `content` to `target` using a sibling temp file with mode
/// `0640`, `sync_all()`, and `rename()`.
pub fn write_atomic_0640(target: &Path, content: &str) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("stanzad.toml");
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.{pid}.tmp"));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o640);
    }
    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o640);
            fs::set_permissions(&tmp_path, perms)
                .map_err(|e| format!("failed to set mode 0640 on temp file: {e}"))?;
        }
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write temp config: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp config: {e}"))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename temp file to '{}': {err}",
            target.display()
        ));
    }
    Ok(())
}

/// Applies `dotted_key = raw_value` to `config_path` preserving comments and
/// atomically replacing the resolved target file with mode `0640`.
pub fn set_config_key(config_path: &Path, dotted_key: &str, raw_value: &str) -> Result<(), String> {
    let target = resolve_target_path(config_path)?;
    let source = fs::read_to_string(&target)
        .map_err(|e| format!("failed to read config '{}': {e}", target.display()))?;
    let updated = apply_dotted_set(&source, dotted_key, raw_value)?;
    write_atomic_0640(&target, &updated)
}

/// Opens a validated temporary copy in `$VISUAL` / `$EDITOR` (default `vi`) and
/// atomically replaces `config_path` only if `Config::validate()` succeeds.
pub fn edit_config_interactive(config_path: &Path) -> Result<(), String> {
    let target = resolve_target_path(config_path)?;
    let original = fs::read_to_string(&target)
        .map_err(|e| format!("failed to read config '{}': {e}", target.display()))?;

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_edit = parent.join(format!(".stanzad-edit-{}.toml", std::process::id()));
    write_atomic_0640(&tmp_edit, &original)?;

    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());
    let status = Command::new(&editor)
        .arg(&tmp_edit)
        .status()
        .map_err(|e| format!("failed to launch editor '{editor}': {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(&tmp_edit);
        return Err(format!("editor exited with status {status}"));
    }

    let edited = match fs::read_to_string(&tmp_edit) {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_file(&tmp_edit);
            return Err(format!("failed to read edited config: {e}"));
        }
    };
    let _ = fs::remove_file(&tmp_edit);

    Config::from_toml_str(&edited).map_err(|e| format!("{e}"))?;
    write_atomic_0640(&target, &edited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn valid_set_preserves_comments_and_sets_0640_while_invalid_leaves_file_unchanged()
    -> Result<(), String> {
        let dir = tempfile::tempdir().must()?;
        let path = dir.path().join("stanzad.toml");
        let original = "\
# Main server configuration
[server]
domain = \"example.com\"
bind = \"127.0.0.1:5222\"
max_connections = 100

[storage]
allow_insecure_dev_secrets = true
";
        fs::write(&path, original).must()?;

        // Valid edit preserves comments and sets mode 0640.
        set_config_key(&path, "server.max_connections", "512")?;
        let after_ok = fs::read_to_string(&path).must()?;
        assert!(after_ok.contains("# Main server configuration"));
        assert!(after_ok.contains("max_connections = 512"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).must()?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }

        // Invalid edit (unknown key) fails and leaves file byte-for-byte unchanged.
        let err = set_config_key(&path, "server.does_not_exist", "42").must_err()?;
        assert!(err.contains("unknown field"));
        let after_err = fs::read_to_string(&path).must()?;
        assert_eq!(after_err, after_ok);
        Ok(())
    }
}
