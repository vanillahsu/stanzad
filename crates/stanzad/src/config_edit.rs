//! Lossless, comment-preserving atomic TOML configuration editing via `toml_edit`.
//!
//! Preserves:
//! - Leading and trailing inline comments
//! - Line endings (`CRLF` vs `LF`)
//! - UTF-8 BOM (`\xEF\xBB\xBF`)
//! - File permissions (`mode`) and owner (`uid`/`gid`, aborting if ownership cannot be preserved)
//! - Byte-for-byte identity on no-op edits
//!
//! Also detects concurrent external modifications before atomically replacing the target file.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use toml_edit::{DocumentMut, Item, Table, value};

use crate::config::Config;

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
const UTF8_BOM_CHAR: char = '\u{FEFF}';

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Snapshot of a config file's identity and contents used to detect concurrent
/// external modifications before an atomic rename.
#[derive(Debug, Clone)]
pub struct FileFingerprint {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
    bytes: Vec<u8>,
}

/// Original Unix permission bits and ownership of a config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginalFileMeta {
    #[cfg(unix)]
    pub mode: u32,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(unix)]
    pub gid: u32,
}

impl FileFingerprint {
    /// Captures metadata and exact bytes from `path` (which must be a regular file, not a symlink).
    pub fn capture(path: &Path) -> Result<(Self, OriginalFileMeta), String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat config '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to fingerprint symlink '{}': resolve symlinks first",
                path.display()
            ));
        }
        let bytes = fs::read(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        let modified = meta.modified().ok();
        let len = meta.len();

        #[cfg(unix)]
        let (dev, ino, orig_meta) = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            (
                meta.dev(),
                meta.ino(),
                OriginalFileMeta {
                    mode: meta.permissions().mode() & 0o7777,
                    uid: meta.uid(),
                    gid: meta.gid(),
                },
            )
        };
        #[cfg(not(unix))]
        let orig_meta = OriginalFileMeta {};

        Ok((
            Self {
                #[cfg(unix)]
                dev,
                #[cfg(unix)]
                ino,
                len,
                modified,
                bytes,
            },
            orig_meta,
        ))
    }

    /// Raw bytes captured when the file was read.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies that `path` has not been replaced or modified externally since [`Self::capture`].
    pub fn verify_unchanged(&self, path: &Path) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            format!(
                "concurrent modification: failed to re-stat '{}': {e}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "concurrent modification detected: '{}' was replaced by a symlink",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return Err(format!(
                    "concurrent modification detected: '{}' was replaced (inode changed)",
                    path.display()
                ));
            }
        }
        if meta.len() != self.len {
            return Err(format!(
                "concurrent modification detected: '{}' size changed ({} -> {})",
                path.display(),
                self.len,
                meta.len()
            ));
        }
        let current_mtime = meta.modified().ok();
        if current_mtime != self.modified {
            return Err(format!(
                "concurrent modification detected: '{}' modification time changed",
                path.display()
            ));
        }
        let current_bytes = fs::read(path).map_err(|e| {
            format!(
                "concurrent modification: failed to re-read '{}': {e}",
                path.display()
            )
        })?;
        if current_bytes != self.bytes {
            return Err(format!(
                "concurrent modification detected: '{}' contents changed externally",
                path.display()
            ));
        }
        Ok(())
    }
}

/// Splits text into `(line_content_without_eol, eol)` pairs preserving exact
/// per-line endings (`"\r\n"`, `"\n"`, or `""` at EOF without newline).
fn split_lines_with_eol(text: &str) -> Vec<(&str, &str)> {
    let mut lines = Vec::new();
    let mut start = 0_usize;
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            lines.push((&text[start..i], "\r\n"));
            i += 2;
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push((&text[start..i], "\n"));
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < text.len() {
        lines.push((&text[start..], ""));
    }
    lines
}

/// Re-applies the original per-line endings (`\r\n`, `\n`, or `""` at EOF) onto
/// `updated` (which `toml_edit` emits with normalized `\n`).
/// Aligns unchanged lines using common prefix and common suffix matching so
/// inserting or removing lines never shifts EOLs of untouched lines.
/// Never touches non-EOL UTF-8 bytes, so multi-byte characters are preserved verbatim.
fn reapply_line_endings(original: &str, updated: &str) -> String {
    let orig_lines = split_lines_with_eol(original);
    let upd_lines = split_lines_with_eol(updated);

    let crlf_count = orig_lines.iter().filter(|(_, e)| *e == "\r\n").count();
    let lf_count = orig_lines.iter().filter(|(_, e)| *e == "\n").count();
    let dominant_eol = if crlf_count > lf_count { "\r\n" } else { "\n" };
    let orig_had_trailing_eol = orig_lines.last().is_some_and(|(_, e)| !e.is_empty());

    let mut out = String::with_capacity(updated.len() + crlf_count);
    if orig_lines.len() == upd_lines.len() {
        for ((content, _), (_, orig_eol)) in upd_lines.iter().zip(orig_lines.iter()) {
            out.push_str(content);
            out.push_str(orig_eol);
        }
        return out;
    }

    // Match common prefix.
    let mut prefix = 0_usize;
    while prefix < orig_lines.len()
        && prefix < upd_lines.len()
        && orig_lines[prefix].0 == upd_lines[prefix].0
    {
        prefix += 1;
    }

    // Match common suffix strictly after the matched prefix.
    let mut suffix = 0_usize;
    while suffix < orig_lines.len() - prefix
        && suffix < upd_lines.len() - prefix
        && orig_lines[orig_lines.len() - 1 - suffix].0 == upd_lines[upd_lines.len() - 1 - suffix].0
    {
        suffix += 1;
    }

    let orig_mid_start = prefix;
    let orig_mid_end = orig_lines.len() - suffix;
    let upd_mid_start = prefix;
    let upd_mid_end = upd_lines.len() - suffix;

    // 1. Emit prefix with exact original EOLs.
    for i in 0..prefix {
        out.push_str(upd_lines[i].0);
        out.push_str(orig_lines[i].1);
    }

    // 2. Emit middle (inserted or modified lines).
    let same_mid_len = (orig_mid_end - orig_mid_start) == (upd_mid_end - upd_mid_start);
    for (k, i) in (upd_mid_start..upd_mid_end).enumerate() {
        let (content, upd_eol) = upd_lines[i];
        out.push_str(content);
        let is_last = i + 1 == upd_lines.len();
        if same_mid_len {
            out.push_str(orig_lines[orig_mid_start + k].1);
        } else if is_last && !orig_had_trailing_eol {
            // Preserve missing trailing newline.
        } else if !upd_eol.is_empty() {
            out.push_str(dominant_eol);
        }
    }

    // 3. Emit suffix with exact original EOLs.
    for k in 0..suffix {
        out.push_str(upd_lines[upd_mid_end + k].0);
        out.push_str(orig_lines[orig_mid_end + k].1);
    }

    out
}

/// Validates TOML text with [`Config::from_toml_str`], tolerating a leading UTF-8 BOM.
fn validate_toml_allowing_bom(text: &str) -> Result<(), String> {
    let body = text.strip_prefix(UTF8_BOM_CHAR).unwrap_or(text);
    Config::from_toml_str(body).map_err(|e| format!("{e}"))?;
    Ok(())
}

/// Updates a dotted key inside a TOML document while preserving comments
/// (including trailing inline comments), line endings (`CRLF`/`LF`), UTF-8 BOM,
/// and unrelated ordering. Returns the original text verbatim on a no-op update.
pub fn apply_dotted_set(source: &str, dotted_key: &str, raw_value: &str) -> Result<String, String> {
    let parts: Vec<&str> = dotted_key.split('.').collect();
    if parts.is_empty() || parts.iter().any(|p| p.trim().is_empty()) {
        return Err(format!("invalid dotted key: '{dotted_key}'"));
    }

    let (has_bom, body) = match source.strip_prefix(UTF8_BOM_CHAR) {
        Some(rest) => (true, rest),
        None => (false, source),
    };

    let mut doc: DocumentMut = body.parse().map_err(|e: toml_edit::TomlError| {
        format!(
            "failed to parse TOML for editing: {}",
            crate::config::sanitize_toml_parse_error(body, e.message(), e.span())
        )
    })?;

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
    let mut new_item = parse_toml_scalar_item(raw_value);
    let mut is_noop = false;

    if let Some(existing) = table.get(leaf)
        && let (Item::Value(old_val), Item::Value(new_val)) = (existing, &mut new_item)
    {
        // Preserve leading spacing and trailing inline comments verbatim.
        if let Some(prefix) = old_val.decor().prefix() {
            new_val.decor_mut().set_prefix(prefix.clone());
        }
        if let Some(suffix) = old_val.decor().suffix() {
            new_val.decor_mut().set_suffix(suffix.clone());
        }
        if old_val.to_string() == new_val.to_string() {
            is_noop = true;
        }
    }

    if is_noop {
        validate_toml_allowing_bom(source)?;
        return Ok(source.to_string());
    }

    table[leaf] = new_item;
    let mut updated = reapply_line_endings(body, &doc.to_string());
    if has_bom {
        let mut with_bom = String::with_capacity(updated.len() + UTF8_BOM.len());
        with_bom.push(UTF8_BOM_CHAR);
        with_bom.push_str(&updated);
        updated = with_bom;
    }

    // Validate the full configuration before anything touches disk.
    validate_toml_allowing_bom(&updated)?;
    Ok(updated)
}

/// Byte-level wrapper around [`apply_dotted_set`] preserving UTF-8 BOM and exact bytes on no-op.
pub fn apply_dotted_set_bytes(
    raw_bytes: &[u8],
    dotted_key: &str,
    raw_value: &str,
) -> Result<Vec<u8>, String> {
    let source = std::str::from_utf8(raw_bytes)
        .map_err(|e| format!("config file is not valid UTF-8: {e}"))?;
    let updated = apply_dotted_set(source, dotted_key, raw_value)?;
    Ok(updated.into_bytes())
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

fn unique_tmp_path(target: &Path) -> PathBuf {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("stanzad.toml");
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{file_name}.{pid}.{seq}.tmp"))
}

/// Ensures an open Unix temp file has exact `(expected_uid, expected_gid)` ownership.
/// If ownership differs and `fchown` fails, returns an error so callers abort
/// rather than silently changing file ownership.
#[cfg(unix)]
pub fn ensure_temp_owner(
    file: &fs::File,
    expected_uid: u32,
    expected_gid: u32,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat temp file for ownership check: {e}"))?;
    let cur_uid = meta.uid();
    let cur_gid = meta.gid();
    if cur_uid == expected_uid && cur_gid == expected_gid {
        return Ok(());
    }

    // SAFETY: file is a valid open file descriptor owned by this scope.
    let rc = unsafe { libc::fchown(file.as_raw_fd(), expected_uid, expected_gid) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "cannot preserve config file ownership (expected {expected_uid}:{expected_gid}, \
             temp file is {cur_uid}:{cur_gid}): {err}; refusing to silently change ownership"
        ));
    }
    Ok(())
}

/// Atomically writes `content` to `target` using a sibling temp file while
/// preserving exact file permissions, ownership (aborting if `fchown` fails),
/// and refusing to overwrite if `fingerprint` no longer matches `target`.
pub fn write_atomic_preserving(
    target: &Path,
    content: &[u8],
    fingerprint: &FileFingerprint,
    orig_meta: &OriginalFileMeta,
) -> Result<(), String> {
    let tmp_path = unique_tmp_path(target);

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(orig_meta.mode);
    }
    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(orig_meta.mode);
            fs::set_permissions(&tmp_path, perms).map_err(|e| {
                format!(
                    "failed to preserve mode {:#o} on temp file: {e}",
                    orig_meta.mode
                )
            })?;
            ensure_temp_owner(&file, orig_meta.uid, orig_meta.gid)?;
        }
        file.write_all(content)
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

    if let Err(err) = fingerprint.verify_unchanged(target) {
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

/// Atomically writes `content` to `target` using a sibling temp file with mode
/// `0640`, `sync_all()`, and `rename()`.
pub fn write_atomic_0640(target: &Path, content: &str) -> Result<(), String> {
    let tmp_path = unique_tmp_path(target);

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

/// Applies `dotted_key = raw_value` to `config_path` losslessly preserving
/// comments (including trailing inline comments), line endings, UTF-8 BOM,
/// file permissions, and owner UID/GID. Refuses to overwrite if the file
/// changed concurrently.
pub fn set_config_key(config_path: &Path, dotted_key: &str, raw_value: &str) -> Result<(), String> {
    let target = resolve_target_path(config_path)?;
    let (fp, orig_meta) = FileFingerprint::capture(&target)?;
    let updated = apply_dotted_set_bytes(fp.bytes(), dotted_key, raw_value)?;
    if updated == fp.bytes() {
        fp.verify_unchanged(&target)?;
        return Ok(());
    }
    write_atomic_preserving(&target, &updated, &fp, &orig_meta)
}

/// Resolves the interactive editor command from `$VISUAL` -> `$EDITOR` -> `"vi"`,
/// treating empty or whitespace-only values as unset.
pub fn resolve_editor(visual: Option<&str>, editor: Option<&str>) -> String {
    visual
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| editor.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("vi")
        .to_string()
}

/// Opens a validated temporary copy in `$VISUAL` / `$EDITOR` (default `vi`) and
/// atomically replaces `config_path` preserving mode, owner, BOM, and line endings
/// only if `Config::validate()` succeeds and no concurrent modification occurred.
pub fn edit_config_interactive(config_path: &Path) -> Result<(), String> {
    let visual = std::env::var("VISUAL").ok();
    let editor_env = std::env::var("EDITOR").ok();
    let editor = resolve_editor(visual.as_deref(), editor_env.as_deref());
    edit_config_interactive_with_editor(config_path, &editor)
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn edit_config_interactive_with_editor(config_path: &Path, editor: &str) -> Result<(), String> {
    let target = resolve_target_path(config_path)?;
    let (fp, orig_meta) = FileFingerprint::capture(&target)?;

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_edit = parent.join(format!(
        ".stanzad-edit-{}-{}.toml",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(orig_meta.mode);
    }
    let mut tmp_file = open_opts.open(&tmp_edit).map_err(|e| {
        format!(
            "failed to create edit temp file '{}': {e}",
            tmp_edit.display()
        )
    })?;
    let _tmp_guard = TempFileGuard(tmp_edit.clone());

    tmp_file
        .write_all(fp.bytes())
        .and_then(|()| tmp_file.sync_all())
        .map_err(|e| format!("failed to prepare edit temp file: {e}"))?;
    drop(tmp_file);

    let status = Command::new(editor)
        .arg(&tmp_edit)
        .status()
        .map_err(|e| format!("failed to launch editor '{editor}': {e}"))?;
    if !status.success() {
        return Err(format!("editor exited with status {status}"));
    }

    let edited_bytes =
        fs::read(&tmp_edit).map_err(|e| format!("failed to read edited config: {e}"))?;

    let edited_text = std::str::from_utf8(&edited_bytes)
        .map_err(|e| format!("edited config is not valid UTF-8: {e}"))?;
    validate_toml_allowing_bom(edited_text)?;

    if edited_bytes == fp.bytes() {
        fp.verify_unchanged(&target)?;
        return Ok(());
    }
    write_atomic_preserving(&target, &edited_bytes, &fp, &orig_meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn valid_set_preserves_comments_and_mode_while_invalid_leaves_file_unchanged()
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).must()?;
        }

        // Valid edit preserves comments and original mode 0640.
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
