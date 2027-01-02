//! Single-node local SQLite backup, automatic scheduling, retention cleanup,
//! and validated offline restore (Spectra Change 21).

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::OpenFlags;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::config::{BackupConfig, Config};
use crate::metrics::MetricsRegistry;
use crate::store::hiqlite::current_max_migration_id;
use crate::store::{HiqliteStore, Store};

/// Default startup timeout for `hiqlite::start_node_from_backup`.
pub const DEFAULT_RESTORE_STARTUP_TIMEOUT: Duration = Duration::from_secs(120);

/// Default retry backoff for failed automatic backup runs.
pub const DEFAULT_AUTO_BACKUP_RETRY_DELAY: Duration = Duration::from_secs(300);

/// Environment variables that hiqlite reads when the `backup` feature is enabled
/// and that MUST be rejected by `stanzad serve` and direct-DB CLI commands.
pub const FORBIDDEN_HIQLITE_BACKUP_ENVS: [&str; 2] =
    ["HQL_BACKUP_RESTORE", "HQL_BACKUP_SKIP_VALIDATION"];

/// Exclusive lock file inside `data_dir` coordinating restore and switchover recovery.
pub const SWITCHOVER_LOCK_FILE: &str = ".stanzad-switchover.lock";

/// Durable switchover journal file inside `data_dir`.
pub const SWITCHOVER_JOURNAL_FILE: &str = ".stanzad-restore-switchover.json";

/// Prefix for staged restore working directories inside `data_dir`.
pub const RESTORE_WORK_PREFIX: &str = ".stanzad-restore-work-";

/// Prefix for temporary hiqlite cron TOML files inside `data_dir`.
pub const HQL_CRON_TEMP_PREFIX: &str = ".stanzad-hql-cron-";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Rejects execution if ANY `HQL_*` environment variable is set in the current
/// process environment (covering `HQL_BACKUP_RESTORE`, `HQL_BACKUP_SKIP_VALIDATION`,
/// `HQL_BACKUP_CRON`, `HQL_SECRETS_FILE`, `HQL_DANGER_RAFT_STATE_RESET`, etc.).
/// Never includes the variable's value in the error message.
pub fn reject_forbidden_hql_env() -> Result<(), String> {
    for (key_os, _) in std::env::vars_os() {
        let key = key_os.to_string_lossy();
        if key.starts_with("HQL_") {
            return Err(format!(
                "refusing to run while hiqlite environment variable '{key}' is set; unset all HQL_* variables and configure stanzad via stanzad.toml (or use 'stanzad restore <backup-file> --config <path> --yes' for restores)"
            ));
        }
    }
    Ok(())
}

/// Scans `.env` files in the current working directory and its ancestors (matching
/// `dotenvy::dotenv()` search semantics) and rejects startup if any `.env` file
/// defines a `HQL_*` variable. Never includes the variable's value in errors.
pub fn reject_forbidden_hql_in_dotenv() -> Result<(), String> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(());
    };
    for dir in cwd.ancestors() {
        let env_path = dir.join(".env");
        let Ok(content) = fs::read_to_string(&env_path) else {
            continue;
        };
        for raw_line in content.lines() {
            let trimmed = raw_line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let without_export = trimmed
                .strip_prefix("export")
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map_or(trimmed, str::trim_start);
            if let Some((key_part, _)) = without_export.split_once('=') {
                let key = key_part.trim();
                if key.starts_with("HQL_") {
                    return Err(format!(
                        "refusing to run because '{}' defines forbidden hiqlite variable '{key}'; remove HQL_* entries from .env and configure stanzad via stanzad.toml",
                        env_path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Rejects execution if any `HQL_*` variable is set in the process environment
/// or in a `.env` file in the working directory or any ancestor directory.
pub fn reject_forbidden_hiqlite_backup_env() -> Result<(), String> {
    reject_forbidden_hql_env()?;
    reject_forbidden_hql_in_dotenv()?;
    Ok(())
}

/// Creates a unique `0600` (`create_new`, never following symlinks) temporary
/// hiqlite cron config file inside `data_dir` (never in the system temp dir).
/// Returns the file path and a drop guard that deletes it.
pub(crate) fn create_hql_cron_temp_config(
    data_dir: &Path,
    toml_body: &str,
) -> Result<(PathBuf, TempFileGuard), String> {
    if !data_dir.exists() {
        fs::create_dir_all(data_dir)
            .map_err(|err| format!("failed to create data_dir '{}': {err}", data_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
        }
    }
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = data_dir.join(format!(
        "{HQL_CRON_TEMP_PREFIX}{}-{seq}.toml",
        std::process::id()
    ));
    let mut f = open_new_file_0600(&tmp_path).map_err(|err| {
        format!(
            "failed to create temporary hiqlite cron config '{}': {err}",
            tmp_path.display()
        )
    })?;
    let guard = TempFileGuard::new(tmp_path.clone());
    f.write_all(toml_body.as_bytes()).map_err(|err| {
        format!(
            "failed to write temporary hiqlite cron config '{}': {err}",
            tmp_path.display()
        )
    })?;
    Ok((tmp_path, guard))
}

/// Returns `true` if a hiqlite/SQLite open error indicates another live process
/// holds the database lock.
pub fn is_db_locked_error(err_str: &str) -> bool {
    err_str.contains("locked")
        || err_str.contains("LockFile")
        || err_str.contains("is held by another live process")
}

/// Returns the hiqlite local backups directory `<data_dir>/state_machine/backups`.
pub fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("state_machine").join("backups")
}

/// Parses a strict single-node hiqlite backup filename `backup_node_1_<unix_secs>.sqlite`
/// and returns its Unix timestamp in seconds. Returns `None` for any foreign or temp file.
pub fn parse_backup_filename(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("backup_node_1_")?;
    let digits = rest.strip_suffix(".sqlite")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Metadata for a single local backup file under `<data_dir>/state_machine/backups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    pub filename: String,
    pub path: PathBuf,
    pub timestamp_secs: u64,
    pub size_bytes: u64,
}

/// Lists all valid local backup files under `<data_dir>/state_machine/backups`,
/// ordered newest-first. Read-only; safe whether the daemon is running or stopped.
pub fn list_local_backups(data_dir: &Path) -> Result<Vec<BackupEntry>, String> {
    let dir = backups_dir(data_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "failed to read backups directory '{}': {err}",
                dir.display()
            ));
        }
    };

    let mut out = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(ts) = parse_backup_filename(&name) else {
            continue;
        };
        out.push(BackupEntry {
            filename: name,
            path,
            timestamp_secs: ts,
            size_bytes: meta.len(),
        });
    }
    out.sort_by(|a, b| {
        b.timestamp_secs
            .cmp(&a.timestamp_secs)
            .then_with(|| b.filename.cmp(&a.filename))
    });
    Ok(out)
}

/// Formats a Unix timestamp in seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Formats a compact UTC timestamp suitable for directory names (`YYYYMMDDTHHMMSSZ`).
pub fn format_compact_utc_timestamp(unix_secs: u64) -> String {
    format_utc_timestamp(unix_secs).replace(['-', ':'], "")
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Error returned by [`BackupManager::create_backup`].
#[derive(Debug, Clone)]
pub enum BackupError {
    /// hiqlite skipped creating a new file because another backup ran within 60 seconds.
    RateLimited { latest: Option<BackupEntry> },
    /// Underlying store or filesystem failure.
    Backend(String),
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimited {
                latest: Some(entry),
            } => write!(
                f,
                "no new backup was created (hiqlite ignores duplicate backup requests within 60 seconds); latest backup is '{}' ({})",
                entry.filename,
                format_utc_timestamp(entry.timestamp_secs)
            ),
            Self::RateLimited { latest: None } => write!(
                f,
                "no new backup file was created (hiqlite may have skipped a duplicate request within 60 seconds)"
            ),
            Self::Backend(msg) => write!(f, "{msg}"),
        }
    }
}

/// Single-flight coordinator for local SQLite backups on a running or offline store.
#[derive(Clone)]
pub struct BackupManager {
    data_dir: PathBuf,
    store: Arc<dyn Store>,
    metrics: Option<MetricsRegistry>,
    gate: Arc<Mutex<()>>,
}

impl BackupManager {
    pub fn new(data_dir: PathBuf, store: Arc<dyn Store>, metrics: Option<MetricsRegistry>) -> Self {
        Self {
            data_dir,
            store,
            metrics,
            gate: Arc::new(Mutex::new(())),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Runs a single-flight backup, comparing the backups directory before and
    /// after `store.create_backup()` to verify a new file was actually created.
    pub async fn create_backup(&self) -> Result<BackupEntry, BackupError> {
        let _guard = self.gate.lock().await;
        let before: HashSet<String> = list_local_backups(&self.data_dir)
            .map_err(BackupError::Backend)?
            .into_iter()
            .map(|e| e.filename)
            .collect();

        if let Err(err) = self.store.create_backup().await {
            if let Some(ref m) = self.metrics {
                m.inc_backup_failures();
            }
            return Err(BackupError::Backend(format!("backup failed: {err}")));
        }

        let after = list_local_backups(&self.data_dir).map_err(|err| {
            if let Some(ref m) = self.metrics {
                m.inc_backup_failures();
            }
            BackupError::Backend(err)
        })?;

        if let Some(created) = after
            .iter()
            .find(|e| !before.contains(&e.filename))
            .cloned()
        {
            if let Some(ref m) = self.metrics {
                m.set_backup_last_success_timestamp_seconds(created.timestamp_secs);
            }
            Ok(created)
        } else {
            // hiqlite returned Ok(()) without producing a new file (60-second dedup window).
            Err(BackupError::RateLimited {
                latest: after.into_iter().next(),
            })
        }
    }
}

/// Removes expired `backup_node_1_<ts>.sqlite` files older than `keep_days`
/// while ALWAYS retaining the newest backup and never touching unrecognized files.
/// MUST only be called after a new backup succeeds.
pub fn cleanup_expired_backups(
    data_dir: &Path,
    keep_days: u64,
    now_secs: u64,
) -> Result<usize, String> {
    let entries = list_local_backups(data_dir)?;
    if entries.len() <= 1 {
        return Ok(0);
    }
    let cutoff = now_secs.saturating_sub(keep_days.saturating_mul(86_400));
    let mut removed = 0_usize;
    // Index 0 is the newest backup and is ALWAYS preserved.
    for entry in entries.into_iter().skip(1) {
        if entry.timestamp_secs < cutoff {
            match fs::remove_file(&entry.path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "failed to remove expired backup '{}': {err}",
                        entry.path.display()
                    ));
                }
            }
        }
    }
    Ok(removed)
}

/// Computes the initial delay until the next scheduled backup based on the latest
/// existing backup file timestamp (returns `Duration::ZERO` when overdue or no backup exists).
pub fn initial_backup_delay(data_dir: &Path, interval: Duration, now_secs: u64) -> Duration {
    let Ok(entries) = list_local_backups(data_dir) else {
        return Duration::ZERO;
    };
    let Some(latest) = entries.first() else {
        return Duration::ZERO;
    };
    let elapsed = now_secs.saturating_sub(latest.timestamp_secs);
    let interval_secs = interval.as_secs();
    if elapsed >= interval_secs {
        Duration::ZERO
    } else {
        Duration::from_secs(interval_secs - elapsed)
    }
}

/// Spawns the `stanzad`-managed automatic backup scheduler.
///
/// - Disabled when `!cfg.enabled`.
/// - Runs immediately on startup if overdue based on the latest backup timestamp.
/// - Runs [`cleanup_expired_backups`] ONLY after a new backup succeeds.
/// - Logs errors and retries after `retry_delay` without crashing the daemon.
/// - Exits cleanly on `shutdown_rx`.
pub fn spawn_backup_scheduler(
    manager: BackupManager,
    cfg: BackupConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_backup_scheduler_with_durations(
        manager,
        cfg.enabled,
        Duration::from_secs(cfg.interval_hours.saturating_mul(3600)),
        cfg.keep_days,
        DEFAULT_AUTO_BACKUP_RETRY_DELAY,
        shutdown_rx,
    )
}

/// Configurable-duration variant of [`spawn_backup_scheduler`] for deterministic tests.
pub fn spawn_backup_scheduler_with_durations(
    manager: BackupManager,
    enabled: bool,
    interval: Duration,
    keep_days: u64,
    retry_delay: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if !enabled {
            return;
        }
        let mut next_delay = initial_backup_delay(manager.data_dir(), interval, now_unix_secs());
        loop {
            if !next_delay.is_zero() {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(next_delay) => {}
                }
            }
            if *shutdown_rx.borrow() {
                break;
            }
            match manager.create_backup().await {
                Ok(created) => {
                    tracing::info!(
                        filename = %created.filename,
                        size_bytes = created.size_bytes,
                        "automatic backup completed"
                    );
                    match cleanup_expired_backups(manager.data_dir(), keep_days, now_unix_secs()) {
                        Ok(removed) if removed > 0 => {
                            tracing::info!(removed, keep_days, "cleaned up expired local backups");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::error!(error = %err, "failed to clean up expired local backups");
                        }
                    }
                    next_delay = interval;
                }
                Err(BackupError::RateLimited { .. }) => {
                    tracing::warn!(
                        "automatic backup skipped by hiqlite 60s deduplication window; retrying later"
                    );
                    next_delay = retry_delay.max(Duration::from_secs(65));
                }
                Err(BackupError::Backend(err)) => {
                    tracing::error!(error = %err, "automatic backup failed; scheduling retry");
                    next_delay = retry_delay;
                }
            }
        }
    })
}

pub(crate) struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn open_new_file_0600(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_new_file_0600(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn create_dir_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_dir_0700(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(f) = File::open(dir) {
            let _ = f.sync_all();
        }
    }
}

/// Copies a backup file to `dest` via a `0600` temp file in the destination's
/// parent directory, `fsync`, and atomic `hard_link` so an existing file at
/// `dest` is NEVER overwritten.
pub fn copy_backup_to_output(src: &Path, dest: &Path) -> Result<u64, String> {
    if dest.exists() {
        return Err(format!(
            "refusing to overwrite existing output file '{}'",
            dest.display()
        ));
    }
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(format!(
            "output directory '{}' does not exist",
            parent.display()
        ));
    }
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".stanzad-backup-{}-{}-{}.tmp",
        std::process::id(),
        now_unix_secs(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut src_file = File::open(src)
        .map_err(|err| format!("failed to open backup '{}': {err}", src.display()))?;
    let mut tmp_file = open_new_file_0600(&tmp_path).map_err(|err| {
        format!(
            "failed to create temp output file '{}': {err}",
            tmp_path.display()
        )
    })?;
    let bytes = io::copy(&mut src_file, &mut tmp_file)
        .map_err(|err| format!("failed to copy backup to '{}': {err}", tmp_path.display()))?;
    tmp_file.sync_all().map_err(|err| {
        format!(
            "failed to fsync temp output file '{}': {err}",
            tmp_path.display()
        )
    })?;
    drop(tmp_file);

    // `hard_link` atomically fails with AlreadyExists if `dest` appeared concurrently.
    fs::hard_link(&tmp_path, dest).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            format!(
                "refusing to overwrite existing output file '{}'",
                dest.display()
            )
        } else {
            format!("failed to finalize output file '{}': {err}", dest.display())
        }
    })?;
    let _ = fs::remove_file(&tmp_path);
    guard.disarm();
    sync_parent_dir(dest);
    Ok(bytes)
}

/// Summary returned by read-only validation of a candidate backup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupValidationSummary {
    pub max_migration_id: u32,
    pub accounts_count: usize,
    pub offline_messages_count: usize,
}

/// Validates a SQLite backup file strictly read-only:
/// 1. `PRAGMA integrity_check` returns a single `"ok"` row.
/// 2. hiqlite `_metadata` table contains `key = 'meta'` with non-empty BLOB data.
/// 3. Required `stanzad` tables (`accounts`, `roster_items`, `offline_messages`) exist.
/// 4. `_migrations` table exists and `MAX(id) <= current_max_migration_id()`.
pub fn validate_backup_sqlite_readonly(path: &Path) -> Result<BackupValidationSummary, String> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| format!("failed to open backup as SQLite database: {err}"))?;

    // 1. SQLite full integrity check.
    let mut stmt = conn
        .prepare("PRAGMA integrity_check")
        .map_err(|err| format!("backup SQLite integrity check failed to prepare: {err}"))?;
    let mut problems = Vec::new();
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| format!("backup SQLite integrity check failed: {err}"))?;
    for row in rows {
        let val = row.map_err(|err| format!("backup SQLite integrity check error: {err}"))?;
        problems.push(val);
    }
    if problems.len() != 1 || problems[0] != "ok" {
        return Err(format!(
            "backup SQLite integrity check failed ({} problem(s))",
            problems.len()
        ));
    }

    // 2. hiqlite `_metadata` table check.
    let meta_len: i64 = conn
        .query_row(
            "SELECT length(data) FROM _metadata WHERE key = 'meta'",
            [],
            |row| row.get(0),
        )
        .map_err(|_| {
            "backup is missing valid hiqlite _metadata table/row (not a hiqlite backup)".to_string()
        })?;
    if meta_len <= 0 {
        return Err("backup hiqlite _metadata row is empty".to_string());
    }

    // 3. Required stanzad tables.
    for table in [
        "accounts",
        "roster_items",
        "offline_messages",
        "_migrations",
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .map_err(|err| format!("failed to inspect backup schema: {err}"))?;
        if exists == 0 {
            return Err(format!(
                "backup is not a stanzad database (missing required table '{table}')"
            ));
        }
    }

    // 4. Migration version check (must not be newer than current binary).
    let max_mig_i64: i64 = conn
        .query_row("SELECT COALESCE(MAX(id), 0) FROM _migrations", [], |row| {
            row.get(0)
        })
        .map_err(|err| format!("failed to read backup _migrations version: {err}"))?;
    if max_mig_i64 <= 0 {
        return Err("backup _migrations table has no applied stanzad migrations".to_string());
    }
    let max_migration_id = u32::try_from(max_mig_i64)
        .map_err(|_| format!("backup has invalid migration id {max_mig_i64}"))?;
    let supported_max = current_max_migration_id();
    if max_migration_id > supported_max {
        return Err(format!(
            "backup schema migration version {max_migration_id} is newer than this stanzad binary (max supported: {supported_max}); upgrade stanzad before restoring"
        ));
    }

    let accounts_i64: i64 = conn
        .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
        .map_err(|err| format!("failed to count accounts in backup: {err}"))?;
    let offline_i64: i64 = conn
        .query_row("SELECT COUNT(*) FROM offline_messages", [], |row| {
            row.get(0)
        })
        .map_err(|err| format!("failed to count offline messages in backup: {err}"))?;

    Ok(BackupValidationSummary {
        max_migration_id,
        accounts_count: usize::try_from(accounts_i64.max(0)).unwrap_or(0),
        offline_messages_count: usize::try_from(offline_i64.max(0)).unwrap_or(0),
    })
}

/// Checks that `data_dir` (or, when `data_dir` does not exist yet, its nearest
/// existing ancestor directory) is owned by the current effective UID.
#[cfg(unix)]
pub fn check_data_dir_or_ancestor_owner(data_dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let effective_uid = unsafe { libc::geteuid() };
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(data_dir)
    };
    let mut cur: Option<&Path> = Some(abs.as_path());
    while let Some(p) = cur {
        if p.exists() {
            let meta = fs::metadata(p).map_err(|err| {
                format!("failed to inspect ownership of '{}': {err}", p.display())
            })?;
            if meta.uid() != effective_uid {
                return Err(format!(
                    "refusing to restore into '{}': '{}' is owned by UID {}, but current process UID is {} (run as the stanzad service user)",
                    data_dir.display(),
                    p.display(),
                    meta.uid(),
                    effective_uid
                ));
            }
            return Ok(());
        }
        cur = p.parent();
    }
    Err(format!(
        "cannot determine owner for data_dir '{}'",
        data_dir.display()
    ))
}

#[cfg(not(unix))]
pub fn check_data_dir_or_ancestor_owner(_data_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// Returns available disk space in bytes on the filesystem containing `path`
/// (or its nearest existing ancestor).
#[cfg(unix)]
pub fn available_disk_bytes(path: &Path) -> Result<u64, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let mut target = path;
    while !target.exists() {
        match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => target = p,
            _ => {
                target = Path::new(".");
                break;
            }
        }
    }
    let c_path = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| format!("invalid path '{}'", target.display()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "statvfs failed for '{}': {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    #[allow(clippy::useless_conversion)] // `f_bavail` is `u32` on macOS and `u64` on Linux.
    let avail = u64::from(stat.f_bavail);
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Ok(avail.saturating_mul(frsize))
}

#[cfg(not(unix))]
pub fn available_disk_bytes(_path: &Path) -> Result<u64, String> {
    Ok(u64::MAX)
}

/// Returns the list of existing hiqlite state subpaths inside `data_dir` that
/// must be archived into `pre_restore_<timestamp>/` prior to restore.
pub fn existing_restore_state_paths(data_dir: &Path) -> Vec<PathBuf> {
    let candidates = [
        PathBuf::from("state_machine/db"),
        PathBuf::from("state_machine/snapshots"),
        PathBuf::from("logs"),
        PathBuf::from("state_machine/lock"),
    ];
    candidates
        .into_iter()
        .filter(|rel| data_dir.join(rel).exists())
        .collect()
}

/// Recursively flushes every regular file with `sync_all` and then bottom-up
/// `fsync`s every directory along `path`. Fails immediately on any I/O error.
fn fsync_path_bottom_up(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat '{}' for fsync: {err}", path.display()))?;
    if meta.is_dir() {
        let rd = fs::read_dir(path).map_err(|err| {
            format!(
                "failed to read directory '{}' for fsync: {err}",
                path.display()
            )
        })?;
        for entry_res in rd {
            let entry = entry_res.map_err(|err| {
                format!(
                    "failed to read entry in '{}' for fsync: {err}",
                    path.display()
                )
            })?;
            fsync_path_bottom_up(&entry.path())?;
        }
        sync_dir(path)?;
    } else if meta.is_file() {
        let file = File::open(path)
            .map_err(|err| format!("failed to open '{}' for fsync: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to fsync file '{}': {err}", path.display()))?;
    }
    Ok(())
}

/// Flushes all staged restore files (`logs`, `state_machine/db`,
/// `state_machine/snapshots`) and bottom-up `fsync`s every containing directory
/// (`logs`, `state_machine/db`, `state_machine/snapshots`, `state_machine`,
/// and `work_dir` itself) before committing the switchover journal.
fn fsync_staged_restore_tree(
    work_dir: &Path,
    hook: &mut Option<&mut dyn FnMut(SwitchoverStep) -> Result<(), String>>,
) -> Result<(), String> {
    if let Some(cb) = hook.as_deref_mut() {
        cb(SwitchoverStep::PreSwitchoverFsync)?;
    }
    for rel in ["logs", "state_machine/db", "state_machine/snapshots"] {
        let p = work_dir.join(rel);
        if p.exists() {
            fsync_path_bottom_up(&p)?;
        }
    }
    let sm_dir = work_dir.join("state_machine");
    if sm_dir.exists() {
        sync_dir(&sm_dir)?;
    }
    sync_dir(work_dir)?;
    Ok(())
}

/// Summary returned by [`restore_from_backup`].
#[derive(Debug, Clone)]
pub struct RestoreSummary {
    pub applied: bool,
    pub validation: BackupValidationSummary,
    pub pre_restore_dir: Option<PathBuf>,
    pub existing_state_paths: Vec<PathBuf>,
    pub restored_accounts: usize,
    pub restored_offline_messages: usize,
    pub revoked_fast_tokens: usize,
}

/// Deterministic step checkpoints inside restore/switchover execution (for crash-recovery testing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchoverStep {
    /// During pre-switchover `fsync` of the staged work directory (before writing the journal).
    PreSwitchoverFsync,
    /// Immediately after durable journal commit, before moving any old item.
    BeforePhase1,
    /// After moving the `idx`-th old item into `pre_restore_*`.
    AfterPhase1Item(usize),
    /// After all old items are moved into `pre_restore_*`, before moving any staged item.
    BetweenPhase1And2,
    /// After moving the `idx`-th staged item into live position.
    AfterPhase2Item(usize),
    /// After all staged items are in live position, before removing `work_dir`.
    BeforeCleanup,
    /// After removing `work_dir`, before deleting the switchover journal.
    BeforeJournalDelete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwitchoverJournal {
    version: u32,
    work_dir: String,
    pre_restore_dir: Option<String>,
    existing_items: Vec<String>,
    staged_items: Vec<String>,
}

struct DirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            for _ in 0..3 {
                if !self.path.exists() || fs::remove_dir_all(&self.path).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn sync_dir(path: &Path) -> Result<(), String> {
    let dir = File::open(path).map_err(|err| {
        format!(
            "failed to open directory '{}' for fsync: {err}",
            path.display()
        )
    })?;
    dir.sync_all()
        .map_err(|err| format!("failed to fsync directory '{}': {err}", path.display()))?;
    Ok(())
}

fn acquire_switchover_lock(data_dir: &Path) -> Result<File, String> {
    let lock_path = data_dir.join(SWITCHOVER_LOCK_FILE);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts.open(&lock_path).map_err(|err| {
        format!(
            "failed to open switchover lock '{}': {err}",
            lock_path.display()
        )
    })?;
    lock_file.lock().map_err(|err| {
        format!(
            "failed to acquire exclusive lock on '{}': {err}",
            lock_path.display()
        )
    })?;
    Ok(lock_file)
}

fn verify_hiqlite_lock_not_live(data_dir: &Path) -> Result<(), String> {
    let lock_path = data_dir.join("state_machine").join("lock");
    if !lock_path.exists() {
        return Ok(());
    }
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("failed to open lock file '{}': {err}", lock_path.display()))?;
    match lock_file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "State machine lock file {} is held by another live process; stop stanzad before restoring",
            lock_path.display()
        )),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(format!("failed to lock '{}': {err}", lock_path.display()))
        }
    }
}

fn cleanup_stale_stanzad_temp_entries(data_dir: &Path) {
    let Ok(rd) = fs::read_dir(data_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if name_str.starts_with(RESTORE_WORK_PREFIX) {
            let _ = fs::remove_dir_all(&path);
        } else if name_str.starts_with(HQL_CRON_TEMP_PREFIX)
            || name_str.starts_with("restore_staging_")
            || name_str == format!("{SWITCHOVER_JOURNAL_FILE}.tmp")
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn execute_switchover_journal(
    data_dir: &Path,
    journal: &SwitchoverJournal,
    mut hook: Option<&mut dyn FnMut(SwitchoverStep) -> Result<(), String>>,
) -> Result<(), String> {
    if journal.version != 1 {
        return Err(format!(
            "unsupported restore switchover journal version {}",
            journal.version
        ));
    }
    if let Some(ref mut cb) = hook {
        cb(SwitchoverStep::BeforePhase1)?;
    }

    let work_dir = data_dir.join(&journal.work_dir);

    // Phase 1: Move all existing live state items into `pre_restore_<ts>/` (`0700`).
    // Because Phase 2 never starts until ALL `existing_items` exist in `pre_restore_dir`,
    // `!pre.exists() && live.exists()` is strictly true only for items not yet archived.
    if let Some(ref pre_name) = journal.pre_restore_dir {
        let pre_dir = data_dir.join(pre_name);
        if !pre_dir.exists() {
            create_dir_0700(&pre_dir)
                .map_err(|err| format!("failed to create '{}': {err}", pre_dir.display()))?;
            sync_dir(data_dir)?;
        }
        for (idx, rel) in journal.existing_items.iter().enumerate() {
            let live = data_dir.join(rel);
            let pre = pre_dir.join(rel);
            if !pre.exists() && live.exists() {
                if let Some(parent) = pre.parent()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent)
                        .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    sync_dir(&pre_dir)?;
                }
                fs::rename(&live, &pre).map_err(|err| {
                    format!(
                        "failed to move '{}' to '{}': {err}",
                        live.display(),
                        pre.display()
                    )
                })?;
                if let Some(p) = live.parent() {
                    sync_dir(p)?;
                }
                if let Some(p) = pre.parent() {
                    sync_dir(p)?;
                }
            }
            if let Some(ref mut cb) = hook {
                cb(SwitchoverStep::AfterPhase1Item(idx))?;
            }
        }
    }

    if let Some(ref mut cb) = hook {
        cb(SwitchoverStep::BetweenPhase1And2)?;
    }

    // Phase 2: Move all staged items from `work_dir` into live position.
    // `state_machine/backups/` is NOT in `staged_items` or `existing_items` and stays intact.
    for (idx, rel) in journal.staged_items.iter().enumerate() {
        let staged = work_dir.join(rel);
        let live = data_dir.join(rel);
        if staged.exists() {
            if let Some(parent) = live.parent()
                && !parent.exists()
            {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
                sync_dir(data_dir)?;
            }
            if live.exists() {
                return Err(format!(
                    "switchover conflict: live path '{}' still exists while moving '{}'",
                    live.display(),
                    staged.display()
                ));
            }
            fs::rename(&staged, &live).map_err(|err| {
                format!(
                    "failed to move staged '{}' to '{}': {err}",
                    staged.display(),
                    live.display()
                )
            })?;
            if let Some(p) = staged.parent() {
                sync_dir(p)?;
            }
            if let Some(p) = live.parent() {
                sync_dir(p)?;
            }
        }
        if let Some(ref mut cb) = hook {
            cb(SwitchoverStep::AfterPhase2Item(idx))?;
        }
    }

    if let Some(ref mut cb) = hook {
        cb(SwitchoverStep::BeforeCleanup)?;
    }

    // Phase 3: Remove now-empty staging work directory.
    if work_dir.exists() {
        let _ = fs::remove_dir_all(&work_dir);
        sync_dir(data_dir)?;
    }

    if let Some(ref mut cb) = hook {
        cb(SwitchoverStep::BeforeJournalDelete)?;
    }

    // Phase 4: Remove switchover journal.
    let journal_path = data_dir.join(SWITCHOVER_JOURNAL_FILE);
    if journal_path.exists() {
        fs::remove_file(&journal_path).map_err(|err| {
            format!(
                "failed to remove switchover journal '{}': {err}",
                journal_path.display()
            )
        })?;
        sync_dir(data_dir)?;
    }
    Ok(())
}

fn recover_or_cleanup_restore_state_locked(
    data_dir: &Path,
    hook: Option<&mut dyn FnMut(SwitchoverStep) -> Result<(), String>>,
) -> Result<bool, String> {
    let journal_path = data_dir.join(SWITCHOVER_JOURNAL_FILE);
    if journal_path.exists() {
        verify_hiqlite_lock_not_live(data_dir)?;
        let raw = fs::read_to_string(&journal_path).map_err(|err| {
            format!(
                "failed to read switchover journal '{}': {err}",
                journal_path.display()
            )
        })?;
        let journal: SwitchoverJournal = serde_json::from_str(&raw).map_err(|err| {
            format!(
                "failed to parse switchover journal '{}': {err}",
                journal_path.display()
            )
        })?;
        execute_switchover_journal(data_dir, &journal, hook)?;
        cleanup_stale_stanzad_temp_entries(data_dir);
        Ok(true)
    } else {
        cleanup_stale_stanzad_temp_entries(data_dir);
        Ok(false)
    }
}

/// Acquires `<data_dir>/.stanzad-switchover.lock`, completes any pending restore
/// switchover recorded in `.stanzad-restore-switchover.json`, and cleans up any
/// leftover `.stanzad-restore-work-*` or `.stanzad-hql-cron-*` temporary entries.
/// Safe and idempotent to call before every hiqlite startup.
pub fn recover_or_cleanup_restore_state(data_dir: &Path) -> Result<bool, String> {
    recover_or_cleanup_restore_state_with_hook(data_dir, None)
}

/// Same as [`recover_or_cleanup_restore_state`] with an optional step hook for crash-recovery tests.
pub fn recover_or_cleanup_restore_state_with_hook(
    data_dir: &Path,
    hook: Option<&mut dyn FnMut(SwitchoverStep) -> Result<(), String>>,
) -> Result<bool, String> {
    if !data_dir.exists() {
        return Ok(false);
    }
    let _lock = acquire_switchover_lock(data_dir)?;
    recover_or_cleanup_restore_state_locked(data_dir, hook)
}

fn pre_clear_fast_tokens_in_sqlite(path: &Path) -> Result<usize, String> {
    let conn = rusqlite::Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|err| {
            format!(
                "failed to open staged backup '{}' to clear FAST tokens: {err}",
                path.display()
            )
        })?;
    let has_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'fast_tokens'",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("failed to inspect fast_tokens table in staged backup: {err}"))?;
    let deleted = if has_table > 0 {
        conn.execute("DELETE FROM fast_tokens", [])
            .map_err(|err| format!("failed to clear fast_tokens in staged backup: {err}"))?
    } else {
        0
    };
    drop(conn);
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| format!("failed to reopen '{}' for fsync: {err}", path.display()))?;
    f.sync_all()
        .map_err(|err| format!("failed to fsync '{}': {err}", path.display()))?;
    Ok(deleted)
}

fn pick_ephemeral_loopback_addr() -> Result<String, String> {
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("failed to reserve ephemeral loopback port: {err}"))?;
    let addr = l
        .local_addr()
        .map_err(|err| format!("failed to inspect ephemeral loopback port: {err}"))?;
    Ok(addr.to_string())
}

/// Validates and (when `apply == true`) performs an offline restore of `source_path`
/// into `cfg.storage.data_dir` using an isolated staging directory inside `data_dir`
/// and an `fsync`-backed two-phase `rename` switchover.
pub async fn restore_from_backup(
    cfg: &Config,
    source_path: &Path,
    apply: bool,
    startup_timeout: Duration,
) -> Result<RestoreSummary, String> {
    restore_from_backup_with_hook(cfg, source_path, apply, startup_timeout, None).await
}

/// Same as [`restore_from_backup`] with an optional switchover step hook for testing.
pub async fn restore_from_backup_with_hook(
    cfg: &Config,
    source_path: &Path,
    apply: bool,
    startup_timeout: Duration,
    mut hook: Option<&mut dyn FnMut(SwitchoverStep) -> Result<(), String>>,
) -> Result<RestoreSummary, String> {
    reject_forbidden_hiqlite_backup_env()?;

    let src_meta = fs::metadata(source_path).map_err(|err| {
        format!(
            "failed to access backup file '{}': {err}",
            source_path.display()
        )
    })?;
    if !src_meta.is_file() {
        return Err(format!(
            "backup path '{}' is not a regular file",
            source_path.display()
        ));
    }

    let data_dir = &cfg.storage.data_dir;
    let existing_paths = existing_restore_state_paths(data_dir);

    if !apply {
        let validation = validate_backup_sqlite_readonly(source_path)?;
        return Ok(RestoreSummary {
            applied: false,
            validation,
            pre_restore_dir: None,
            existing_state_paths: existing_paths,
            restored_accounts: 0,
            restored_offline_messages: 0,
            revoked_fast_tokens: 0,
        });
    }

    // 1. Ensure daemon is not running via admin socket (when configured) and verify ownership.
    if cfg.admin.enabled {
        let sock_path = cfg.effective_admin_socket_path();
        if sock_path.exists() {
            match tokio::net::UnixStream::connect(&sock_path).await {
                Ok(_) => {
                    return Err(format!(
                        "refusing to restore: stanzad daemon appears to be running (admin socket '{}' accepted connection); stop stanzad first",
                        sock_path.display()
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(format!(
                        "refusing to restore: permission denied checking admin socket '{}': {err}",
                        sock_path.display()
                    ));
                }
                Err(_) => {}
            }
        }
    }

    check_data_dir_or_ancestor_owner(data_dir)?;

    // 2. Validate backup source read-only BEFORE copying or mutating disk.
    let validation = validate_backup_sqlite_readonly(source_path)?;

    // 3. Check available disk space BEFORE copying the backup (for both existing
    //    installations and fresh hosts): staging needs ~1x source copy + ~1x restored
    //    SQLite + ~1x initial snapshot + WAL overhead. Old live state is moved via
    //    same-filesystem `rename` (0 extra space).
    let required_bytes = src_meta
        .len()
        .saturating_mul(3)
        .saturating_add(32 * 1024 * 1024);
    let avail = available_disk_bytes(data_dir)?;
    if avail < required_bytes {
        return Err(format!(
            "insufficient disk space in '{}': available {} bytes, need at least {} bytes for staged restore",
            data_dir.display(),
            avail,
            required_bytes
        ));
    }

    if !data_dir.exists() {
        fs::create_dir_all(data_dir)
            .map_err(|err| format!("failed to create data_dir '{}': {err}", data_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
        }
        sync_parent_dir(data_dir);
    }

    // 4. Acquire exclusive switchover lock, recover any prior interrupted switchover,
    //    clean stale temp entries, and verify no live hiqlite process holds `state_machine/lock`.
    let _switchover_lock = acquire_switchover_lock(data_dir)?;
    let _ = recover_or_cleanup_restore_state_locked(data_dir, None)?;
    verify_hiqlite_lock_not_live(data_dir)?;

    // 5. Create isolated `0700` staging work directory inside `data_dir`.
    let now_secs = now_unix_secs();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let work_dir_name = format!(
        "{RESTORE_WORK_PREFIX}{now_secs}-{}-{seq}",
        std::process::id()
    );
    let work_dir = data_dir.join(&work_dir_name);
    create_dir_0700(&work_dir).map_err(|err| {
        format!(
            "failed to create staging dir '{}': {err}",
            work_dir.display()
        )
    })?;
    let mut work_guard = DirCleanupGuard::new(work_dir.clone());

    // 6. Copy backup source into `<work_dir>/source.sqlite` (`0600`, `fsync`).
    let staged_source = work_dir.join("source.sqlite");
    {
        let mut r = File::open(source_path)
            .map_err(|err| format!("failed to open backup '{}': {err}", source_path.display()))?;
        let mut w = open_new_file_0600(&staged_source).map_err(|err| {
            format!(
                "failed to create staged backup '{}': {err}",
                staged_source.display()
            )
        })?;
        io::copy(&mut r, &mut w).map_err(|err| {
            format!(
                "failed to copy backup into staging file '{}': {err}",
                staged_source.display()
            )
        })?;
        w.sync_all().map_err(|err| {
            format!(
                "failed to fsync staged backup '{}': {err}",
                staged_source.display()
            )
        })?;
    }

    // 7. Pre-clear FAST tokens on the writable source copy BEFORE starting hiqlite,
    //    so both the restored SQLite DB and initial Raft snapshot start with 0 FAST tokens.
    let pre_cleared_fast = pre_clear_fast_tokens_in_sqlite(&staged_source)?;

    // 8. Run hiqlite restore, migrations, receive_seq seeding, query verification,
    //    and clean shutdown completely inside `work_dir`. Live data is untouched on any
    //    failure or timeout.
    let stage_raft = pick_ephemeral_loopback_addr()?;
    let stage_api = pick_ephemeral_loopback_addr()?;
    let node_cfg = HiqliteStore::build_single_node_config_with_listen(
        &work_dir,
        &stage_raft,
        &stage_api,
        Some("127.0.0.1"),
        Some("127.0.0.1"),
        cfg.storage.secret_raft.clone(),
        cfg.storage.secret_api.clone(),
    )
    .map_err(|err| format!("failed to build hiqlite config for staged restore: {err}"))?;

    let start_res =
        HiqliteStore::start_from_backup(node_cfg, &staged_source, startup_timeout).await;

    let store = match start_res {
        Ok(s) => s,
        Err(err) => {
            let err_str = err.to_string();
            if is_db_locked_error(&err_str) {
                return Err(
                    "failed to restore: database is locked by another live process; stop stanzad first"
                        .to_string(),
                );
            }
            return Err(format!("hiqlite restore failed: {err_str}"));
        }
    };

    let extra_revoked = store.delete_all_fast_tokens().await.map_err(|err| {
        format!("restored database opened, but failed to verify FAST token clearance: {err}")
    })?;
    let revoked_fast_tokens = pre_cleared_fast.saturating_add(extra_revoked);
    let restored_accounts = store.count_accounts().await.map_err(|err| {
        format!("restored database opened, but account verification query failed: {err}")
    })?;
    let restored_offline_messages = store.count_all_offline().await.map_err(|err| {
        format!("restored database opened, but offline verification query failed: {err}")
    })?;

    store
        .shutdown()
        .await
        .map_err(|err| format!("staged restore succeeded, but clean shutdown failed: {err}"))?;

    let _ = fs::remove_file(&staged_source);

    // 9. Verify the cleanly shut-down staging dir carries NO `state_machine/lock`,
    //    and durably `fsync` every staged file and directory bottom-up before committing
    //    the switchover journal (hiqlite SQLite uses `synchronous = OFF`).
    if work_dir.join("state_machine").join("lock").exists() {
        return Err(
            "staged restore still has state_machine/lock after shutdown; aborting without modifying live data"
                .to_string(),
        );
    }
    fsync_staged_restore_tree(&work_dir, &mut hook)?;

    // 10. Build and durably commit the switchover journal, then execute two-phase rename.
    //     Old `state_machine/lock` (if present from a prior unclean crash) is preserved into
    //     `pre_restore_*`; newly staged state never carries `state_machine/lock`.
    let existing_candidates = [
        "logs",
        "state_machine/db",
        "state_machine/snapshots",
        "state_machine/lock",
    ];
    let staged_candidates = ["logs", "state_machine/db", "state_machine/snapshots"];
    let existing_items: Vec<String> = existing_candidates
        .iter()
        .filter(|rel| data_dir.join(rel).exists())
        .map(|s| (*s).to_string())
        .collect();
    let staged_items: Vec<String> = staged_candidates
        .iter()
        .filter(|rel| work_dir.join(rel).exists())
        .map(|s| (*s).to_string())
        .collect();
    if !staged_items.iter().any(|s| s == "state_machine/db") {
        return Err("staged restore did not produce state_machine/db".to_string());
    }

    let pre_restore_name = if existing_items.is_empty() {
        None
    } else {
        let ts_tag = format_compact_utc_timestamp(now_unix_secs());
        let mut candidate = format!("pre_restore_{ts_tag}");
        if data_dir.join(&candidate).exists() {
            let s2 = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            candidate = format!("pre_restore_{ts_tag}_{}_{s2}", std::process::id());
        }
        Some(candidate)
    };

    let journal = SwitchoverJournal {
        version: 1,
        work_dir: work_dir_name,
        pre_restore_dir: pre_restore_name.clone(),
        existing_items,
        staged_items,
    };

    let journal_tmp = data_dir.join(format!("{SWITCHOVER_JOURNAL_FILE}.tmp"));
    let journal_path = data_dir.join(SWITCHOVER_JOURNAL_FILE);
    let journal_bytes = serde_json::to_vec_pretty(&journal)
        .map_err(|err| format!("failed to serialize switchover journal: {err}"))?;
    {
        let mut f = open_new_file_0600(&journal_tmp).map_err(|err| {
            format!(
                "failed to create temp switchover journal '{}': {err}",
                journal_tmp.display()
            )
        })?;
        f.write_all(&journal_bytes).map_err(|err| {
            format!(
                "failed to write temp switchover journal '{}': {err}",
                journal_tmp.display()
            )
        })?;
        f.sync_all().map_err(|err| {
            format!(
                "failed to fsync temp switchover journal '{}': {err}",
                journal_tmp.display()
            )
        })?;
    }
    fs::rename(&journal_tmp, &journal_path).map_err(|err| {
        let _ = fs::remove_file(&journal_tmp);
        format!(
            "failed to commit switchover journal '{}': {err}",
            journal_path.display()
        )
    })?;
    sync_dir(data_dir)?;

    // Journal is now durably committed: disarm cleanup guard so `work_dir` is owned
    // by the journal until switchover finishes.
    work_guard.disarm();

    execute_switchover_journal(data_dir, &journal, hook)?;

    let pre_restore_dir = pre_restore_name.map(|n| data_dir.join(n));

    Ok(RestoreSummary {
        applied: true,
        validation,
        pre_restore_dir,
        existing_state_paths: existing_paths,
        restored_accounts,
        restored_offline_messages,
        revoked_fast_tokens,
    })
}
