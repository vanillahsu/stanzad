//! Local-only Unix domain socket server and client for online
//! `stanzad user add` / `stanzad user passwd` administration (Change 18).
//!
//! Security invariants:
//! - Strictly `UnixListener` — never opens a TCP port.
//! - Socket resides inside a dedicated `0700` directory without altering process-wide `umask`.
//! - Socket file mode is `0600`, and every accepted connection verifies `peer_cred().uid()`
//!   matches the server's effective UID or root (`0`).
//! - Plaintext passwords never cross the socket; the CLI derives `ScramCredential` locally.
//! - On `user_passwd`, executes in strict race-free order:
//!   1. Persist updated `ScramCredential` in `Store`.
//!   2. Revoke FAST (`XEP-0484`) tokens (when enabled).
//!   3. Atomically increment per-account `auth_epoch` and kick all active + hibernated sessions.
//!   4. Persist all undelivered messages offline without loss and broadcast `unavailable`.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::handlers::sm::persist_session_to_offline;
use crate::handlers::{HandlerContext, SessionState, presence};
use crate::jid::BareJid;
use crate::router::PersistGuard;
use crate::sasl::ScramCredential;
use crate::store::StoreError;

/// Maximum serialized JSON request line length accepted over the admin socket.
pub const MAX_ADMIN_REQUEST_BYTES: usize = 8192;

/// Read/write timeout for a single admin socket server request/response exchange.
pub const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time the server waits for kicked active sessions to persist offline.
pub const ADMIN_KICK_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client timeout waiting for an admin response (strictly longer than
/// [`ADMIN_KICK_WAIT_TIMEOUT`] so server-side drain/persist never looks indeterminate).
pub const ADMIN_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Dedicated longer client read timeout for `stanzad backup create` over the
/// admin Unix socket so large SQLite `VACUUM INTO` backups do not prematurely time out.
pub const ADMIN_BACKUP_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(600);

/// Redacted wire representation of a pre-derived SCRAM-SHA-256 credential.
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminCredential {
    pub salt_b64: String,
    pub iterations: u32,
    pub stored_key_b64: String,
    pub server_key_b64: String,
}

impl fmt::Debug for AdminCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminCredential")
            .field("iterations", &self.iterations)
            .field("salt_b64", &"<redacted>")
            .field("stored_key_b64", &"<redacted>")
            .field("server_key_b64", &"<redacted>")
            .finish()
    }
}

impl AdminCredential {
    pub fn from_scram(cred: &ScramCredential) -> Self {
        Self {
            salt_b64: BASE64.encode(&cred.salt),
            iterations: cred.iterations,
            stored_key_b64: BASE64.encode(&cred.stored_key),
            server_key_b64: BASE64.encode(&cred.server_key),
        }
    }

    pub fn to_scram(&self) -> Result<ScramCredential, String> {
        if self.iterations < 4096 {
            return Err("credential iterations must be at least 4096".to_string());
        }
        if self.iterations > crate::sasl::MAX_ITERATIONS {
            return Err(format!(
                "credential iterations must not exceed {}",
                crate::sasl::MAX_ITERATIONS
            ));
        }
        let salt = BASE64
            .decode(self.salt_b64.trim())
            .map_err(|_| "invalid base64 salt".to_string())?;
        if salt.len() < 16 || salt.len() > 64 {
            return Err("credential salt length out of range".to_string());
        }
        let stored_key = BASE64
            .decode(self.stored_key_b64.trim())
            .map_err(|_| "invalid base64 stored_key".to_string())?;
        if stored_key.len() != 32 {
            return Err("credential stored_key must be 32 bytes".to_string());
        }
        let server_key = BASE64
            .decode(self.server_key_b64.trim())
            .map_err(|_| "invalid base64 server_key".to_string())?;
        if server_key.len() != 32 {
            return Err("credential server_key must be 32 bytes".to_string());
        }
        Ok(ScramCredential {
            salt,
            iterations: self.iterations,
            stored_key,
            server_key,
        })
    }
}

/// Strictly bounded set of online admin operations (no arbitrary SQL or user delete).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminRequest {
    UserAdd {
        jid: String,
        credential: AdminCredential,
    },
    UserPasswd {
        jid: String,
        credential: AdminCredential,
    },
    BackupCreate,
}

/// Structured response returned by the local admin Unix socket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminResponse {
    pub status: String,
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub kicked_active: usize,
    #[serde(default)]
    pub revoked_hibernated: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_backup: Option<String>,
}

impl AdminResponse {
    pub fn ok(message: impl Into<String>, kicked_active: usize, revoked_hibernated: usize) -> Self {
        Self {
            status: "ok".to_string(),
            code: "ok".to_string(),
            message: message.into(),
            kicked_active,
            revoked_hibernated,
            backup_path: None,
            backup_size_bytes: None,
            latest_backup: None,
        }
    }

    pub fn partial_failure(
        message: impl Into<String>,
        kicked_active: usize,
        revoked_hibernated: usize,
    ) -> Self {
        Self {
            status: "partial_failure".to_string(),
            code: "partial_failure".to_string(),
            message: message.into(),
            kicked_active,
            revoked_hibernated,
            backup_path: None,
            backup_size_bytes: None,
            latest_backup: None,
        }
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status: "error".to_string(),
            code: code.into(),
            message: message.into(),
            kicked_active: 0,
            revoked_hibernated: 0,
            backup_path: None,
            backup_size_bytes: None,
            latest_backup: None,
        }
    }
}

/// Outcome of attempting to execute an admin operation over the local Unix socket.
#[derive(Debug)]
pub enum AdminClientOutcome {
    /// Server responded with a structured [`AdminResponse`].
    Response(AdminResponse),
    /// Socket does not exist or refused connection (server not running) -> safe for direct DB fallback.
    NotRunning,
    /// Socket exists but caller lacks permission -> NEVER fall back to direct DB.
    PermissionDenied(io::Error),
    /// Request was already written to the socket, but reading the reply failed/timed out ->
    /// outcome is indeterminate; NEVER fall back to direct DB and NEVER auto-retry.
    Indeterminate(String),
    /// Unexpected connect error -> NEVER fall back to direct DB.
    ConnectFailed(io::Error),
}

fn now_epoch_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(i64::MAX)
}

/// Revokes all stored XEP-0484 FAST tokens for `bare` on `user_passwd`
/// (step 2, strictly BEFORE incrementing `auth_epoch` and kicking sessions).
///
/// Shared by both the online admin Unix socket handler and offline direct-DB
/// `stanzad user passwd`.
pub async fn revoke_fast_tokens(
    store: &dyn crate::store::Store,
    bare: &BareJid,
) -> Result<usize, String> {
    let tokens = store
        .list_fast_tokens(bare)
        .await
        .map_err(|err| format!("failed to list FAST tokens: {err}"))?;
    let mut revoked = 0_usize;
    for tok in tokens {
        store
            .delete_fast_token(&tok.token_hash)
            .await
            .map_err(|err| format!("failed to delete FAST token: {err}"))?;
        revoked += 1;
    }
    Ok(revoked)
}

/// Executes an [`AdminRequest`] directly against `ctx` (used by the Unix socket
/// handler and unit/integration tests).
pub async fn handle_admin_request(
    ctx: &Arc<HandlerContext>,
    req: AdminRequest,
    peer_uid: u32,
) -> AdminResponse {
    if matches!(req, AdminRequest::BackupCreate) {
        let Some(ref mgr) = ctx.services.backup_manager else {
            return AdminResponse::error(
                "not_configured",
                "backup manager is not configured on this server",
            );
        };
        return match mgr.create_backup().await {
            Ok(entry) => {
                tracing::info!(
                    op = "backup_create",
                    peer_uid,
                    filename = %entry.filename,
                    size_bytes = entry.size_bytes,
                    "admin backup created"
                );
                let mut resp = AdminResponse::ok(
                    format!(
                        "backup created: {} ({} bytes)",
                        entry.path.display(),
                        entry.size_bytes
                    ),
                    0,
                    0,
                );
                resp.backup_path = Some(entry.path.display().to_string());
                resp.backup_size_bytes = Some(entry.size_bytes);
                resp
            }
            Err(crate::backup::BackupError::RateLimited { latest }) => {
                let err = crate::backup::BackupError::RateLimited {
                    latest: latest.clone(),
                };
                tracing::info!(
                    op = "backup_create",
                    peer_uid,
                    code = "backup_rate_limited",
                    "admin backup skipped within 60s deduplication window"
                );
                let mut resp = AdminResponse::error("backup_rate_limited", err.to_string());
                resp.latest_backup = latest.map(|e| e.filename);
                resp
            }
            Err(crate::backup::BackupError::Backend(msg)) => {
                tracing::error!(
                    op = "backup_create",
                    peer_uid,
                    error = %msg,
                    "admin backup failed"
                );
                AdminResponse::error("internal_error", msg)
            }
        };
    }

    let (op_name, jid_raw, admin_cred, is_passwd) = match req {
        AdminRequest::UserAdd { jid, credential } => ("user_add", jid, credential, false),
        AdminRequest::UserPasswd { jid, credential } => ("user_passwd", jid, credential, true),
        AdminRequest::BackupCreate => unreachable!(),
    };

    let Ok(bare) = BareJid::parse(&jid_raw) else {
        tracing::info!(
            op = op_name,
            peer_uid,
            code = "invalid_request",
            "admin op rejected: invalid JID"
        );
        return AdminResponse::error("invalid_request", "invalid bare JID");
    };

    if !bare.domainpart().eq_ignore_ascii_case(ctx.domain.as_str()) {
        tracing::info!(
            op = op_name,
            jid = %bare,
            peer_uid,
            code = "domain_mismatch",
            "admin op rejected: cross-domain JID"
        );
        return AdminResponse::error(
            "domain_mismatch",
            format!(
                "JID domain '{}' does not match server domain '{}'",
                bare.domainpart(),
                ctx.domain.as_str()
            ),
        );
    }

    let cred = match admin_cred.to_scram() {
        Ok(c) => c,
        Err(msg) => {
            tracing::info!(
                op = op_name,
                jid = %bare,
                peer_uid,
                code = "invalid_request",
                "admin op rejected: invalid credential"
            );
            return AdminResponse::error("invalid_request", msg);
        }
    };

    let now = now_epoch_ms();
    if !is_passwd {
        match ctx.store.get_account(&bare).await {
            Ok(Some(_)) => {
                tracing::info!(
                    op = op_name,
                    jid = %bare,
                    peer_uid,
                    code = "already_exists",
                    "admin user_add rejected"
                );
                return AdminResponse::error(
                    "already_exists",
                    format!("account '{bare}' already exists"),
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(
                    op = op_name,
                    jid = %bare,
                    peer_uid,
                    error = %err,
                    "admin user_add account lookup failed"
                );
                return AdminResponse::error(
                    "internal_error",
                    format!("store lookup failed: {err}"),
                );
            }
        }
        return match ctx.store.create_account(&bare, cred, now).await {
            Ok(()) => {
                tracing::info!(
                    op = op_name,
                    jid = %bare,
                    peer_uid,
                    code = "ok",
                    "admin user_add succeeded"
                );
                AdminResponse::ok(format!("created account '{bare}'"), 0, 0)
            }
            Err(StoreError::AlreadyExists(_)) => {
                tracing::info!(
                    op = op_name,
                    jid = %bare,
                    peer_uid,
                    code = "already_exists",
                    "admin user_add rejected (race)"
                );
                AdminResponse::error("already_exists", format!("account '{bare}' already exists"))
            }
            Err(err) => {
                tracing::error!(
                    op = op_name,
                    jid = %bare,
                    peer_uid,
                    error = %err,
                    "admin user_add failed"
                );
                AdminResponse::error("internal_error", format!("failed to create account: {err}"))
            }
        };
    }

    // `user_passwd`: check account exists first.
    match ctx.store.get_account(&bare).await {
        Ok(None) => {
            tracing::info!(
                op = op_name,
                jid = %bare,
                peer_uid,
                code = "not_found",
                "admin user_passwd rejected"
            );
            return AdminResponse::error("not_found", format!("account '{bare}' does not exist"));
        }
        Ok(Some(_)) => {}
        Err(err) => {
            tracing::error!(
                op = op_name,
                jid = %bare,
                peer_uid,
                error = %err,
                "admin user_passwd account lookup failed"
            );
            return AdminResponse::error("internal_error", format!("store lookup failed: {err}"));
        }
    }

    // Step 1: Persist updated SCRAM credential FIRST.
    if let Err(err) = ctx.store.update_password(&bare, cred, now).await {
        let code = match err {
            StoreError::NotFound(_) => "not_found",
            _ => "internal_error",
        };
        tracing::error!(
            op = op_name,
            jid = %bare,
            peer_uid,
            code,
            error = %err,
            "admin user_passwd failed to persist credential"
        );
        return AdminResponse::error(code, format!("failed to update password: {err}"));
    }

    let mut completed_steps = vec!["password updated"];
    let mut failed_steps: Vec<String> = Vec::new();

    // Step 2: Revoke FAST tokens (if enabled) BEFORE bumping epoch & kicking sessions.
    if let Err(err) = revoke_fast_tokens(ctx.store.as_ref(), &bare).await {
        tracing::error!(
            op = op_name,
            jid = %bare,
            peer_uid,
            error = %err,
            "admin user_passwd FAST token revocation failed"
        );
        failed_steps.push(format!("FAST token revocation failed: {err}"));
    } else {
        completed_steps.push("FAST tokens revoked");
    }

    // Step 3 & 4: Atomically bump `auth_epoch`, kick all active sessions, and
    // remove all hibernated SM sessions under the same Router write lock.
    let (_new_epoch, kicked_active, mut hibernated, done_rxs) =
        ctx.router.bump_auth_epoch_and_kick_account(&bare);
    let revoked_hibernated = hibernated.len();
    completed_steps.push("sessions evicted");

    // Persist all removed hibernated SM sessions offline (bypassing offline quota)
    // and broadcast `unavailable` where appropriate.
    if !hibernated.is_empty() {
        let _persist_guard = PersistGuard::for_account(&ctx.router, bare.clone());
        let mut persist_failed = 0_usize;
        for sess in &mut hibernated {
            let full_jid = sess.owner().clone();
            let had_pres = sess.initial_presence_sent || sess.inherited_presence;
            if let Err(err) =
                persist_session_to_offline(ctx.store.as_ref(), sess, ctx.muc_domain.as_deref())
                    .await
            {
                persist_failed += 1;
                tracing::error!(
                    op = op_name,
                    jid = %bare,
                    full_jid = %full_jid,
                    error = %err,
                    "failed to persist revoked hibernated SM session to offline"
                );
            }
            if had_pres && !ctx.router.has_full_jid(&full_jid) {
                let mut pres_state = SessionState::new(full_jid, 0);
                pres_state.initial_presence_sent = sess.initial_presence_sent;
                pres_state.inherited_presence = sess.inherited_presence;
                presence::broadcast_unavailable(ctx, &pres_state).await;
            }
        }
        if persist_failed > 0 {
            failed_steps.push(format!(
                "failed to persist {persist_failed}/{revoked_hibernated} hibernated session(s) offline"
            ));
        } else {
            completed_steps.push("hibernated messages persisted offline");
        }
    }

    // Wait for ALL kicked active sessions to finish draining & persisting offline
    // (bounded by `ADMIN_KICK_WAIT_TIMEOUT`). Any failure or timeout yields `partial_failure`.
    if !done_rxs.is_empty() {
        let deadline = tokio::time::Instant::now() + ADMIN_KICK_WAIT_TIMEOUT;
        let mut persist_errs = Vec::new();
        for rx in done_rxs {
            match timeout(
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                rx,
            )
            .await
            {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err))) => persist_errs.push(err),
                Ok(Err(_)) => persist_errs.push(
                    "kicked session exited before confirming offline persistence".to_string(),
                ),
                Err(_) => persist_errs.push(
                    "timed out waiting for kicked active session to finish offline persistence"
                        .to_string(),
                ),
            }
        }
        if !persist_errs.is_empty() {
            failed_steps.push(format!(
                "kicked active session persistence failed ({}): {}",
                persist_errs.len(),
                persist_errs.join(", ")
            ));
        }
    }

    if failed_steps.is_empty() {
        tracing::info!(
            op = op_name,
            jid = %bare,
            peer_uid,
            kicked_active,
            revoked_hibernated,
            code = "ok",
            "admin user_passwd succeeded"
        );
        AdminResponse::ok(
            format!(
                "updated password for '{bare}' (disconnected {kicked_active} active, revoked {revoked_hibernated} hibernated)"
            ),
            kicked_active,
            revoked_hibernated,
        )
    } else {
        let detail = format!(
            "completed: [{}]; failed: [{}]",
            completed_steps.join(", "),
            failed_steps.join("; ")
        );
        tracing::warn!(
            op = op_name,
            jid = %bare,
            peer_uid,
            kicked_active,
            revoked_hibernated,
            code = "partial_failure",
            "{detail}"
        );
        AdminResponse::partial_failure(detail, kicked_active, revoked_hibernated)
    }
}

/// Checks whether the current effective UID matches the owner UID of `data_dir`
/// (if `data_dir` already exists) before allowing offline direct DB open.
#[cfg(unix)]
pub fn check_data_dir_owner(data_dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let meta = match std::fs::metadata(data_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "failed to stat data directory '{}': {err}",
                data_dir.display()
            ));
        }
    };
    // SAFETY: `geteuid` is always safe to call on Unix.
    let euid = unsafe { libc::geteuid() };
    let owner_uid = meta.uid();
    if euid != owner_uid {
        return Err(format!(
            "refusing to open database directly: current UID ({euid}) differs from data directory '{}' owner UID ({owner_uid}); run as the owning service user (e.g. `sudo -u #{owner_uid} ...`) to avoid mismatched file ownership",
            data_dir.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_data_dir_owner(_data_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// Safely prepares the `0700` parent directory, cleans up any stale socket
/// (refusing non-sockets or live sockets), binds the `UnixListener`, and sets
/// socket permissions to `0600` without modifying process-wide `umask`.
///
/// MUST be called **after** the storage database lock has been acquired.
#[cfg(unix)]
pub fn bind_admin_socket(socket_path: &Path) -> Result<tokio::net::UnixListener, String> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "admin socket path '{}' has no parent directory",
                socket_path.display()
            )
        })?;

    // SAFETY: `geteuid` is always safe to call on Unix.
    let euid = unsafe { libc::geteuid() };

    match std::fs::symlink_metadata(parent) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|create_err| {
                    format!(
                        "failed to create admin socket directory '{}': {create_err}",
                        parent.display()
                    )
                })?;
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to use symlink admin socket directory '{}'; specify a real 0700 directory owned by UID {euid}",
                    parent.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "admin socket parent '{}' is not a directory",
                    parent.display()
                ));
            }
            let owner_uid = meta.uid();
            if owner_uid != euid {
                return Err(format!(
                    "admin socket directory '{}' is owned by UID {owner_uid} (expected current UID {euid}); refusing to modify permissions — run `chown {euid} '{}'` or use a dedicated 0700 directory",
                    parent.display(),
                    parent.display()
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "admin socket directory '{}' has insecure permissions {mode:04o} (must be 0700 or stricter, owned by UID {euid}); refusing to modify existing directory permissions — run `chmod 0700 '{}'` or configure a dedicated directory",
                    parent.display(),
                    parent.display()
                ));
            }
        }
        Err(err) => {
            return Err(format!(
                "failed to inspect admin socket directory '{}': {err}",
                parent.display()
            ));
        }
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to remove non-socket file at admin socket path '{}'",
                    socket_path.display()
                ));
            }
            match std::os::unix::net::UnixStream::connect(socket_path) {
                Ok(_) => {
                    return Err(format!(
                        "another stanzad instance is already listening on admin socket '{}'",
                        socket_path.display()
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(socket_path).map_err(|rm_err| {
                        format!(
                            "failed to remove stale admin socket '{}': {rm_err}",
                            socket_path.display()
                        )
                    })?;
                }
                Err(err) => {
                    return Err(format!(
                        "failed to probe existing admin socket '{}': {err}",
                        socket_path.display()
                    ));
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect admin socket path '{}': {err}",
                socket_path.display()
            ));
        }
    }

    let listener = tokio::net::UnixListener::bind(socket_path).map_err(|err| {
        format!(
            "failed to bind admin Unix socket '{}': {err}",
            socket_path.display()
        )
    })?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
        |err| {
            let _ = std::fs::remove_file(socket_path);
            format!(
                "failed to set 0600 permissions on admin socket '{}': {err}",
                socket_path.display()
            )
        },
    )?;
    Ok(listener)
}

/// Spawns the local admin Unix socket accept loop with `peer_cred()` UID
/// enforcement, bounded concurrency, 8 KiB max request size, and 5s timeouts.
#[cfg(unix)]
pub fn spawn_admin_listener(
    listener: tokio::net::UnixListener,
    socket_path: std::path::PathBuf,
    ctx: Arc<HandlerContext>,
    max_connections: usize,
    mut stop_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let sem = Arc::new(Semaphore::new(max_connections.max(1)));
    // SAFETY: `geteuid` is always safe to call on Unix.
    let server_euid = unsafe { libc::geteuid() };

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (stream, _addr) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "admin Unix socket accept failed");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let peer_uid = match stream.peer_cred() {
                        Ok(cred) => cred.uid(),
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to read admin socket peer credentials");
                            continue;
                        }
                    };
                    if peer_uid != server_euid && peer_uid != 0 {
                        tracing::warn!(
                            peer_uid,
                            server_euid,
                            "rejected unauthorized admin socket connection"
                        );
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        tracing::warn!(peer_uid, "admin socket max_connections reached; dropping peer");
                        continue;
                    };
                    let ctx_clone = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_admin_stream(stream, ctx_clone, peer_uid).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path);
    })
}

#[cfg(unix)]
async fn handle_admin_stream(
    stream: tokio::net::UnixStream,
    ctx: Arc<HandlerContext>,
    peer_uid: u32,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
        read_half,
        (MAX_ADMIN_REQUEST_BYTES + 1) as u64,
    ));
    let mut line = String::new();
    let read_res = timeout(ADMIN_IO_TIMEOUT, reader.read_line(&mut line)).await;
    let resp = match read_res {
        Ok(Ok(0)) => return,
        Ok(Ok(n)) if n > MAX_ADMIN_REQUEST_BYTES => {
            AdminResponse::error("invalid_request", "request exceeds 8 KiB limit")
        }
        Ok(Ok(_)) => match serde_json::from_str::<AdminRequest>(line.trim()) {
            Ok(req) => handle_admin_request(&ctx, req, peer_uid).await,
            Err(_) => {
                tracing::info!(
                    peer_uid,
                    code = "invalid_request",
                    "admin socket received malformed JSON request"
                );
                AdminResponse::error("invalid_request", "malformed admin request")
            }
        },
        Ok(Err(_)) | Err(_) => return,
    };

    if let Ok(mut json) = serde_json::to_string(&resp) {
        json.push('\n');
        let _ = timeout(ADMIN_IO_TIMEOUT, write_half.write_all(json.as_bytes())).await;
        let _ = timeout(ADMIN_IO_TIMEOUT, write_half.flush()).await;
    }
}

/// Sends a single [`AdminRequest`] to the local admin Unix socket.
///
/// Guarantees:
/// - Returns `NotRunning` ONLY on `NotFound` or `ConnectionRefused`.
/// - Returns `PermissionDenied` on `PermissionDenied` (caller must NOT fall back).
/// - Once bytes have been written to the socket, any read/EOF/timeout failure
///   returns `Indeterminate` (caller must NOT fall back or auto-retry).
#[cfg(unix)]
pub async fn send_admin_request(socket_path: &Path, req: &AdminRequest) -> AdminClientOutcome {
    send_admin_request_with_timeout(socket_path, req, ADMIN_CLIENT_READ_TIMEOUT).await
}

/// Sends a single [`AdminRequest`] to the local admin Unix socket with a caller-supplied
/// read timeout (e.g. [`ADMIN_BACKUP_CLIENT_READ_TIMEOUT`] for `backup create`).
#[cfg(unix)]
pub async fn send_admin_request_with_timeout(
    socket_path: &Path,
    req: &AdminRequest,
    read_timeout: Duration,
) -> AdminClientOutcome {
    let stream = match tokio::net::UnixStream::connect(socket_path).await {
        Ok(s) => s,
        Err(err) => {
            return match err.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    AdminClientOutcome::NotRunning
                }
                io::ErrorKind::PermissionDenied => AdminClientOutcome::PermissionDenied(err),
                _ => AdminClientOutcome::ConnectFailed(err),
            };
        }
    };

    let mut payload = match serde_json::to_string(req) {
        Ok(s) => s,
        Err(err) => {
            return AdminClientOutcome::ConnectFailed(io::Error::new(
                io::ErrorKind::InvalidInput,
                err.to_string(),
            ));
        }
    };
    payload.push('\n');

    let (read_half, mut write_half) = stream.into_split();
    match timeout(ADMIN_IO_TIMEOUT, async {
        write_half.write_all(payload.as_bytes()).await?;
        write_half.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return AdminClientOutcome::Indeterminate(format!(
                "write failed after connecting to admin socket: {err}"
            ));
        }
        Err(_) => {
            return AdminClientOutcome::Indeterminate(
                "timed out writing request to admin socket".to_string(),
            );
        }
    }

    let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
        read_half,
        (MAX_ADMIN_REQUEST_BYTES + 1) as u64,
    ));
    let mut line = String::new();
    match timeout(read_timeout, reader.read_line(&mut line)).await {
        Ok(Ok(0)) => AdminClientOutcome::Indeterminate(
            "admin socket closed before returning a reply".to_string(),
        ),
        Ok(Ok(_)) => match serde_json::from_str::<AdminResponse>(line.trim()) {
            Ok(resp) => AdminClientOutcome::Response(resp),
            Err(_) => AdminClientOutcome::Indeterminate(
                "admin socket returned an unreadable reply".to_string(),
            ),
        },
        Ok(Err(err)) => AdminClientOutcome::Indeterminate(format!(
            "error reading reply from admin socket: {err}"
        )),
        Err(_) => AdminClientOutcome::Indeterminate(
            "timed out waiting for reply from admin socket".to_string(),
        ),
    }
}
