# Design: Online `user add` / `user passwd` via Local Unix Domain Socket

## 1. Socket Placement, Permissions, Startup Order & Upgrade Compatibility
- **Unix Domain Socket Only**: Strictly `tokio::net::UnixListener` — **never** opens a TCP admin port.
- **Startup ordering (DB lock FIRST, then socket)**:
  1. `stanzad server` MUST open and acquire the `HiqliteStore` / Raft data-directory lock **before** touching or cleaning up `admin.socket_path`.
  2. Only after the store is opened does it clean up any stale socket and bind `UnixListener`. This prevents two concurrent server startups from racing and deleting each other's live admin socket.
- **No process-wide `umask`**: Place the socket inside a dedicated `0700` directory (e.g. `<storage.data_dir>/admin/stanzad-admin.sock` or configured `[admin] socket_path` whose parent directory is created/verified as mode `0700`). Set socket permissions to `0600` as defense-in-depth, and verify the connecting peer's credentials on every `accept()` via `UnixStream::peer_cred()`: allow ONLY `peer_uid == current_euid` or `peer_uid == 0` (root), immediately closing unauthorized peers.
- **Path length validation & upgrade compatibility**:
  - Validate `socket_path` byte length at `config check` and startup against the OS `sun_path` limit (`<= 103` bytes on macOS/FreeBSD, `<= 107` bytes on Linux).
  - Because existing deployments upgrading with a long `storage.data_dir` could hit the default `<data_dir>/admin/stanzad-admin.sock` limit, the validation error message MUST print:
    - the computed `socket_path` and its byte length,
    - the OS `sun_path` byte limit,
    - actionable instructions to either set a shorter `[admin] socket_path` (e.g. `/run/stanzad/admin.sock`) or explicitly set `[admin] enabled = false`.
- **Safe stale-socket cleanup**:
  - If `socket_path` exists and is NOT a socket (`!file_type().is_socket()`), fail startup without unlinking.
  - If `UnixStream::connect(&socket_path)` succeeds, another instance is actively listening -> fail startup.
  - If connect fails with `ConnectionRefused`, unlink stale socket and bind.
- **Startup failure policy**: If `[admin]` is enabled (default) and binding the admin socket fails, **fail server startup immediately** (fail-fast) so operators never unknowingly run without live user administration.
- **Concurrency & audit logging**: Bound concurrent admin connections (default `8`) with a semaphore, `8 KiB` max request size, `5s` read/write timeout. Audit log `(op, jid, peer_uid, outcome)` without ever logging credentials or hashes.

## 2. Wire Protocol, Operations & SCRAM Iteration Consistency
- Newline-delimited JSON; CLI computes `ScramCredential` locally (plaintext passwords never cross the socket).
- Strictly two operations: `user_add` and `user_passwd`.
- Server validates `jid.domain() == ctx.domain` and credential field sizes/iterations.
- **Unified SCRAM iteration count (`[auth] scram_iterations`)**:
  - Unify both account creation/password-update (`stanzad user add` / `user passwd`) AND dummy nonexistent-account SCRAM derivation (`dummy_scram_iterations`) under a single configurable setting `[auth] scram_iterations` (default `600_000`, minimum validated floor `4096`) instead of diverging hardcoded constants (`4096` vs `600_000`).
  - **Existing accounts with legacy iteration counts**: Accounts already stored in SQLite continue authenticating with their stored per-account `iterations` column (no forced breakage on upgrade). **Security note (documented in `examples/stanzad.toml`)**: upgrading from the old `4096` default to `600_000` causes legacy accounts (`4096`) to return a different SCRAM `i=` parameter than dummy nonexistent accounts (`600_000`), which can leak whether an account exists until legacy accounts are rotated via `user passwd` (or `scram_iterations` is temporarily kept at `4096` during migration). Tests should configure a lower `scram_iterations` (e.g. `4096`) to avoid slowing down the test suite.
- Distinct error codes & non-zero CLI exit codes:
  - `user_add` on existing account -> `already_exists`
  - `user_passwd` on missing account -> `not_found`
  - Cross-domain JID -> `domain_mismatch`

## 3. Password Change Session Revocation (`user_passwd`)
- **Strict race-free ordering**:
  1. **`user_passwd` (admin handler)**:
     - **Step 1**: Persist the updated `ScramCredential` in `Store` **first**.
     - **Step 2**: Revoke all stored FAST (`XEP-0484`) tokens for that `BareJid` (when FAST is enabled) **before** kicking sessions so a kicked client cannot immediately reconnect with an old FAST token.
     - **Step 3**: Increment the per-account `auth_epoch` in `Router`.
     - **Step 4**: Disconnect all active sessions for that `BareJid` AND invalidate all hibernated SM sessions for that `BareJid`, persisting all undelivered / unacked / pending messages to `offline_messages` (bypassing offline quota, same as SM shutdown persistence) and broadcasting `unavailable` once no sessions remain.
     - **Partial failure reporting**: If the credential update succeeded, but FAST token revocation or offline message persistence fails, the server MUST still kick all active/hibernated sessions, return a `partial_failure` response explicitly stating which steps succeeded and which failed, and the CLI MUST print that breakdown and exit non-zero (never reporting complete success).
  2. **SASL & FAST Login (`session.rs` & `ws.rs`)**:
     - **Step 1**: Record the account's current `auth_epoch` from `Router` **before** calling `store.get_account(&bare_jid)` (and before reading any FAST token when FAST is enabled). (Because `user_passwd` writes the new credential and revokes FAST tokens before incrementing `auth_epoch`, any login that read old credentials or an old token MUST have observed an older `auth_epoch`.)
  3. **Resource `bind` & SM `<resume>`**:
     - Re-checking `auth_epoch == recorded_epoch` AND registering the new session in `Router` MUST execute **under the same `Router` write lock**, so a racing login can never slip in and register right after `user_passwd` finishes kicking existing sessions. If `auth_epoch` has advanced, reject binding/resuming and close the stream cleanly.
- **Multi-node cluster scope (v1 explicit contract)**:
  - In v1, `auth_epoch` and local session eviction live inside the local node's `Router` (and Raft replicates the new `ScramCredential` to all nodes so new logins on other nodes immediately require the new password).
  - Active/hibernated sessions connected to *other* cluster nodes are **not** automatically kicked in v1; when `[cluster] enabled = true`, `stanzad user passwd` explicitly prints a warning to stderr stating that only sessions on the local node were disconnected and peer nodes must be kicked or awaited separately. Cross-node revocation RPC over the cluster bus is deferred to a follow-up cluster-admin change.

## 4. CLI Fallback & Direct Database Access Safety Rules
- `stanzad user add` / `stanzad user passwd`:
  1. Compute `ScramCredential` locally using `config.auth.scram_iterations`.
  2. Attempt `UnixStream::connect(&config.admin.socket_path)`:
     - **`Ok(stream)`**: write request and wait for reply. If the request was already written and reading the reply fails (EOF / timeout), the outcome is **indeterminate**: print an explicit warning telling the operator to verify state before retrying; **NEVER** fall back to direct DB open and **NEVER** auto-retry.
     - **`Err(PermissionDenied)`**: report the permission error directly and exit non-zero; **do NOT** fall back to direct DB open.
     - **`Err(NotFound | ConnectionRefused)`**: server is not listening on the socket -> eligible for offline direct DB fallback.
  3. **Direct DB owner check**: Before opening the data directory directly, compare `geteuid()` against the directory owner's UID (`stat.uid`). If they differ (e.g. running as `root` against a `stanzad`-owned directory), refuse to open directly and instruct the operator to run as the owning service user (e.g. `sudo -u <owner>`) so root-owned WAL/data files are never created.
  4. If direct DB open fails due to lock contention, print a clear actionable error explaining the DB is locked by a running server and exit non-zero without panicking.

## 5. Round 2 Hardening (A.1–A.4)
- **A.1 (Parent directory safety — never `chmod` existing dirs)**:
  - Apply `0o700` via `DirBuilderExt::mode(0o700)` **only** when creating a brand-new parent directory.
  - If the parent directory already exists: reject symlinks (`symlink_metadata`), verify `meta.uid() == geteuid()` and `(meta.mode() & 0o077) == 0`; otherwise fail startup printing current mode/owner and remediation steps without modifying permissions.
- **A.2 (Eviction completion acknowledgement before `ok`)**:
  - `SessionHandle` carries `eviction_done_tx` and `notify_eviction_done(res: Result<(), String>)`.
  - `Router::bump_auth_epoch_and_kick_account` installs a `oneshot::Sender` on each evicted `SessionHandle` under the same `inner.write()` lock and returns the receivers.
  - Every bound session exit calls `persist_unsent_frames_checked` and notifies `eviction_done_tx`.
  - `admin_socket.rs` waits up to `ADMIN_KICK_WAIT_TIMEOUT` (`5s`) for all kicked active sessions; any `Err` or timeout reports `partial_failure`. `ADMIN_CLIENT_READ_TIMEOUT` is `15s` (strictly greater than server wait).
- **A.3 (Shared FAST token revocation)**:
  - Export `revoke_fast_tokens(store: &dyn Store, bare: &BareJid)` and call it in **both** online `handle_admin_request` and offline direct-DB `user passwd` in `cli.rs`.
- **A.4 (Credential bounds, UX output & quiet lock contention)**:
  - Enforce `MAX_ITERATIONS` in `AdminCredential::to_scram`.
  - Print clear success output on stdout for `user add` and `user passwd` (including disconnected active/hibernated device count on `user passwd`).
  - Scope a silent panic hook to direct-DB open in `run_user_command` so hiqlite lock contention does not dump `panicked` / `RUST_BACKTRACE` noise to stderr.
