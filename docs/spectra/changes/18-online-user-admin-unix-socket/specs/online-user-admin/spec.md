# Online User Administration Specification

## ADDED Requirements

### Requirement: Dedicated 0700 directory Unix socket bound after DB lock with peer UID verification
`stanzad server` SHALL acquire the storage database lock before cleaning up stale sockets or binding its local-only Unix domain socket inside a `0700` directory (without modifying process-wide `umask`), validate the OS `sun_path` length limit with actionable upgrade guidance (printing the path, OS limit, and how to set `admin.socket_path` or disable `[admin]`), verify connecting peer UID equals the service user or root (`0`) on every connection, limit concurrent admin connections, audit-log `(op, jid, peer_uid)` without credentials, and fail startup if socket creation fails.

#### Scenario: Unauthorized peer rejected, startup ordering preserved, and overlong path explains remediation
- **WHEN** a non-owner non-root UID connects, or `socket_path` exceeds the OS `sun_path` limit
- **THEN** unauthorized peers are rejected and overlong paths fail validation with the path, OS limit, and `[admin]` override/disable instructions

### Requirement: Race-free password change revokes all local active, hibernated, and racing sessions without losing messages
On `user_passwd`, the server SHALL execute in strict order: persist the new credential -> revoke FAST tokens (when enabled) -> increment the account's `auth_epoch` -> disconnect all active sessions and invalidate all hibernated SM sessions (persisting all undelivered messages offline without loss). If credential update succeeds but token revocation or offline persistence fails, the server SHALL still kick sessions and report a partial failure (detailing completed vs failed steps) causing a non-zero CLI exit. Logins (including FAST) SHALL record `auth_epoch` before reading credentials/tokens, and `bind`/`resume` SHALL verify `auth_epoch` and register in `Router` under the same lock. When clustering is enabled, `user passwd` SHALL warn that only local-node sessions were disconnected in v1.

#### Scenario: Active, hibernated, and racing sessions invalidated on password change
- **WHEN** `user_passwd` succeeds while Alice has active sessions, hibernated SM sessions with unacked messages, or an in-flight old-password login
- **THEN** all local active and hibernated sessions terminate, undelivered messages are persisted offline, and the racing old-password login cannot complete bind or resume

### Requirement: Unified SCRAM iteration configuration and safe CLI fallback
Account creation (`user add`), password updates (`user passwd`), and dummy nonexistent-account SCRAM derivation SHALL all use the single configurable `[auth] scram_iterations` setting (while existing accounts continue authenticating with their stored iteration count). `stanzad user add` / `user passwd` SHALL fall back to direct DB open ONLY on `NotFound` or `ConnectionRefused` (never on `PermissionDenied`, and never after a request was already sent with an indeterminate reply), SHALL refuse direct DB open when caller UID differs from the data directory owner UID, and SHALL return clear non-zero errors on `already_exists`, `not_found`, `domain_mismatch`, or locked DB.

#### Scenario: Indeterminate reply and mismatched UID refuse direct DB fallback
- **WHEN** a sent admin request loses connection before reply, or `root` attempts direct DB open on a `stanzad`-owned directory
- **THEN** the CLI reports an explicit error without falling back to direct DB or leaving mismatched-owner files

### Requirement: Round 2 admin socket hardening (A.1–A.4)
The server SHALL NOT `chmod` an existing admin socket parent directory; it SHALL reject symlinks, wrong owner UID, or group/other-accessible permissions (`mode & 0o077 != 0`) with current mode/owner and remediation steps. On `user_passwd`, the server SHALL wait up to `ADMIN_KICK_WAIT_TIMEOUT` (`5s`) for every kicked active session to persist unsent frames and report `partial_failure` on any error or timeout, while the CLI uses `ADMIN_CLIENT_READ_TIMEOUT` (`15s`). Both online and offline `user passwd` SHALL call shared `revoke_fast_tokens`. `AdminCredential::to_scram` SHALL enforce `MAX_ITERATIONS`, CLI commands SHALL print clear stdout summaries, and direct-DB lock contention SHALL NOT emit `panicked` or `RUST_BACKTRACE` noise to stderr.

#### Scenario: Existing permissive or symlink parent dir rejected without chmod
- **WHEN** `admin.socket_path`'s parent directory already exists as a symlink or with group/other permission bits set
- **THEN** startup fails with an actionable error reporting current mode/owner without modifying the directory's permissions
