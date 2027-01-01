## Purpose

Harden Stage C operational workflows: canonical `serve` CLI, DB-aware `/readyz` and `/healthz` probes, lossless ownership-preserving `config set`, systemd/RPM packaging alignment, and RFC 7395 / RFC 6455 WebSocket conformance.

## ADDED Requirements

### Requirement: Canonical `serve` subcommand with `server` alias
The CLI SHALL accept `stanzad serve [--config <path>]` as the canonical daemon command and retain `server` as a backwards-compatible alias with identical behavior. Invoking bare `stanzad` without a subcommand SHALL print usage guidance to stderr and exit non-zero without starting the server.

#### Scenario: Bare invocation exits non-zero
- **WHEN** a user invokes `stanzad` with no arguments
- **THEN** the process prints usage guidance to stderr and exits with code `2`

#### Scenario: `serve` and `server` parse identically
- **WHEN** a user invokes `stanzad serve --config <path>` or `stanzad server --config <path>`
- **THEN** both resolve to the daemon server command with the same config path

### Requirement: Liveness `/healthz` separated from DB-aware `/readyz`
The observability server SHALL expose `/healthz` (and `/livez`) returning `200 OK` whenever the process is alive regardless of DB state. `/readyz` SHALL return `503 Service Unavailable` when draining or when a timeout-bounded, TTL-cached DB health check fails or times out, and `200 OK` when ready and healthy.

#### Scenario: DB failure drops `/readyz` without affecting `/healthz`
- **WHEN** the DB health check fails or times out while the daemon process is alive
- **THEN** `/healthz` returns `200 OK` and `/readyz` returns `503 Service Unavailable`

### Requirement: Lossless, conflict-safe `config set`
`config set` SHALL preserve trailing inline comments, CRLF/LF line endings, UTF-8 BOM, file mode, and owner UID/GID. A no-op read/write SHALL be byte-for-byte identical. Concurrent external modifications SHALL be detected and rejected before atomic rename, and failure to preserve original ownership SHALL abort with an explicit error.

#### Scenario: Concurrent edit and ownership failure rejected
- **WHEN** the target config file changes externally before replacement or owner preservation fails
- **THEN** `config set` aborts with a non-zero error without silently overwriting or changing file ownership

### Requirement: Hardened systemd and RPM packaging
The systemd unit SHALL invoke `stanzad serve`, set `RuntimeDirectoryMode=0700` for the admin Unix socket, and set `TimeoutStopSec` strictly greater than the default `shutdown.drain_timeout_ms`. The RPM spec SHALL mark the configuration file `%config(noreplace)` and declare directory ownership/modes matching the systemd unit while preserving `BSD-2-Clause`.

#### Scenario: Packaging preserves user config and secures runtime dir
- **WHEN** `packages/systemd/stanzad.service` and `packages/rpm/stanzad.spec` are inspected
- **THEN** systemd uses `stanzad serve`, `RuntimeDirectoryMode=0700`, and `TimeoutStopSec=30s`, and RPM marks `stanzad.toml` as `%config(noreplace)`

### Requirement: WebSocket RFC 7395 and RFC 6455 compliance
The WebSocket endpoint SHALL handle fragmented messages (including split multi-byte UTF-8) and interleaved ping/pong control frames, reject unmasked client frames, reject oversized frames exceeding `MAX_STANZA_BYTES`, reject invalid UTF-8 text frames, complete both RFC 6455 and RFC 7395 `<close/>` handshakes, return `404` on wrong paths, and reject missing/wrong `Sec-WebSocket-Protocol: xmpp` upgrades.

#### Scenario: Unmasked client frame rejected
- **WHEN** a WebSocket client sends an unmasked frame per RFC 6455 section 5.1
- **THEN** the server rejects the frame and closes the connection with a protocol error

### Requirement: Round 2 UTF-8 lossless config editing, SM ordering, and OS packaging hardening
`config set` SHALL preserve non-ASCII UTF-8 bytes, mixed per-line endings, and missing trailing newlines, and `config edit` SHALL always remove temporary files via an RAII drop guard on any failure. In `session.rs`, live frames SHALL defer behind `writer_offline_cursor` for both SM and non-SM sessions, `active_sm` SHALL register before `<enabled/>` is written, and takeover exit SHALL report real persistence errors to `notify_eviction_done`. `stanzad check` SHALL warn on relative `storage.data_dir`, offline `user add` SHALL refuse to create a new DB unless `--init-db` is passed, OS packages SHALL install `packages/stanzad.toml` with absolute paths, RPM SHALL manage `stanzad` user/group and systemd scriptlets with `%ghost /run/stanzad`, and FreeBSD `rc.d` SHALL invoke `serve` with a `0700` `/var/run/stanzad` directory.

#### Scenario: Missing data directory refuses implicit offline DB creation
- **WHEN** `stanzad user add` runs offline against a non-existent or empty `storage.data_dir` without `--init-db`
- **THEN** it fails non-zero with an actionable explanation and does not create database files

### Requirement: Final polish — fair single-core catch-up, FreeBSD sample config, and mixed-EOL key insertion
`writer_task` SHALL cooperatively yield after every `16` consecutive offline backlog writes in both SM and non-SM catch-up paths so reader tasks are not starved on single-core runtimes. FreeBSD packaging SHALL ship `packages/freebsd/stanzad.toml.sample` with FreeBSD-standard paths (`/var/db/stanzad/hiqlite`, `/var/run/stanzad/admin.sock`, `%%PREFIX%%/etc/stanzad/...`) and create `/var/db/stanzad` (`0750`) and `/var/run/stanzad` (`0700`) in `stanzad_precmd`. `config set` SHALL align unchanged lines by common prefix and suffix so inserting a new key in a mixed LF/CRLF file preserves every other line's exact original EOL.

#### Scenario: Mixed LF/CRLF key insertion preserves surrounding EOLs
- **WHEN** `config set` inserts a new key in the middle of a section in a mixed LF/CRLF file containing non-ASCII UTF-8
- **THEN** every line outside the inserted key retains its exact original bytes and line ending
