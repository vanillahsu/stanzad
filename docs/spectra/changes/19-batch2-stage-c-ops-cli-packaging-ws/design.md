## Context

Following Change 18's online Unix admin socket (and its Round 2 fixes A.1–A.4), Stage C closes the remaining operational polish items before production packaging: CLI subcommand naming, DB-aware readiness probes, byte-exact lossless TOML config editing, hardened systemd/RPM packaging, and full RFC 7395 / RFC 6455 WebSocket conformance testing.

## Goals / Non-Goals

**Goals:**

- Canonicalize `stanzad serve` while keeping `server` working identically.
- Separate liveness (`/healthz`, `/livez`) from DB-aware readiness (`/readyz` with timeout + TTL cache).
- Make `config set` lossless (inline comments, CRLF/LF, BOM, mode, UID/GID) and conflict-safe against concurrent edits.
- Align systemd unit and RPM spec with admin socket `0700` runtime directory, `%config(noreplace)`, and `TimeoutStopSec` > `drain_timeout_ms`.
- Verify RFC 6455 / RFC 7395 WebSocket framing and handshake edge cases with dedicated RED-before-GREEN tests.

**Non-Goals:**

- Does not change XMPP wire semantics for C2S/S2S beyond RFC 6455/7395 compliance fixes.
- Does not overwrite the repository's user-chosen `BSD-2-Clause` license edits in `Cargo.toml`, `README.md`, or `packages/rpm/stanzad.spec`.

## Decisions

### B.1 Canonical `serve` Subcommand

`cli::parse_args` accepts `serve` as the canonical command and `server` as an identical alias. Bare `stanzad` (no arguments) prints usage to stderr and exits `2`.

### B.2 `/healthz` and DB-Aware `/readyz`

`/healthz` and `/livez` return `200 OK` whenever the HTTP server loop is alive, regardless of DB health. `/readyz` returns `503 Service Unavailable` immediately when `readiness.is_ready()` is `false` (graceful shutdown drain), and otherwise consults a cached async DB health check (short timeout, e.g., `500ms`; TTL cache, e.g., `1s`) so frequent kubelet/load-balancer probes never hammer SQLite/Raft or hang indefinitely.

### B.3 Lossless Atomic `config set`

`config_edit.rs` records original bytes/BOM/line-ending style, `mode`, `uid`/`gid`, and file metadata before editing. Unchanged writes produce byte-for-byte identical output. Before atomic `rename`, it verifies the target file has not been modified externally, writes to a same-directory temp file, validates the resulting config, preserves `mode` and owner (`chown` — failing with an explicit error instead of silently changing ownership), and syncs before renaming.

### B.4 Hardened systemd & RPM Packaging

- `packages/systemd/stanzad.service`: runs `/usr/sbin/stanzad serve --config /etc/stanzad/stanzad.toml`, sets `RuntimeDirectoryMode=0700` (matching admin socket parent-dir check A.1), and sets `TimeoutStopSec=30s` (strictly greater than default `shutdown.drain_timeout_ms = 15000` plus store shutdown).
- `packages/rpm/stanzad.spec`: marks `%{_sysconfdir}/stanzad/stanzad.toml` as `%config(noreplace)` and defines `%dir %attr(...)` entries matching systemd (`0750` for config/state, `0700` for `/run/stanzad`).
- Local verification vs Linux: `sh -n`, config validation, and static inspection run locally on macOS; `systemd-analyze verify`, `rpmbuild -ba`, and live `systemctl` lifecycle checks require a Linux host.

### B.5 WebSocket RFC 7395 & RFC 6455 Compliance

Dedicated integration tests in `tests/ws_rfc_integration.rs` exercise fragmented messages (incl. multi-byte UTF-8 split across frames), interleaved ping/pong control frames, unmasked client frames (must reject per RFC 6455 §5.1), oversized frames (> `MAX_STANZA_BYTES`), invalid UTF-8, close handshake (RFC 6455 Close + RFC 7395 `<close/>`), wrong HTTP path (404), and missing/wrong `Sec-WebSocket-Protocol: xmpp` (400/reject).

## Verification Notes

- Verified locally (macOS): `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` (default & `--features luau`), `cargo test --locked`, `cargo deny check`, `spectra validate`.
- Requires Linux host: `systemd-analyze verify packages/systemd/stanzad.service`, `rpmbuild -ba packages/rpm/stanzad.spec`, and live `systemctl start/reload/stop` testing.

## Round 2 Fixes (A.1–A.5, B.1–B.3, C.1–C.3)

- **A.1 (`config_edit.rs`)**: Fix non-ASCII UTF-8 corruption in line-ending normalization, preserve mixed per-line endings (never force whole-file CRLF conversion), and preserve absence of a trailing newline.
- **A.2 (`session.rs`)**: Defer live `rx` frames into `deferred_live_queue` in both SM and non-SM modes whenever `writer_offline_cursor.lock().is_some()` or backlog queues are non-empty, count `deferred_live_bytes` toward active bytes, and drain/persist on disconnect.
- **A.3 (`session.rs`)**: Register `active_sm` and install `sm_shared`/`writer_sm_id` *before* writing `<enabled/>` to eliminate `<resume/>` `item-not-found` races, cleaning up cleanly on write failure.
- **A.4 (`config_edit.rs`)**: Wrap `.stanzad-edit-*.toml` temp files in an RAII `Drop` guard so editor launch failure, non-zero exit, non-UTF-8 content, or validation failure never leaves secrets on disk.
- **A.5 (`session.rs`)**: Forward the real `Result<(), String>` from `persist_session_to_offline` / `persist_unsent_frames_checked` to `handle.notify_eviction_done(...)` on takeover exit.
- **B.1 (`packages/stanzad.toml`, `cli.rs`)**: Add dedicated OS-package config `packages/stanzad.toml` with absolute paths (`/var/lib/stanzad/hiqlite`, `/run/stanzad/admin.sock`). `stanzad check` warns on relative `data_dir`. Offline `user add` refuses to silently initialize a missing/empty `data_dir` without explicit `--init-db`.
- **B.2 (`packages/rpm/stanzad.spec`)**: Install `packages/stanzad.toml` as `%config(noreplace)`, create `stanzad` user/group in `%pre` (`Requires(pre): shadow-utils`), add `systemd-rpm-macros` scriptlets (`%post`/`%preun`/`%postun`), and mark `/run/stanzad` as `%ghost %dir %attr(0700,stanzad,stanzad)` so `systemd` manages it.
- **B.3 (`packages/freebsd/stanzad.in`)**: Switch `server` -> `serve` and create `/var/run/stanzad` with mode `0700` to satisfy strict admin socket checks.
- **C.1–C.3 (`tests/sm_integration.rs`)**: Prevent sender TCP RST tail loss in `s1`/`s2` storm tests, poll DB drain in `r6_double_takeover_and_mid_hold_disconnect`, and fix the root cause of the parallel-run `u5_hiqlite_page_bounded_memory_and_cjk` flake.

## Final Polish Fixes

- **Cooperative yield during offline catch-up (`session.rs`)**: In `writer_task`, yield via `tokio::task::yield_now().await` after every `16` consecutive offline backlog writes (both SM `backlog_queue` and non-SM `non_sm_backlog`) so the reader task stays responsive on single-core runtimes.
- **FreeBSD package config (`packages/freebsd/stanzad.toml.sample`)**: Add dedicated FreeBSD sample config (`/var/db/stanzad/hiqlite`, `/var/run/stanzad/admin.sock`, `%%PREFIX%%/etc/stanzad/...`), clarify `packages/stanzad.toml` is Linux-only, create `/var/db/stanzad` (`0750`) and `/var/run/stanzad` (`0700`) in `stanzad_precmd`, and document per-OS config/account/directory setup in `Makefile.note.md` and `deb/rules.env.md`.
- **Mixed-EOL insertion alignment (`config_edit.rs`)**: Update `reapply_line_endings` to align unchanged lines by matching both common prefix and common suffix so inserting a new key in a mixed LF/CRLF file keeps every other line's exact original line ending.
