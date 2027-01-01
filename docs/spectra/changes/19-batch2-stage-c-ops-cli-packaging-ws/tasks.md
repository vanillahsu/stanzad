## 1. CLI & Observability (B.1–B.2)

- [x] 1.1 Make `stanzad serve` the canonical command in `cli.rs` with `server` as an identical alias; bare `stanzad` prints usage and exits non-zero.
- [x] 1.2 Expose `/healthz` (always `200 OK` while alive) and upgrade `/readyz` in `metrics.rs` / `cli.rs` with shutdown-drain `503` and a timeout-bounded, TTL-cached DB health check (`503` on failure/timeout).

## 2. Lossless Config Editing (B.3)

- [x] 2.1 Update `config_edit.rs` to preserve inline comments, CRLF/LF line endings, UTF-8 BOM, mode, and UID/GID; detect concurrent external modifications; fail cleanly if `chown` cannot preserve owner; verify byte-for-byte identity on no-op write.

## 3. Packaging & Docs (B.4)

- [x] 3.1 Update `packages/systemd/stanzad.service` (`stanzad serve`, `RuntimeDirectoryMode=0700`, `TimeoutStopSec=30s` > `drain_timeout_ms`), `packages/rpm/stanzad.spec` (`%config(noreplace)`, matching dir ownership/perms, preserving `BSD-2-Clause`), and `README.md` (`stanzad serve`, `/healthz`, preserving `BSD-2-Clause`).

## 4. WebSocket RFC 7395 & RFC 6455 Compliance (B.5)

- [x] 4.1 Audit `src/ws.rs` and add RED-before-GREEN tests in `tests/ws_rfc_integration.rs` covering fragmented UTF-8 frames, interleaved control frames, unmasked client frames, oversized frames, invalid UTF-8, close handshake, wrong path (404), and missing/wrong `Sec-WebSocket-Protocol: xmpp` (400/reject).

## 5. Round 2 Fixes (A.1–A.5, B.1–B.3, C.1–C.3)

- [x] 5.1 A.1 & A.4 (`config_edit.rs`): fix UTF-8 corruption in CRLF normalization, preserve mixed line endings and no-trailing-newline, and add RAII `Drop` cleanup guard for `.stanzad-edit-*.toml`.
- [x] 5.2 A.2, A.3 & A.5 (`session.rs`): defer live `rx` frames behind `writer_offline_cursor` for SM and non-SM, register `active_sm` before writing `<enabled/>`, and forward real persistence `Result` to `notify_eviction_done` on takeover exit.
- [x] 5.3 B.1 CLI (`cli.rs`): warn on relative `storage.data_dir` in `stanzad check`; require `--init-db` for offline `user add` on missing/empty `data_dir`.
- [x] 5.4 B.1–B.3 packaging (`packages/stanzad.toml`, `packages/rpm/stanzad.spec`, `packages/freebsd/stanzad.in`): add absolute-path package config, RPM `%pre`/systemd scriptlets/`%ghost /run/stanzad` (preserving `BSD-2-Clause`), and FreeBSD `serve` + `0700` `/var/run/stanzad`.
- [x] 5.5 C.1–C.3 (`tests/sm_integration.rs`): avoid sender RST tail loss in `s1`/`s2`, poll DB drain in `r6_double_takeover_and_mid_hold_disconnect` and `u3_default_limits_takeover_multi_page`, and fix root cause of parallel `u5_hiqlite_page_bounded_memory_and_cjk` failure.

## 6. Final Polish Fixes

- [x] 6.1 Yield every `16` consecutive offline backlog writes in `session.rs` (`backlog_queue` and `non_sm_backlog`), with single-threaded runtime test in `tests/batch2_stage_b_integration.rs`.
- [x] 6.2 Add `packages/freebsd/stanzad.toml.sample`, clarify Linux-only `packages/stanzad.toml`, ensure `stanzad_precmd` creates `/var/db/stanzad` (`0750`) and `/var/run/stanzad` (`0700`), and update `packages/freebsd/Makefile.note.md` and `packages/deb/rules.env.md`.
- [x] 6.3 Update `reapply_line_endings` in `config_edit.rs` to align unchanged lines by common prefix and suffix on mixed-EOL key insertion.
