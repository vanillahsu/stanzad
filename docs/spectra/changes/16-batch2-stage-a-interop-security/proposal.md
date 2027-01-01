# Proposal: Batch 2 Stage A — Interop, Supply-Chain & Secret-Safe Config

## Why

Stage A resolves high-value protocol interoperability defects, dependency policy failures, and secret-exposure bugs identified during audit before moving into Stage B (scheduling/quotas/rate-limiting) and Stage C (operations/admin socket):

1. `cargo deny check` fails due to unmaintained `chrono` (`RUSTSEC-2026-0543` via `hiqlite`/`rusqlite`) and `webpki-root-certs` (`CDLA-Permissive-2.0`, not pulled on Linux/FreeBSD/macOS targets).
2. Offline storage & push filtering currently stores chat-state-only and `no-store` messages and pushes for delivery receipts / chat markers.
3. MAM (`XEP-0313`) rejects XEP-0082 timestamps, emits epoch ms in `<delay stamp>`, uses mismatched `<result id>` vs numeric RSM cursors, and lacks `xmlns="jabber:client"` on inner forwarded `<message>` elements.
4. Carbons (`XEP-0280`) omits `xmlns="jabber:client"` on inner forwarded `<message>` elements.
5. Client-to-client `<iq>` routing to another user's full JID fails (dropping `result`/`error` and rejecting `get`/`set` instead of forwarding for Jingle, etc.).
6. MUC (`XEP-0045`) `broadcast_groupchat` strips `id` and non-`<body>` child elements (breaking OMEMO and stanza IDs).
7. SCRAM (`RFC 5802`) accepts the `y` GS2 flag even when the connection advertised `SCRAM-SHA-256-PLUS`.
8. TOML syntax errors print the offending line verbatim, leaking adjacent secrets on stdout/stderr/logs.

## What Changes

- Update `deny.toml` with `[graph] targets` (Linux/FreeBSD/macOS × `x86_64`/`aarch64`) and ignore only `RUSTSEC-2026-0543` with rationale and review trigger.
- Implement shared offline-storage and push-eligibility classification across direct offline enqueue, SM hibernation persistence, `persist_unsent_frames`, `abort_failed_bind`, and hibernated push wake-up.
- Upgrade MAM (`parse_mam_query`, `format_mam_result`, `format_mam_fin`, `MemoryStore`/`HiqliteStore` `query_mam`) for XEP-0082 timestamps, unified `<result id>` / RSM string cursors with `item-not-found`, and inner `xmlns="jabber:client"`.
- Ensure Carbons inner `<message>` includes `xmlns="jabber:client"`.
- Forward full-JID `<iq>` (`get`, `set`, `result`, `error`) to target resources (including hibernated SM resources), rewriting `from` to sender full JID and returning `service-unavailable` for offline `get`/`set` while silently dropping offline `result`/`error`.
- Preserve `id` and all child elements in MUC `broadcast_groupchat` (including bodyless OMEMO messages and history replay) while server-generating `from`/`to`.
- Reject SCRAM `y` flag when `SCRAM-SHA-256-PLUS` was advertised on the connection; allow `y` when PLUS was not advertised (e.g. WebSocket).
- Redact secret values/lines in TOML parse errors so stdout, stderr, and logs never leak secrets.

## Impact

- Affected files: `deny.toml`, `crates/stanzad/src/{config,sasl,session,ws,router}.rs`, `crates/stanzad/src/handlers/{mod,mam,carbons,iq,muc,message,sm}.rs`, `crates/stanzad/src/store/{mod,memory,hiqlite}.rs`, and integration/unit tests.
- No database schema migrations required.
