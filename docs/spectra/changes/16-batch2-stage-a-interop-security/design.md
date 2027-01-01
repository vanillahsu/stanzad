# Design: Batch 2 Stage A — Interop, Supply-Chain & Secret-Safe Config

## 1. Supply-Chain Policy (`deny.toml`)
- Add `[graph] targets` limited to `x86_64` and `aarch64` on Linux (`unknown-linux-gnu`, `unknown-linux-musl`), FreeBSD (`unknown-freebsd`), and macOS (`apple-darwin`). Do **not** add `CDLA-Permissive-2.0` to `[licenses] allow`.
- Ignore strictly `RUSTSEC-2026-0543` (`chrono` unmaintained) with explicit `reason` noting it is transitive via `hiqlite` and `rusqlite`, to be re-evaluated when upgrading `hiqlite`.

## 2. Offline Storage & Push Classification (`handlers/sm.rs`, `handlers/message.rs`, `session.rs`)
Define a single shared classification helper `classify_offline_message(xml, muc_domain) -> OfflinePolicy { Drop, StoreOnly, StoreAndPush }` (and `is_offline_persistable` / `should_push_message` delegating to it):
- **Drop (do not store, do not push)**:
  - Non-`<message>`, `type="error"|"headline"|"groupchat"`, MUC domain `from`, MAM `<result>`, Carbons `<sent>`/`<received>`, PEP `<event>`.
  - Any `<message>` containing XEP-0334 `<no-store xmlns="urn:xmpp:hints"/>` as a direct child.
  - Chat-state-only messages: contain a XEP-0085 (`http://jabber.org/protocol/chatstates`) element and have **no** `<body>`, **no** encrypted payload (`eu.siacs.conversations.axolotl`, `urn:xmpp:omemo:2`, `urn:xmpp:eme:0`, `jabber:x:encrypted`), and **no** receipt/marker payload.
- **StoreOnly (store offline, do NOT push)**:
  - Messages containing XEP-0184 `<received xmlns="urn:xmpp:receipts"/>` or XEP-0333 chat markers (`received`/`displayed`/`acknowledged` in `urn:xmpp:chat-markers:0`) that do **not** also carry `<body>` or encrypted payload.
- **StoreAndPush (store offline and trigger wake-up push)**:
  - Messages with `<body>` or encrypted payload (including bodyless OMEMO `<encrypted xmlns="eu.siacs.conversations.axolotl"/>` or `urn:xmpp:omemo:2`), even if they also carry a chat state element.
- All offline paths (`handlers/message.rs` direct offline enqueue, SM hibernation persistence, `persist_unsent_frames`, `abort_failed_bind`) and hibernated push wake-up call this shared policy.

## 3. MAM (`handlers/mam.rs`, `store/{mod,memory,hiqlite}.rs`)
- `parse_xep0082_or_epoch_ms`: parse XEP-0082 UTC / offset ISO-8601 timestamps (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`) into epoch ms, while remaining backwards-compatible with integer epoch ms strings.
- `format_mam_result`:
  - Emit `<delay xmlns="urn:xmpp:delay" stamp="..."/>` using `format_utc_xep0082(msg.created_at_ms)`.
  - Ensure inner forwarded `<message>` has `xmlns="jabber:client"` (reusing `ensure_jabber_client_xmlns`).
- Unified `<result id>` and RSM cursors:
  - `MamQuery` carries `after_stanza_id: Option<String>` and `before_stanza_id: Option<String>` (in addition to `before_last`).
  - `MamPage` carries `first_stanza_id: Option<String>` and `last_stanza_id: Option<String>` alongside `first_id`/`last_id`.
  - Both `MemoryStore::query_mam` and `HiqliteStore::query_mam` resolve `after_stanza_id` / `before_stanza_id` against the owner's archive rows ordered by `(created_at_ms, id)` so any `<result id>` can paginate forward or backward; if a requested cursor does not exist in the owner's archive, return `StoreError::NotFound`, which `handle_mam_iq` translates to `<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`.

## 4. Carbons Inner Namespace (`handlers/carbons.rs`)
- `wrap_carbon` ensures the inner forwarded `<message>` element declares `xmlns="jabber:client"` if not already present, without double-inserting it.

## 5. Full-JID `<iq>` Forwarding (`handlers/iq.rs`, `router.rs`)
- Before local server handling, check `stanza.attr("to")`:
  - If `to` parses as a `FullJid` whose bare JID is NOT the server domain (and not a server component):
    - Rewrite `from` to `state.full_jid.as_str()`, keep `to`, `type`, `id`, and all children intact.
    - Route via `Router::send_stanza_to_full` (which delivers to an active session OR buffers into a hibernated SM session's `pending` queue when the target resource is hibernated!).
    - If target resource is offline (`!delivered`):
      - For `type="get"` or `type="set"`: return `<iq type="error" ...><error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`.
      - For `type="result"` or `type="error"`: silently drop (preventing error ping-pong loops).
  - Local server IQs (missing `to`, `to == domain`, `to == sender_bare`, or PEP bare-JID `to`) keep existing behavior unchanged.

## 6. MUC Broadcast Fidelity (`handlers/muc.rs`, `handlers/message.rs`)
- `broadcast_groupchat` accepts the full incoming `&XmlElement` (instead of only `body: &str`), preserves `id` and all child elements (including bodyless OMEMO `<encrypted/>`, `<store/>`, etc.), strips any client-forged `from`/`to`, and writes server-generated `type="groupchat"`, `from="room@muc/nick"`, and `to` (room JID for stored history, recipient JID for each occupant delivery).

## 7. SCRAM `y` Flag Policy (`sasl.rs`, `session.rs`, `ws.rs`)
- Add `plus_advertised: bool` parameter (or `start_with_policy`) to `ScramServer::start`:
  - When `mechanism == Mechanism::ScramSha256` and `gs2_cbind_flag == Gs2CbindFlag::SupportedButNotUsed` (`y`) and `plus_advertised == true`: reject with `ScramError::AuthenticationFailed` per RFC 5802 §6 (downgrade protection).
  - When `plus_advertised == false` (e.g. WebSocket or TLS stream without channel binding advertised): allow `y`.

## 8. Secret-Safe TOML Syntax Errors (`config.rs`)
- `ConfigError::Parse` stores a sanitized error message instead of formatting `toml::de::Error`'s raw source line snippet (which prints the entire offending TOML line verbatim, exposing secrets on that line).
- Include only the line/column location and a strict allowlisted error category (never the raw line text, user values, or unknown field names), across Display, Debug, stdout, stderr, and logs.

## Round 2 Hardening (Audit Fixes 1–4)

1. **Panic-Safe XEP-0082 Parsing, String-Slice Audit & Stanza Panic Guard (`handlers/mam.rs`, `session.rs`, `config.rs`)**:
   - `parse_xep0082_or_epoch_ms` rejects non-ASCII input upfront, requires strictly ASCII digits for every numeric field (rejecting `+1`), and validates calendar days per month (including leap years).
   - Audited all `&str` slices across `crates/stanzad/src/`; additionally hardened `config.rs::sanitize_toml_parse_error` with `floor_char_boundary`.
   - Wrapped `dispatch_stanza` in a zero-`unsafe` `CatchUnwind` future inside `run_bound_transport` (`session.rs`, covering both TCP TLS and WebSocket). On panic, logs an error, marks `clean_close = true`, and exits cleanly so the session unregisters from the router, persists all unacked/pending/unsent SM messages to offline DB, and broadcasts `unavailable`.
2. **Allowlisted TOML Error Sanitization (`config.rs`, `config_edit.rs`)**:
   - `classify_toml_error_reason` maps raw `toml`/`serde` errors to static categories (`invalid value type (expected ...)`, `unknown configuration field; expected ...`, `missing required configuration field`, `duplicate configuration key`, `malformed TOML syntax`), never echoing integer/string values or unknown field names.
3. **Unified Storage Rules Across Offline, MAM & MUC History (`handlers/sm.rs`, `handlers/message.rs`, `handlers/muc.rs`)**:
   - Single `classify_message_storage(&XmlElement, muc_domain)` returns `{ offline, mam_archive, muc_history }`:
     - `no-store` / chat-state-only: delivered live, excluded from offline, MAM, and MUC history.
     - `no-permanent-store`: excluded from MAM and MUC history, still stored offline.
     - XEP-0184 receipts / XEP-0333 markers (without body/encryption): stored offline (no push) and archived in MAM, excluded from MUC history.
4. **MUC `<subject>` Permission & Anti-Spoofing (`handlers/muc.rs`, `handlers/message.rs`)**:
   - Subject-only messages (no `<body>` / no encrypted payload) require `Owner` or `Admin` affiliation; other members receive a `<message type="error"><error type="auth"><forbidden .../></error></message>` reply and no broadcast/history write.
   - `sanitize_groupchat_stanza` strips client-spoofed `<stanza-id by='room'/>`, `<delay from='room...'/>`, and `muc#user` children while preserving all other children (`<origin-id/>`, OMEMO, etc.).
