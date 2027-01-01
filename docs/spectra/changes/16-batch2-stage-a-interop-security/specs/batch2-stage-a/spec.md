# Batch 2 Stage A Specification

## ADDED Requirements

### Requirement: Cargo-deny enforces target-scoped licenses and narrowly scoped advisory ignore
`deny.toml` SHALL configure `[graph] targets` for Linux, FreeBSD, and macOS (`x86_64` and `aarch64`), SHALL NOT add `CDLA-Permissive-2.0` to `[licenses] allow`, and SHALL ignore only `RUSTSEC-2026-0543` with a documented reason and review trigger.

#### Scenario: cargo deny check succeeds
- **WHEN** `cargo deny check` runs in the workspace
- **THEN** advisories, licenses, bans, and sources all pass

### Requirement: Shared offline storage and push notification filtering
All offline storage paths (direct enqueue, SM hibernation persistence, `persist_unsent_frames`, `abort_failed_bind`) and hibernated push wake-up SHALL apply the same classification:
- Chat-state-only messages and messages carrying XEP-0334 `<no-store/>` MUST NOT be stored offline and MUST NOT trigger push.
- XEP-0184 delivery receipts and XEP-0333 chat markers without `<body>` or encrypted payload MUST be stored offline and MUST NOT trigger push.
- Messages with `<body>` or encrypted payload (including bodyless OMEMO) MUST be stored offline and trigger push, even when accompanied by a chat state element.

#### Scenario: Chat-state-only and no-store messages are neither stored nor pushed
- **WHEN** a sender sends a `<composing/>`-only or `<no-store/>` message to an offline or hibernated recipient
- **THEN** no offline row is stored and no push wake-up is enqueued

#### Scenario: Delivery receipts and chat markers are stored without push
- **WHEN** a sender sends a `<received xmlns="urn:xmpp:receipts"/>` or `<displayed xmlns="urn:xmpp:chat-markers:0"/>` message to an offline recipient
- **THEN** the message is stored offline and no push wake-up is enqueued

#### Scenario: Bodyless OMEMO message is stored and pushed
- **WHEN** a sender sends a bodyless OMEMO `<encrypted/>` message (with or without chat state) to an offline or hibernated recipient
- **THEN** the message is stored offline (or queued while hibernated) and triggers a push wake-up

### Requirement: MAM XEP-0082 timestamps, unified cursors, and inner namespace
MAM queries SHALL accept XEP-0082 UTC/offset timestamps for `start` and `end`, SHALL emit XEP-0082 UTC timestamps in `<delay stamp>`, SHALL ensure inner forwarded `<message>` elements declare `xmlns="jabber:client"`, and SHALL use `<result id>` consistently as RSM `first`/`last`/`after`/`before` cursors, returning `item-not-found` for unknown cursors.

#### Scenario: Paginating with result id and XEP-0082 range
- **WHEN** a client queries MAM with XEP-0082 `start`/`end` and paginates using any returned `<result id>` in `<after>` or `<before>`
- **THEN** results include XEP-0082 `<delay stamp>`, inner `<message xmlns="jabber:client">`, and matching pages; an unknown cursor returns `item-not-found`

### Requirement: Carbons inner forwarded message declares jabber:client
Carbons `<sent>` and `<received>` envelopes SHALL ensure the inner forwarded `<message>` declares `xmlns="jabber:client"`.

#### Scenario: Carbon wrapper adds jabber:client namespace
- **WHEN** a chat message without an explicit `xmlns` is wrapped as a carbon
- **THEN** the inner `<message>` includes `xmlns="jabber:client"`

### Requirement: Full-JID IQ forwarding including result and error
`<iq>` stanzas (`get`, `set`, `result`, `error`) addressed to another user's full JID SHALL be forwarded with `from` overwritten to the sender's full JID and `id` and all child elements preserved (including delivery to hibernated SM resources). When the target resource is offline, `get`/`set` SHALL return `service-unavailable` and `result`/`error` SHALL be silently dropped.

#### Scenario: Full-JID IQ get and result round-trip
- **WHEN** Alice sends an `<iq type="get">` to Bob's full JID and Bob replies with `<iq type="result">` to Alice's full JID
- **THEN** both stanzas are forwarded with server-set `from` and intact `id` and children

#### Scenario: Full-JID IQ to offline resource
- **WHEN** Alice sends `<iq type="get">` or `<iq type="result">` to an offline full JID
- **THEN** `get` receives `service-unavailable` and `result` is silently dropped

### Requirement: MUC groupchat preserves id and all child elements
MUC `broadcast_groupchat` SHALL preserve `id` and all child elements (including bodyless OMEMO) in both live broadcast and persisted history replay, while server-generating `from` and `to` and stripping client-forged `from`.

#### Scenario: Bodyless OMEMO MUC message and history replay
- **WHEN** a room occupant sends a bodyless OMEMO groupchat message with an `id` and a forged `from`
- **THEN** live broadcast and subsequent history replay preserve `id` and `<encrypted/>` and carry the server-generated room/nick `from`

### Requirement: SCRAM rejects y flag when PLUS was advertised
`ScramServer` SHALL reject GS2 `y` (`SupportedButNotUsed`) when `SCRAM-SHA-256-PLUS` was advertised on the connection, and SHALL allow `y` when PLUS was not advertised (such as WebSocket).

#### Scenario: SCRAM y flag rejected when PLUS advertised and allowed otherwise
- **WHEN** a client sends GS2 `y` on a TLS connection that advertised `SCRAM-SHA-256-PLUS` vs a WebSocket connection that did not
- **THEN** authentication fails on the PLUS-advertising connection and succeeds on the non-PLUS connection

### Requirement: TOML parse errors redact secrets
`ConfigError::Parse` SHALL report line/column and reason without printing the raw TOML source line, ensuring secrets never leak to stdout, stderr, or logs.

#### Scenario: Syntax error on line containing secret
- **WHEN** a config file has a TOML syntax error on a line containing a secret value
- **THEN** the formatted error message contains no substring of that secret

### Requirement: Panic-safe timestamp parsing and stanza panic cleanup
`parse_xep0082_or_epoch_ms` SHALL reject non-ASCII input, non-digit numeric fields (such as `+1`), and invalid calendar dates (such as Feb 29 in non-leap years or Feb 31) with `bad-request` without panicking. `run_bound_transport` SHALL catch panics inside `dispatch_stanza` so the session still unregisters from the router, persists unacknowledged SM messages to offline storage, and broadcasts `unavailable`.

#### Scenario: Non-ASCII MAM timestamp and stanza handler panic recovery
- **WHEN** a client sends a non-ASCII MAM timestamp or triggers a panic during stanza dispatch
- **THEN** invalid timestamps return `bad-request` without panicking, and a caught dispatch panic cleans up the session, broadcasts `unavailable`, and persists unacknowledged messages

### Requirement: TOML type and unknown-field errors redact user values
`ConfigError::Parse` and `apply_dotted_set` SHALL emit only line/column and allowlisted static error categories, never echoing user-supplied values or unknown field names across Display, Debug, stdout, or stderr.

#### Scenario: Type mismatch or secret used as unknown field name
- **WHEN** a config contains a secret in a wrong type or as an unknown field name
- **THEN** Display, Debug, `apply_dotted_set`, and `stanzad check` output contain no substring of the secret

### Requirement: Unified storage hints across offline, MAM, and MUC history
`classify_message_storage` SHALL enforce consistent rules across offline storage, MAM archiving, and MUC history: `no-store` and chat-state-only are excluded from all storage; `no-permanent-store` is excluded from MAM and MUC history while remaining eligible for offline storage; delivery receipts and chat markers are archived in MAM and stored offline without push, but excluded from MUC history.

#### Scenario: Storage hints enforced on MAM and MUC history
- **WHEN** `no-store`, `no-permanent-store`, chat-state-only, receipt, and marker messages are sent
- **THEN** live delivery succeeds while offline, MAM, and MUC history each retain only the permitted subset

### Requirement: MUC subject permission and spoofed child stripping
MUC subject-only messages SHALL require `Owner` or `Admin` affiliation (returning `forbidden` otherwise). Before broadcasting or persisting MUC messages, the server SHALL strip client-spoofed `<stanza-id by="room"/>`, `<delay from="room..."/>`, and `muc#user` children while preserving all other children.

#### Scenario: Member subject change rejected and spoofed children stripped
- **WHEN** a regular member attempts a subject-only change or sends spoofed room `stanza-id`, `delay`, and `muc#user` children
- **THEN** the subject change returns `forbidden` with no broadcast, and spoofed children are stripped while legitimate children remain intact
