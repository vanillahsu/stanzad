## Purpose

Wire XEP-0198 Stream Management end-to-end across both `session.rs` and `ws.rs` with concurrent ack reading, live-session takeover, hibernation delivery, strict wire ordering, durable offline fallback on all controlled exit/eviction/expiry/shutdown paths, memory bounds, and full WebSocket parity.

## ADDED Requirements

### Requirement: Concurrent ack reading during bulk delivery
The server SHALL keep reading client `<a h="..."/>` acknowledgments while delivering bulk batches (offline catch-up, MAM, MUC history) exceeding `sm_max_unacked` (`1024`) so the session never deadlocks.

#### Scenario: 3000 offline messages delivered with active acknowledgments
- **WHEN** 3000 offline messages are queued for an SM-enabled client that continuously reads and sends `<a h="..."/>`
- **THEN** all 3000 messages are delivered in order and deleted only after acknowledgment without deadlocking

### Requirement: Live-session takeover on resume
When an authenticated client sends `<resume>` while the previous TCP or WebSocket connection for that `previd` is still alive, the server SHALL take over the live session, transfer its unacknowledged and unsent state, close the old socket without broadcasting `unavailable`, and send `<resumed/>`.

#### Scenario: Resume takes over an active old connection
- **WHEN** a client opens a second connection and sends `<resume>` without closing its first connection
- **THEN** the first connection is closed without emitting `unavailable`, the second receives `<resumed/>`, and messaging continues uninterrupted

### Requirement: Hibernated session delivery and presence buffering
While an SM session is hibernating, the server SHALL keep accepting routed messages into the session's unacknowledged queue (falling back to offline storage if limits are exceeded) and coalesce contact presence updates to deliver upon resumption without requiring a new initial `<presence/>`.

#### Scenario: Messages and presence buffered during hibernation
- **WHEN** a contact sends a message and updates presence while an SM session is hibernating and the client subsequently resumes
- **THEN** the resumed client receives both the buffered message and the updated presence without resending initial presence

### Requirement: Strict wire ordering and 32-bit wrap-around counting
Outbound counting SHALL begin strictly with the first stanza written after `<enabled/>`, unacknowledged queue order SHALL match actual wire order, and `<resumed/>` SHALL be written before replaying unacknowledged stanzas and before any newly queued live stanzas. Modular `2^32` arithmetic SHALL handle wrap-around across `u32::MAX` to `0`.

#### Scenario: Wrap-around from near u32::MAX across zero
- **WHEN** an SM session sends stanzas with `outbound_h` crossing from `u32::MAX` to `0`
- **THEN** client `<a h="..."/>` acknowledgments and `<resume>` replays match exact sequence numbers without loss or spurious errors

### Requirement: Handled count too high stream error
If a client submits an `h` value exceeding the server's sent count on either `<a/>` or `<resume/>`, the server SHALL reject it with `undefined-condition` and `handled-count-too-high` (XEP-0198), closing the stream without marking unacknowledged messages as confirmed.

#### Scenario: Out-of-range h on ack and resume rejected
- **WHEN** a client sends `<a h="999"/>` or `<resume h="999" previd="..."/>` when only 2 stanzas were sent
- **THEN** the server responds with `undefined-condition` and `handled-count-too-high` and preserves the unacknowledged messages

### Requirement: Universal durable fallback with eligibility filtering and original metadata
Every controlled removal path (TTL expiry, global `4096` / `256 MiB` / per-account `8` eviction, failed resume followed by same full-JID bind, non-resumable SM disconnect, slow-consumer eviction, and graceful `SIGTERM` shutdown) SHALL persist unacknowledged and unsent eligible `<message>` stanzas to `offline_messages` preserving the original sender and received timestamp. Crash or power loss remains explicitly outside this guarantee. MAM results, Carbons, MUC groupchat/history, PEP events, `type="error"`, and `type="headline"` SHALL be excluded.

#### Scenario: Non-eligible stanzas excluded during fallback
- **WHEN** unacknowledged entries containing chat messages, MAM results, Carbons, MUC groupchat, PEP events, `error`, and `headline` are persisted on fallback
- **THEN** only eligible 1-on-1 chat/normal messages are written to `offline_messages` with their original sender and timestamp

#### Scenario: Graceful shutdown persists online and hibernated SM state
- **WHEN** `SIGTERM` triggers shutdown while online and hibernated SM sessions hold unacknowledged messages
- **THEN** those eligible messages are written to `offline_messages` before `HiqliteStore` closes

### Requirement: Global memory limits and full WebSocket parity
The SM registry SHALL enforce per-connection (`1024` / `16 MiB`), per-account (`8` hibernated), and global (`4096` sessions / `256 MiB`) limits, evicting and persisting the oldest hibernated sessions when exceeded. `ws.rs` SHALL support SM hibernation, resumption, live takeover, expiry fallback, and `unavailable` presence broadcast on disconnect identically to `session.rs`.

#### Scenario: WebSocket SM resume, takeover, and expiry fallback
- **WHEN** a WebSocket client enables SM, resumes over a new socket taking over a live old socket, or allows the session to expire
- **THEN** takeover succeeds cleanly and expiry persists eligible unacknowledged messages and broadcasts `unavailable`

### Requirement: Ack progress resets timeout and pipelined enable counts accurately
When client `<a h="..."/>` acknowledgments advance `last_acked_h`, the server SHALL reset the ack timeout deadline and wake the writer loop immediately. Inbound stanza counting SHALL begin immediately upon receiving `<enable/>` (while outbound counting begins after `<enabled/>` is flushed), and a duplicate `<enable/>` SHALL fail with `unexpected-request` without overwriting the active SM session.

#### Scenario: Idle acked and busy acking clients stay connected
- **WHEN** a client acknowledges every `<r/>` before `ack_timeout` or continuously acks one stanza behind during live traffic
- **THEN** the session remains connected past `ack_timeout`

#### Scenario: Pipelined stanzas after enable are counted immediately
- **WHEN** a client pipelines three stanzas immediately after `<enable/>` followed by `<r/>`
- **THEN** the server responds with `<a h="3"/>` consistently

### Requirement: Resume offline deduplication, complete byte accounting, and eviction safety
On successful `<resume>` (hibernated or live takeover) with prior initial presence, the server SHALL load remaining offline rows skipping any `offline_id` already in `replay`/`pending` and deliver them strictly after replay (deleting only on `<a/>`). Single-session and global byte accounting SHALL include `unacked`, `sm_out`, and `post_replay` queues, closing and persisting sessions that exceed limits. Takeover rejections (`handled-count-too-high`) SHALL unregister the session and broadcast `unavailable` when no other resource remains. Eviction batches SHALL track `pending_persists()`, never drop events when the dispatch channel closes, and retry transient offline batch writes up to 3 times.

#### Scenario: Non-acking client closed and slow socket leaves zero stuck DB rows
- **WHEN** a non-acking client exceeds byte caps OR a slow socket stops reading and later resumes
- **THEN** the non-acking session is closed and persisted within the global cap, and the resumed slow socket delivers all messages with `0` lost and `0` stuck in DB while online

### Requirement: Batched offline backlog, leak-free byte accounting, and cross-transport resume
DB offline catch-up in SM mode SHALL drain through a separate backlog queue as `<a/>` frees space without counting against `sm_out_bytes` or closing the connection for backlog size. All exit paths including `handled-count-too-high` takeover rejections SHALL release active byte accounting via `ActiveBytesGuard`. Partial acks with remaining unacked stanzas SHALL clear `ack_wait_since` and schedule an independent `next_r_deadline` not reset by nonza writes. `merge_offline_and_pending` SHALL preserve receipt order with `pending` ranked before `offline` on same-millisecond ties. Shared `try_resume_prebind` and `run_bound_transport` helpers SHALL enable bidirectional TCP and WebSocket resume and live takeover.

#### Scenario: Large offline backlog, bad-h takeover, and TCP-to-WS/WS-to-TCP resume
- **WHEN** a client logs in with SM over a 700x60KB offline backlog, OR suffers repeated `handled-count-too-high` takeovers, OR resumes/takes over across TCP and WebSocket
- **THEN** all 700 backlog messages drain with DB empty, `total_bytes()` returns to `0` after bad-h takeovers, and cross-transport resume and live takeover both succeed cleanly

### Requirement: Cursor-paged offline backlog, deferred live ordering, and pipelined enable gating
The store SHALL expose `list_offline_page(recipient, after_id, max_count, max_bytes)` to stream offline backlog in bounded cursor pages without loading unbounded rows into memory. `backlog_bytes` and `deferred_live_bytes` SHALL be accounted against `max_global_bytes`. Backlog and deferred live queues SHALL remain gated until `<enabled/>` is written, live frames arriving during space-wait SHALL drain strictly after `backlog_queue`, and partial acks during space-wait SHALL re-send `<r/>` and restart `ack_wait_since`. Offline entries SHALL preserve original `sender_jid` and `created_at_ms` with idempotent `<delay>` injection across resumptions and takeovers.

#### Scenario: Pipelined enable+presence, live-during-backlog, partial-ack zombie, and 42MB bounded memory
- **WHEN** a client pipelines `<enable/><presence/>`, receives live messages during offline catch-up, sends a partial ack then goes silent while window is full, or 20 non-reading clients connect against a 42MB offline backlog with `max_global_bytes=8MB`
- **THEN** zero messages precede `<enabled/>`, zero order breaks occur between offline and live messages, the zombie connection closes promptly after `ack_timeout`, and accounted bytes and RSS stay bounded

### Requirement: WebSocket RFC 6455 control/fragmentation framing, standalone XML frames, and hibernation transition wait
WebSocket connections SHALL respond to Ping frames with Pong (`0x0A`), ignore Pong frames without replying, reassemble fragmented text frames (bounded by `MAX_STANZA_BYTES`) with interleaved control frames allowed, and emit every outbound frame as independently well-formed XML carrying its required namespace (`jabber:client`, `urn:xmpp:sm:3`, `urn:ietf:params:xml:ns:xmpp-framing`, or `xmlns:stream` without trailing `</stream:stream>`). `Router` SHALL coordinate `begin_hibernating`/`finish_hibernating`/`wait_hibernating` so `<resume>` arriving immediately after an old socket drops waits for hibernation to finish instead of falsely returning `item-not-found`.

#### Scenario: WebSocket ping/fragment/errors, immediate resume, and WS stress tests
- **WHEN** a WebSocket client sends Ping, Pong, fragmented text frames, or triggers SM/XML errors, OR resumes `0..50ms` after the old socket drops, OR runs 60-seed WS storm tests
- **THEN** Ping receives `0x0A`, fragmented IQ returns a valid result, every WS frame is independently well-formed XML with expected namespaces, immediate resumes return `0` refusals, and `total_bytes() == 0 && active_sessions() == 0` once all connections (including sender) close

### Requirement: Multi-page backlog takeover ordering and bounded SQL paging
When resuming or taking over a session while more offline pages remain in the store, the server SHALL hold live `pending` entries newer than the current page's last timestamp (plus `unsent_frames` and `pending_presence`) until cursor paging reaches them or reaches EOF, accounting held bytes and draining them on disconnect or re-takeover. `HiqliteStore::list_offline_page` SHALL enforce the UTF-8 byte cap in SQL (using byte length rather than character length) while always returning at least one matching row.

#### Scenario: Takeover during multi-page backlog with live messages
- **WHEN** a user has multiple pages of offline messages plus newer live messages and a new TCP or WebSocket connection takes over (including double takeover and mid-hold disconnect)
- **THEN** all messages are delivered in monotonic order with zero loss and the offline DB drains to empty after acknowledgment

#### Scenario: Hiqlite paging enforces UTF-8 byte cap in SQL
- **WHEN** `list_offline_page` queries multi-byte UTF-8 (CJK) offline messages or large 60 KB batches with a byte cap
- **THEN** only the bounded ID range is fetched for payload reads, UTF-8 byte lengths are enforced accurately, and at least one row is returned when rows exist

### Requirement: Offline read failures preserve cursor and retry with backoff
When `list_offline_page` fails during `<resume>` or lazy background paging, the server MUST log the error, preserve the cursor, retry with capped exponential backoff while continuing to process `<a/>`, `<r/>`, Ping/Pong, and close signals, and hold live messages in `deferred_live_queue` until backlog paging recovers so order is preserved.

#### Scenario: Transient offline read error during resume paging
- **WHEN** the store returns a transient error on the first `list_offline_page` call and succeeds on retry
- **THEN** the cursor is not dropped, paging retries after backoff, and all offline messages are eventually delivered in order

### Requirement: WebSocket transport errors hibernate while protocol errors do not
`ws::read_ws_frame` SHALL distinguish transport I/O errors (including mid-frame `UnexpectedEof`, RST, and truncated extended headers or payloads) from protocol/framing errors (invalid length, invalid control frame, non-UTF-8, unsupported opcode, size violations, malformed XML). Transport errors MUST NOT emit `<stream:error/>` and MUST hibernate SM sessions when bound, while protocol errors MUST emit `<stream:error/>` and terminate without hibernating.

#### Scenario: Abrupt WebSocket disconnect mid-frame or via RST
- **WHEN** a bound WebSocket SM session encounters a TCP RST, mid-header EOF, or mid-payload EOF
- **THEN** the server hibernates the session without emitting `not-well-formed` and a subsequent `<resume/>` replays unacknowledged stanzas

#### Scenario: Malformed XML frame over WebSocket
- **WHEN** a bound WebSocket SM session sends malformed XML
- **THEN** the server emits `not-well-formed` and closes the session without hibernating so `<resume/>` fails

### Requirement: Race-free async queue draining on session exit and bind-reply failure
`drain_writer_queues` SHALL close `sm_out_rx` and `rx` and drain them asynchronously via `recv().await` until `None` without holding locks across `.await`. Bind-reply build or write failures in both TCP and WebSocket paths SHALL invoke the shared `abort_failed_bind` helper, which acquires `PersistGuard::for_account` before `unregister`, drains `rx` via `recv().await` to persist eligible messages, and broadcasts `unavailable` if the failed handle inherited presence from a replaced live session and no other session remains for that full JID.

#### Scenario: Cancel-safe WebSocket test reader reassembles split frames across timeout
- **WHEN** a test client read times out in the middle of an RFC 6455 frame
- **THEN** partial bytes remain buffered and the subsequent read completes and returns the intact frame
