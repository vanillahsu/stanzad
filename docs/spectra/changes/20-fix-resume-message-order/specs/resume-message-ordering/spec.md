# Specification: Resume Message Ordering

## ADDED Requirements

### Requirement: Monotonic Receive Sequence Across Live, Hibernated, and Offline Paths
Every inbound `<message>` handled by the server MUST be assigned a single strictly increasing `receive_seq: i64` value (`max(current_utc_epoch_micros, previous + 1)`) upon receipt. The same `(received_at_ms, receive_seq)` pair MUST be propagated to both initial and re-check `send_message_or_pending` calls, to `enqueue_offline_with_seq`, and preserved whenever buffered SM or unsent frames are persisted to offline storage.

#### Scenario: Same-millisecond offline then pending preserves receipt order
- **GIVEN** an offline DB row `m-189` and a hibernated `pending` entry `m-190` sharing the exact same `created_at_ms` where `m-189.receive_seq < m-190.receive_seq`
- **WHEN** `merge_offline_and_pending` merges them on `<resume>`
- **THEN** `m-189` MUST appear before `m-190`.

#### Scenario: Same-millisecond pending then offline preserves receipt order
- **GIVEN** a hibernated `pending` entry `m-133` and an offline DB row `m-135` sharing the exact same `created_at_ms` where `m-133.receive_seq < m-135.receive_seq`
- **WHEN** `merge_offline_and_pending` merges them on `<resume>`
- **THEN** `m-133` MUST appear before `m-135`.

#### Scenario: Interleaved same-millisecond offline and pending entries preserve receipt order
- **GIVEN** interleaved offline and pending entries sharing the exact same `created_at_ms` with strictly increasing `receive_seq`
- **WHEN** `merge_offline_and_pending` merges them
- **THEN** the output MUST match the exact `receive_seq` order with no inversions.

### Requirement: Sequence-Based Offline Persistence, Migration, and Paging
`offline_messages` MUST persist `receive_seq` via a new additive migration (`4_offline_receive_seq.sql`) without modifying migrations 1–3 and without non-deterministic SQL functions. Existing rows MUST be backfilled deterministically with `created_at_ms * 1000 + id`. Offline paging (`list_offline_page_ordered`), `split_pending_at_page`, and lazy writer paging MUST split and merge by `receive_seq` rather than `created_at_ms`.

#### Scenario: Same-millisecond messages across offline page boundary
- **GIVEN** multiple offline messages and hibernated `pending` entries sharing the exact same `created_at_ms` spanning an offline page boundary
- **WHEN** a client resumes and receives all pages plus held `pending` entries
- **THEN** every message MUST be delivered in strictly increasing `receive_seq` order with no loss, duplication, or inversion.

#### Scenario: Upgrade from legacy schema preserves ordering and restart floor
- **GIVEN** a SQLite/Hiqlite database populated under migrations 1–3 containing existing `offline_messages`
- **WHEN** the server starts with migration 4 applied and receives new messages (even after system clock step-back or restart)
- **THEN** legacy rows MUST have `receive_seq = created_at_ms * 1000 + id`, new messages MUST receive `receive_seq` strictly greater than all existing rows, and XEP-0203 `<delay>` timestamps MUST continue using `created_at_ms`.

#### Scenario: Earlier-sequence offline messages inserted mid-pagination are never skipped
- **GIVEN** a client (SM TCP, SM WebSocket, or non-SM) is mid-way through paged offline catch-up
- **WHEN** offline messages with a smaller `receive_seq` (e.g. from another expiring hibernated session) are persisted to `offline_messages` before catch-up completes
- **THEN** the current session MUST deliver all newly persisted messages in a subsequent snapshot round with zero loss and zero duplication, preserving `receive_seq` order within each round, and transient read errors between rounds MUST retry without skipping or duplicating any round.
