# persistent-store Specification

## Purpose

Abstract persistent storage for XMPP accounts, rosters, and offline messages behind a unified async `Store` trait with both an in-memory test implementation and an embedded `hiqlite` Raft SQLite backend, plus CLI user management subcommands.

## Requirements

### Requirement: Unified Store trait and MemoryStore
The system SHALL define a `Store` trait covering account creation, credential lookup, password update, roster item upsert/list/delete, and offline message enqueue/drain. An in-memory `MemoryStore` SHALL implement this trait for fast isolated tests.

#### Scenario: Shared contract passes on MemoryStore
- **WHEN** the store contract test suite runs against `MemoryStore`
- **THEN** account CRUD, duplicate rejection, roster operations, and FIFO offline message draining all pass

---
### Requirement: Minimal hiqlite backend with deterministic migrations
The `HiqliteStore` implementation SHALL configure `hiqlite` with `default-features = false` (excluding `cache`, `dlock`, `s3`, and `backup`), embed migrations using `rust-embed` with `include-exclude` and `#[include = "[0-9]*.sql"]`, and accept all timestamps as explicit parameters from Rust rather than SQL non-deterministic functions.

#### Scenario: Non-SQL files ignored by embedded migrations
- **WHEN** migration files are collected for embedding alongside unrelated files such as `.DS_Store` or `._1_init.sql`
- **THEN** only `[0-9]*.sql` files are included in the migration list

#### Scenario: Shared contract passes on HiqliteStore
- **WHEN** the store contract test suite runs against a single-node `HiqliteStore` in a temporary directory
- **THEN** accounts, roster items, and offline messages persist cleanly and match `MemoryStore` behavior

---
### Requirement: Atomic offline message drain
Draining offline messages for a recipient SHALL return queued messages in FIFO order and remove them atomically so each queued message is delivered once.

#### Scenario: Drain empties recipient queue
- **WHEN** two messages are enqueued for `bob@example.com` and `drain_offline` is called twice
- **THEN** the first call returns both messages in enqueue order and the second call returns an empty list

---
### Requirement: User management CLI subcommands
The CLI SHALL expose `user add <jid>` and `user passwd <jid>`, deriving `SCRAM-SHA-256` credentials locally without storing plaintext passwords and rejecting duplicate account creation.

#### Scenario: Add and rotate user password via CLI
- **WHEN** an operator runs `stanzad user add alice@example.com` followed by `stanzad user passwd alice@example.com`
- **THEN** the stored record contains only SCRAM verifier material (salt, iterations, stored key, server key) and the updated credentials verify against the new password
