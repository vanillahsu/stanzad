# persistent-store Specification Delta

## MODIFIED Requirements

### Requirement: Minimal hiqlite backend with deterministic migrations
The `HiqliteStore` implementation SHALL configure `hiqlite` with `default-features = false` (excluding `cache`, `dlock`, and `s3`, while enabling `backup` for single-node local SQLite backup and restore with hiqlite's built-in cron and local auto-cleanup disabled), embed migrations using `rust-embed` with `include-exclude` and `#[include = "[0-9]*.sql"]`, and accept all timestamps as explicit parameters from Rust rather than SQL non-deterministic functions.

#### Scenario: Non-SQL files ignored by embedded migrations
- **WHEN** migration files are collected for embedding alongside unrelated files such as `.DS_Store` or `._1_init.sql`
- **THEN** only `[0-9]*.sql` files are included in the migration list

#### Scenario: Shared contract passes on HiqliteStore
- **WHEN** the store contract test suite runs against a single-node `HiqliteStore` in a temporary directory
- **THEN** accounts, roster items, and offline messages persist cleanly and match `MemoryStore` behavior
