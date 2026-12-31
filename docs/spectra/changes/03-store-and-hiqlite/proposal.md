## Why

`stanzad` 的差異化在於內嵌 `hiqlite` 提供「單一執行檔、3 節點內建 HA、免外部 DB」的帳號、Roster 與離線訊息持久化；同時為了讓核心狀態機與整合測試保持高速且完全隔離資料庫實作，必須先定義 `Store` async trait 與 `MemoryStore`，再接入 `HiqliteStore` 並遵循 `rradius` 驗證過的 `hiqlite` 避坑設定（關閉 `cache`/`dlock`、避免不必要的 `s3`/`enc_keys` 依賴、`rust-embed` 過濾雜檔、時間戳由 Rust 傳入）。

## What Changes

- 定義 `store::Store` async trait（帳號查詢／建立／改密、Roster CRUD、離線訊息寫入與原子取出刪除）。
- 實作 `MemoryStore` 供單元與 C2S 端到端整合測試快速執行。
- 新增 `migrations/1_init.sql`（`accounts`、`roster_items`、`offline_messages`），所有時間戳欄位由 Rust 呼叫端傳入（禁止 `CURRENT_TIMESTAMP`）。
- 實作 `HiqliteStore`（`hiqlite` 設 `default-features = false`，僅開 Phase 1 所需 `sqlite`、`auto-heal`、`aws_lc_rs`、`toml`，**不開 `cache` 與 `dlock`**；`rust-embed` 啟用 `include-exclude` 與 `#[include = "[0-9]*.sql"]` 防 macOS `._*` / `.DS_Store`）。
- 在 `cli.rs` 新增 `user add <jid>` 與 `user passwd <jid>` 子命令（密碼輸入支援 `EchoOff` 終端復原與 SCRAM-SHA-256 衍生憑證寫入）。

## Capabilities

### New Capabilities

- `persistent-store`: Storage trait abstraction for accounts, roster items, and offline messages, backed by an in-memory test store and an embedded `hiqlite` Raft SQLite store with deterministic migrations and user management CLI subcommands.

### Modified Capabilities

None.

## Impact

- 依賴：`01-bootstrap-workspace`、`02-xml-jid-and-sasl`。
- 新增檔案：`migrations/1_init.sql`、`crates/stanzad/src/store/mod.rs`、`crates/stanzad/src/store/memory.rs`、`crates/stanzad/src/store/hiqlite.rs`。
- 修改檔案：`crates/stanzad/src/cli.rs`（新增 `user add` / `user passwd`）。
- 新增依賴：`hiqlite`（`default-features = false`）、`rust-embed`（`include-exclude`）。
