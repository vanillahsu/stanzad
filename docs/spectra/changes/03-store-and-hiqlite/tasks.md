## 1. Store Trait 與 MemoryStore

- [x] 1.1 定義 `crates/stanzad/src/store/mod.rs` 的 `Store` trait、資料型別與共用契約測試函式，並實作 `crates/stanzad/src/store/memory.rs`，落實 **Store Trait Boundary with MemoryStore First** 與 **Unified Store trait and MemoryStore**；驗證：`cargo test --locked` 通過 `MemoryStore` 契約測試。
- [x] 1.2 [after: 1.1] 在 `store/memory.rs` 驗證離線訊息 FIFO 原子取出語意，落實 **Atomic offline message drain**；驗證：雙次呼叫 `drain_offline` 的測試確認首次依序回傳、第二次為空。

## 2. HiqliteStore 與決定性 Migration

- [x] 2.1 [after: 1.1] 建立 `migrations/1_init.sql`（`accounts`、`roster_items`、`offline_messages`，無 SQL 時間函式），並以 `hiqlite`（`default-features = false`，不含 `cache`/`dlock`/`s3`/`backup`）與 `rust-embed`（`include-exclude` + `#[include = "[0-9]*.sql"]`）實作 `crates/stanzad/src/store/hiqlite.rs`，落實 **Minimal Hiqlite Features and Deterministic SQL Migrations**、**Atomic Offline Message Drain via RETURNING** 與 **Minimal hiqlite backend with deterministic migrations**；驗證：暫存目錄單節點 `HiqliteStore` 通過共用契約測試，且確認不含 `._*`/`.DS_Store`。

## 3. 帳號管理 CLI

- [x] 3.1 [after: 2.1] 在 `crates/stanzad/src/cli.rs` 新增 `user add <jid>` 與 `user passwd <jid>`（支援 stdin 與終端 `EchoOff` 還原、只存 SCRAM 憑證），落實 **User Provisioning CLI Subcommands** 與 **User management CLI subcommands**；驗證：整合測試驗證新增帳號、重複新增失敗、更新密碼後僅新密碼通過 SCRAM 驗證。
