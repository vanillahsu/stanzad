## Context

XMPP 帳號、好友名冊（Roster）、未來 MUC 與 MAM 皆屬關聯查詢與範圍分頁資料模型，採用內嵌 `hiqlite`（`openraft` + SQLite）可同時提供本機零跳點讀取與 3 節點強一致 HA。參考 `rradius` 經驗，Phase 1 不需要 `s3` / `backup`（避免拉進 `enc_keys` 必填），也不開 `cache` / `dlock`。

## Goals / Non-Goals

**Goals:**

- 以 `Store` trait 徹底隔離資料庫實作，讓 `session`、`handlers` 與整合測試可直接跑在 `MemoryStore`。
- 建立決定性 `migrations/1_init.sql`，搭配 `rust-embed` `include-exclude` 防雜檔 panic。
- 提供 `HiqliteStore` 與 `stanzad user add` / `user passwd` 管理命令。

**Non-Goals:**

- 不將 Active Sessions、Presence 或 XEP-0198 重傳緩衝寫入 `hiqlite`（一律留本機記憶體）。
- 不開啟 `hiqlite` 的 `cache` 與 `dlock` features。
- Phase 1 不開啟 `hiqlite` 的 `s3` / `backup` features（待 `06-cluster-rpc-media-and-ws` 或後續 DR 需求再開啟）。
- 不實作 MAM 歷史歸檔表（屬於 `05-mobile-resilience-and-mam`）。

## Decisions

### Store Trait Boundary with MemoryStore First

在 `store/mod.rs` 定義 `Store` trait（使用 `BareJid` 與 SCRAM credential 結構），並先實作 `MemoryStore`（以 `parking_lot::RwLock` 保護，鎖不跨 `.await`）。所有上層 handler 僅依賴 `Arc<dyn Store>`。

### Minimal Hiqlite Features and Deterministic SQL Migrations

`hiqlite` 明確設定 `default-features = false`，僅啟用 `["sqlite", "auto-heal", "aws_lc_rs", "toml"]`，明確排除 `cache`、`dlock`、`s3`、`backup`（避免無 S3 時強制要求 `enc_keys`）。`migrations/1_init.sql` 透過 `rust-embed` 啟用 `include-exclude` 並加上 `#[include = "[0-9]*.sql"]` 過濾 macOS `._*` / `.DS_Store`。所有 `created_at_ms`、`updated_at_ms` 欄位皆由 Rust 呼叫端傳入 UTC epoch ms，嚴禁在 SQL 使用 `CURRENT_TIMESTAMP` 等非決定性函式，確保 Raft 狀態機重播一致。

### Atomic Offline Message Drain via RETURNING

離線訊息取出並刪除採單一交易或 `DELETE FROM offline_messages WHERE recipient_jid = ? ORDER BY id ASC RETURNING ...`（依單節點/異常網路友善原則避免額外 `query_consistent_map` 依賴），確保訊息不遺失也不重複補收。

### User Provisioning CLI Subcommands

在 `cli.rs` 新增 `stanzad user add <jid>` 與 `stanzad user passwd <jid>`，讀取密碼時支援非終端 stdin（方便自動化測試）與終端 `EchoOff`（async-signal-safe 還原終端），於本機衍生 `SCRAM-SHA-256` salt / iterations / stored_key / server_key 後透過 `Store` 寫入；絕不保存明文密碼。

## Implementation Contract

- **In scope**：`migrations/1_init.sql`、`store/mod.rs`、`store/memory.rs`、`store/hiqlite.rs`、`cli.rs` 的 `user add` / `user passwd`。
- **Out of scope**：MAM 歸檔表、MUC 表、OMEMO 金鑰表、S3 backup、multi-node cluster RPC。
- **Observable contract**：
  - `MemoryStore` 與 `HiqliteStore` 通過同一套共用契約測試套件（建立帳號、重複建立回錯誤、更新密碼、Roster CRUD、離線訊息依 FIFO 順序取出一次且清空）。
  - `stanzad user add alice@example.com --config <cfg>` 可建立僅存 SCRAM 憑證的帳號；重複建立回傳非零錯誤。
  - `stanzad user passwd alice@example.com --config <cfg>` 更新憑證後，舊密碼衍生 proof 驗證失敗、新密碼成功。
  - `migrations/` 放入 `.DS_Store` 或 `._1_init.sql` 測試檔名不會被 `rust-embed` 載入。

## Risks / Trade-offs

- [`hiqlite` 啟動與關機在異常網路下可能等待尋主] → 在 `shutdown.rs` 整合 `db.shutdown()` 逾時與 `/hiqlite` `/openraft` panic hook。
- [單機開發環境測試啟動 `HiqliteStore` 耗時] → 單元與協定層測試預設用 `MemoryStore`，另提供獨立暫存目錄的 `HiqliteStore` 契約測試。

## Migration Plan

建立初始 Schema `migrations/1_init.sql`。後續變更（MAM、MUC、OMEMO）以遞增編號 `2_*.sql`、`3_*.sql` 擴充。

## Open Questions

- 無。
