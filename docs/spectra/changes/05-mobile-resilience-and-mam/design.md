## Context

Phase 1 MVP 跑通後，行動端使用者在真實無線網路下最常遇到的痛點是斷線重連丟訊息與多機歷史不同步。本變更嚴格維持「暫態留記憶體、持久化走 `hiqlite` 批次寫入」的分流邊界。

## Goals / Non-Goals

**Goals:**

- 在不污染 Raft 寫入路徑的前提下，完成 XEP-0198 斷線續傳與 XEP-0352 省電排程。
- 完成多裝置即時同步（XEP-0280）與雲端歷史歸檔查詢（XEP-0313 + RSM 分頁）。
- 支援 SASL2（XEP-0388）與 FAST（XEP-0484）縮短行動端重連 RTT。

**Non-Goals:**

- 不將 XEP-0198 未確認緩衝區寫入 `hiqlite`（重啟後依 XEP-0198 規範回報 `<failed/>` 由客戶端重新 sync MAM）。
- 不實作 MUC MAM（屬於 `07-muc-omemo-and-s2s`）。
- 不實作跨節點 SM resumption 轉移（屬於 `06-cluster-rpc-media-and-ws`）。

## Decisions

### In-Memory Bounded Stream Management Queue

XEP-0198 resumption state（`sm_id`、`inbound_h`、`outbound_h`、未確認 stanza 佇列、TTL）完全存放於本機記憶體，受單一 session 佇列上限（例如 256 筆）與全域總量上限保護，避免斷線客戶端拖垮記憶體。客戶端送出 `<resume>` 且 `sm_id` 與帳號匹配時，重播尚未確認的 stanza。

### CSI Coalescing and Message Carbons Fan-Out

CSI 進入 `inactive` 時暫存或合併非關鍵 presence 廣播（不丟棄聊天訊息）；`carbons` 啟用後，1-on-1 message 同步複製 `<sent>` / `<received>` carbon 至同帳號其他已啟用且資源不衝突的連線。

### Batched MAM Archive with Composite Indexes

在 `migrations/2_mam.sql` 建立 `mam_messages` 表，含 `(owner_jid, created_at_ms, id)` 與 `(owner_jid, peer_jid, created_at_ms, id)` 複合索引；所有時間戳由 Rust 傳入，寫入透過背景批次 group commit 送進 `hiqlite`，查詢支援 `with`、`start`、`end` 與 RSM `before`/`after`/`max` 分頁。

### SASL2 and FAST Reconnection Tokens

`sasl2.rs` 支援 XEP-0388 單回合認證整合 inline bind / sm resume，並透過 XEP-0484 發放短效期 FAST token；資料庫僅儲存 token 的 SHA-256 雜湊（`zeroize` + `constant_time::verify_slices_are_equal`）。

## Implementation Contract

- **In scope**：XEP-0198、XEP-0352、XEP-0280、XEP-0313 + RSM、XEP-0388 + XEP-0484、`migrations/2_mam.sql`。
- **Out of scope**：跨節點 session resume、MUC 歸檔、Push notification、S3 附件。
- **Observable contract**：
  - 客戶端啟用 XEP-0198 後中斷 TCP 並以相同 `h` 與 `previd` 重連，未確認訊息自動重播且無重複。
  - XEP-0313 查詢依 `with` / `start` / `end` / RSM 分頁正確回傳歸檔訊息與 `fin` 結果。
  - 啟用 XEP-0280 的第二台裝置即時收到 `<received>` / `<sent>` carbon。
  - 過期或遭撤銷的 FAST token 被明確拒絕。

## Risks / Trade-offs

- [高併發訊息下 MAM 寫入壓迫 Raft leader fsync] → 強制批次 group commit，並保留後續依時間分表或冷資料歸檔 S3 的擴充口。

## Migration Plan

新增 `migrations/2_mam.sql`，保留既有 Phase 1 資料相容性。

## Open Questions

- 無。
