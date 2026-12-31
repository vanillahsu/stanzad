## Why

現代手機在 5G / Wi-Fi 切換、背景休眠與多裝置同步情境下，缺少 **XEP-0198（Stream Management）**、**XEP-0352（CSI）**、**XEP-0280（Message Carbons）**、**XEP-0313（MAM）** 與 **XEP-0388 / XEP-0484（SASL2 / FAST）** 會導致訊息遺失、重連延遲與耗電偏高。本變更補齊 Phase 2 行動端韌性與雲端歷史歸檔能力。

## What Changes

- 實作 **XEP-0198（Stream Management）**：純記憶體暫存未確認出站 Stanza 佇列、支援 `<enable>`/`<r>`/`<a>`/`<resume>` 斷線無縫續傳與序列號重播（**不進 Raft**）。
- 實作 **XEP-0352（CSI）**：追蹤 `active`/`inactive` 狀態，非活躍時延遲低優先級 presence 更新以省電。
- 實作 **XEP-0280（Message Carbons）**：啟用 carbons 的多裝置同步收發副本。
- 實作 **XEP-0313（MAM）+ RSM 分頁**：新增 `migrations/2_mam.sql`（複合索引支援時間區間與 `stanza_id` 翻頁），寫入採批次 group commit 進入 `hiqlite`。
- 實作 **XEP-0388（SASL2）+ XEP-0484（FAST）**：支援單次往返認證與短效期 HMAC/random 快速重連 token（雜湊儲存、可撤銷、到期清除）。

## Capabilities

### New Capabilities

- `mobile-resilience-and-mam`: Stream Management (XEP-0198), Client State Indication (XEP-0352), Message Carbons (XEP-0280), Message Archive Management with RSM pagination (XEP-0313), and SASL2/FAST rapid reconnection (XEP-0388, XEP-0484).

### Modified Capabilities

None.

## Impact

- 依賴：`04-c2s-tls-and-router`。
- 新增檔案：`migrations/2_mam.sql`、`crates/stanzad/src/handlers/sm.rs`、`crates/stanzad/src/handlers/csi.rs`、`crates/stanzad/src/handlers/carbons.rs`、`crates/stanzad/src/handlers/mam.rs`、`crates/stanzad/src/sasl2.rs`。
- 修改檔案：`crates/stanzad/src/store/mod.rs`、`memory.rs`、`hiqlite.rs`、`session.rs`、`handlers/message.rs`、`handlers/iq.rs`。
