## Why

在純 TCP（沒有應用層確認）下，資料 `flush()` 進入作業系統 socket 緩衝區後，若客戶端尚未 `read()` 就斷線，伺服器無法確認是否送達。將 **XEP-0198（Stream Management）** 完整接進 `session.rs` 與 `ws.rs`，才能在斷線、網路切換、恢復逾時、伺服器正常關閉（SIGTERM）等情況下避免訊息遺失，並以嚴格的記憶體與協定邊界保護伺服器。

> **限制聲明**：本設計不宣稱「絕對零訊息遺失」——未確認訊息與即時佇列皆在記憶體中，若行程當機（crash / `SIGKILL`）或斷電仍會遺失。本設計保證的是「所有受控結束路徑（斷線未恢復逾時、驅逐、被淘汰、正常 SIGTERM 關閉）皆會將符合條件的未確認與未送出訊息轉存離線佇列」。

## What Changes

- 完整接線 XEP-0198 到 `session.rs` 與 `ws.rs`（含補齊 `ws.rs` 斷線廣播 `unavailable` 與 SM 休眠）。
- 支援並行讀取 `<a/>`（避免大量送出等待確認時死鎖）、活著舊連線接管（takeover）、休眠期間持續接收 stanza 與 presence 變化。
- 嚴格保證 `<enabled/>` 後首個 stanza 才開始計數、`<resumed/>` 後依序重播完才送即時訊息、未確認佇列順序等於實際寫出順序。
- 所有淘汰／移除／逾時／非 resume 斷線／SIGTERM 路徑皆將符合條件的 `<message>`（保留原始寄件人與時間，排除 MAM/Carbons/MUC/PEP/`error`/`headline`）轉存離線佇列。
- 加上全域總記憶體上限（預設 `256 MiB`）與單帳號休眠 session 上限，以及 `<a/>` 與 `<resume>` 的 `handled-count-too-high` 嚴格檢查。

## Capabilities

### New Capabilities

- `xep0198-runtime-wiring`: Complete XEP-0198 Stream Management runtime wiring for both `session.rs` and `ws.rs` with concurrent ack reading, live-session takeover, hibernation delivery, strict ordering and `u32` wrapping counters, durable offline fallback across all eviction/expiry/shutdown paths, memory bounds, and full WebSocket parity.

### Modified Capabilities

None.

## Impact

- 預計修改（**確認設計後才實作**）：`crates/stanzad/src/handlers/sm.rs`、`handlers/mod.rs`、`handlers/presence.rs`、`session.rs`、`ws.rs`、`router.rs`、`config.rs`、`cli.rs`。
- 新增真實連線整合測試：`crates/stanzad/tests/sm_integration.rs`。
