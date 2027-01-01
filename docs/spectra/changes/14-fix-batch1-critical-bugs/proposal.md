## Why

實際重現與審查在 `stanzad` 第一批核心路徑上發現 6 個必須立即修正的安全性、資料遺失與連線可靠性問題：資料庫埠預設對所有介面開放、離線訊息超過 256 則會永久遺失、任何人都能移除聊天室其他成員、帶 namespace 的屬性轉送時會變成不合法 XML、重複 full JID / 驅逐通知遺失 / 無寫入時限會導致收不到訊息或卡住連線名額，以及 release 版共識核心 panic 不會結束行程。

## What Changes

- **#1 `hiqlite` loopback 預設綁定與密鑰強度驗證**：`NodeConfig` 顯式設定 `listen_addr_raft`、`listen_addr_api`（預設僅 loopback，對外需明確設定），`Config::validate()` 拒絕占位密鑰（如 `REPLACE_WITH_...`）與過短密鑰（錯誤訊息絕不印出密鑰值）。
- **#2 離線訊息 / 大量回覆不再遺失**：改採「先成功送達（有界 backpressure `send().await` + 寫入 timeout）再從資料庫刪除」或分批確認語意，並讓 `session.rs` 與 `ws.rs` 主迴圈以不會丟失的背壓方式送出 `replies`（離線訊息、MAM、MUC 歷史）。
- **#3 MUC `leave_room` 權限檢查**：`MucManager::leave_room` 檢查 `nick` 確實屬於 `sender`，禁止任意用戶送 `unavailable` 移除他人。
- **#4 XML 屬性 namespace 完整保留**：`XmlElement` 改為保留屬性 namespace（含 `xml:` 前綴與其他自訂 namespace 前綴），在 `session.rs`、`ws.rs` 與 `XmlElement::to_xml` / `to_xml_with_from_to` 中正確序列化為合法 XML。
- **#5 路由器與連線生命週期修復**：
  - (a) `Router::register` 對重複 `FullJid` 進行資源衝突踢除（驅逐舊連線並保留新連線）。
  - (b) `Router::evict_session` 改用 `evicted.notify_one()`，保留未抵達 `select!` 的喚醒訊號（`session.rs` 與 `ws.rs` 皆驗證）。
  - (c) `session.rs` 與 `ws.rs` 的 socket 寫入加上有限時限（`WRITE_TIMEOUT`），客戶端停止讀取塞滿核心緩衝區時於有限時間內結束連線並釋放名額。
- **#6 Release 版共識核心 panic 偵測**：`shutdown.rs` 改用 `info.location()` 的檔案路徑判斷 `/hiqlite` 或 `/openraft`（保留 backtrace 文字輔助），確保 release build 下同樣觸發 flush + `exit(1)`。

## Capabilities

### New Capabilities

- `batch1-reliability-and-security`: Loopback-only hiqlite listeners and secret validation, lossless offline/bulk reply delivery, authorized MUC leave, namespace-preserving XML serialization, collision-free routing with reliable eviction and write timeouts, and release-safe consensus panic detection.

### Modified Capabilities

None.

## Impact

- 修改檔案：`crates/stanzad/src/store/hiqlite.rs`、`store/mod.rs`、`store/memory.rs`、`config.rs`、`examples/stanzad.toml`、`handlers/presence.rs`、`handlers/muc.rs`、`handlers/mod.rs`、`session.rs`、`ws.rs`、`router.rs`、`shutdown.rs`、`cli.rs`、`tests/c2s_integration.rs`、`tests/runtime_wiring_integration.rs`、`tests/examples_config.rs`。
