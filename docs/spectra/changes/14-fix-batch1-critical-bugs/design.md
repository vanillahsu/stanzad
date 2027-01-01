## Context

審查透過正式端到端路徑探測重現了 6 個高優先級問題，並指出先前部分測試只直接呼叫模組而漏掉了正式路徑的缺陷。本變更嚴格針對第一批 6 項問題，先撰寫走正式路徑的失敗測試（RED），再做最小且完整的修正（GREEN），並檢查 `session.rs` 與 `ws.rs` 的對稱路徑。

## Goals / Non-Goals

**Goals:**

- 修好第一批全部 6 項必修問題，且每項都有走正式路徑的回歸測試（修正前確認失敗）。
- 絕不還原或修改無關檔案，不提交也不推送 git。

**Non-Goals:**

- 第二批（XEP-0082 MAM 時間、IQ 轉送、Carbons/MAM xmlns、MUC body 外內容、WS ping/split frame、SCRAM `y` 旗標、`/readyz` DB 就緒、`user add` 鎖定、TOML 錯誤脫敏、`config set` 行尾註解、`cargo deny` 等）留待第一批回報確認後再做。
- 第三批（README 未接線項目與已封存規格同步）須先與使用者確認。

## Decisions

### Loopback-Only Hiqlite Binding and Secret Strength Validation

在 `HiqliteStore::start_single_node`（以及 `StorageConfig` 新增可選的 `listen_addr_raft` / `listen_addr_api` 欄位）將 `NodeConfig::listen_addr_raft` 與 `listen_addr_api` 預設設為 `raft_addr` / `api_addr` 的 host（預設 loopback `127.0.0.1`），除非設定明確指定對外位址。在 `Config::validate()` 拒絕 `REPLACE_WITH_` 等占位密鑰以及長度不足（`< 16` 字元）的 `secret_raft` / `secret_api`，錯誤訊息僅描述欄位名稱與規則，絕不包含密鑰內容。

### Lossless Offline Catch-Up and Backpressured Reply Sending

`Store` 保留既有 `drain_offline` 相容契約測試，並新增 `list_offline` 與 `delete_offline_ids`（或 `delete_offline_up_to`）。在 `handlers/presence.rs` `handle_available` 中先列出離線訊息而不立即刪除；在 `session.rs` 與 `ws.rs` 中，寫出大量回覆（離線訊息、MAM、MUC 歷史）改用有界背壓 `send().await`（加上寫入完成追蹤與 `evicted` / 斷線取消），唯有確認寫入（或送入 writer 並 flush 成功）的離線訊息 ID 才執行 `delete_offline_ids`——若中途斷線，未確認送出的訊息完整留在資料庫。

### Sender-Verified MUC Leave

`MucManager::leave_room` 簽章增加 `sender: &BareJid`，只有當 `room_occ.get(nick) == Some(sender)` 時才移除該暱稱。`handlers/presence.rs` 傳入 `sender_bare`，他人送 `unavailable` 不得移除受害者。

### Namespace-Preserving XML Attributes

在 `handlers/mod.rs` 的 `XmlElement` 中保存屬性 namespace（使用 `XmlAttr { namespace: String, name: String, value: String }` 或 `attrs` + `attr_ns` 輔助），確保 `session.rs` 與 `ws.rs` 解析 `rxml::Event::StartElement` 時不丟失 namespace（`xml:` 固定保留 `xml:` 前綴，其餘帶 namespace 的屬性分配不衝突的前綴並自動宣告 `xmlns:<prefix>="..."`）。

### Full-JID Conflict Eviction, Sticky Notify, and Write Timeout

`router.rs` 在 `register(full_jid)` 時若發現相同 `FullJid` 已存在，先移除並 `evict` 舊連線（資源衝突踢舊留新）。`evict_session` 改呼叫 `evicted.notify_one()`，讓 `evicted.notified().await` 不會因連線正忙而遺失。`session.rs` 與 `ws.rs` 的 `write_all_flush` 包裹 `tokio::time::timeout(WRITE_TIMEOUT, ...)`，確保核心 socket buffer 塞滿時於有限時間內終止並釋放連線名額。

### Location-Based Consensus Panic Detection

`shutdown.rs` 新增 `is_fatal_consensus_panic_info(location_file: Option<&str>, backtrace_text: &str) -> bool`，優先檢查 `PanicHookInfo::location().map(|l| l.file())` 是否包含 `hiqlite` 或 `openraft` crate 路徑特徵（例如 `/hiqlite-`、`/openraft-`、`/hiqlite/`、`/openraft/`、`\hiqlite-` 等），並輔以 backtrace 文字檢查，確保 release 建置無 debug symbols 也能可靠觸發 flush + `exit(1)`。

## Implementation Contract

- **In scope**：第一批 6 項修復與對應正式路徑測試、release panic 驗證、`cargo fmt`/`clippy`/`test`/`deny`。
- **Out of scope**：第二批與第三批項目；任何 git commit/push。
- **Observable contract**：6 項測試皆在修正前失敗、修正後通過；其他既有測試持續全數通過。

## Risks / Trade-offs

- [變更 `XmlElement::attrs` 型別影響範圍大] → 保留 `attrs: Vec<(String, String)>` 並另加輔助或將 namespace 存於 `attr_namespaces`（與 `attrs` 同步索引或新增 `XmlAttr` struct 並更新全處），確保最小 diff 與零遺失。
- [`examples/stanzad.toml` 若含 `REPLACE_WITH_` 占位密鑰，`tests/examples_config.rs` 需更新] → 依完成條件：`examples/stanzad.toml` 的占位密鑰必須被 `check` 拒絕，並更新 `tests/examples_config.rs` 明確驗證該行為（並確認填入真實長度隨機密鑰後通過）。

## Migration Plan

不涉及資料庫 schema 變更。

## Open Questions

- 無。
