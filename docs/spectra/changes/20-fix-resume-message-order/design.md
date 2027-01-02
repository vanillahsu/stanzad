# Design: 20-fix-resume-message-order

## 1. 嚴格遞增接收順序值（`receive_seq: i64`）
在 `crates/stanzad/src/store/mod.rs` 新增：
- `static LAST_RECEIVE_SEQ: AtomicI64 = AtomicI64::new(0);`
- `pub fn next_receive_seq() -> i64`：
  - 讀取 `SystemTime::now()` 距 `UNIX_EPOCH` 的微秒數 `now_us`（`i64`）。
  - 以 CAS 迴圈原子更新為 `now_us.max(cur.saturating_add(1))` 並回傳。
  - 即使多執行緒高併發或同一微秒內收到多筆訊息，或執行中系統時間倒退，每筆訊息都會拿到嚴格遞增且唯一的 `receive_seq`。
- `pub fn seed_receive_seq_floor(floor: i64)`：
  - `LAST_RECEIVE_SEQ.fetch_max(floor, Ordering::AcqRel)`。
  - 於 `HiqliteStore::start` 執行完 migration 後查詢 `SELECT COALESCE(MAX(receive_seq), 0) AS max_seq FROM offline_messages` 並呼叫 `seed_receive_seq_floor(max_seq)`，確保重啟或系統時間倒退後，新收到的訊息 `receive_seq` 必大於所有已持久化離線訊息。

### 無法保證的邊界（限制說明）
1. **重啟前離線資料表已清空且系統時間倒退**：此時 `MAX(receive_seq)` 為 `0`，程序重啟後無法得知歷史高水位（但因已無舊離線訊息，不會發生與舊離線訊息的順序顛倒）。
2. **多節點叢集跨節點時鐘偏移**：`LAST_RECEIVE_SEQ` 為單節點程序內原子計數器，跨節點訊息轉送仍依賴各節點 UTC 微秒同步（NTP/chrony）；若不同節點間存在明顯時鐘偏移，單純的本機原子計數無法消除跨節點順序偏差。

## 2. 單次取號與全路徑保留
- `handlers/message.rs` 在 `handle_message` 開頭取得一次 `now_ms = now_epoch_ms()` 與 `receive_seq = next_receive_seq()`。
- `Router::send_message_or_pending` 新增參數 `received_at_ms: i64, receive_seq: i64`，建立 `OutboundFrame::StanzaWithMeta { xml, sender_bare, received_at_ms, receive_seq }` 與 `SmOutboundEntry::with_seq(..., received_at_ms, receive_seq, None)`。
- 第一次投遞與 `PersistGuard` 內的第二次重查共用同一組 `(now_ms, receive_seq)`；若落入離線資料庫，呼叫 `Store::enqueue_offline_with_seq(..., now_ms, receive_seq)`。
- `SmOutboundEntry` 新增 `pub receive_seq: i64`，保留 `pub received_at_ms: i64` 專供 XEP-0203 `<delay>` 格式化使用。
- 暫存轉存離線路徑：
  - `persist_session_to_offline`：`OfflineEnqueueItem { ..., created_at_ms: entry.received_at_ms, receive_seq: entry.receive_seq }`。
  - `persist_unsent_frames_checked`：呼叫 `enqueue_offline_with_seq(..., entry.received_at_ms, entry.receive_seq)`。

## 3. 資料庫 Schema 與 Migration（不改既有 1～3）
新增 `migrations/4_offline_receive_seq.sql`：
```sql
ALTER TABLE offline_messages
    ADD COLUMN receive_seq INTEGER NOT NULL DEFAULT 0;

UPDATE offline_messages
    SET receive_seq = created_at_ms * 1000 + id
    WHERE receive_seq = 0;

CREATE INDEX IF NOT EXISTS idx_offline_messages_recipient_seq
    ON offline_messages (recipient_jid, receive_seq, id);
```
- 不使用 `CURRENT_TIMESTAMP`、`random()` 等非決定性 SQL 函式。
- 舊資料以 `created_at_ms * 1000 + id` 回填，維持既有的毫秒與自增 `id` 順序。
- `OfflineMessage` 與 `OfflineEnqueueItem` 均新增 `pub receive_seq: i64`。
- `Store` trait：
  - 新增 `enqueue_offline_with_seq`（既有 `enqueue_offline` 委派至 `enqueue_offline_with_seq(..., next_receive_seq())` 保持既有測試相容）。
  - `list_offline` 與 `drain_offline` 依 `(receive_seq ASC, id ASC)` 排序。
  - 新增 `OfflinePageCursor { min_id_exclusive, max_id_inclusive, after_seq_id }`、`OfflinePageResult { messages, next_cursor, is_first_round }` 與 `list_offline_page_ordered(&self, recipient, cursor, max_count, max_bytes)`：
    - **兩層 ID 區間快照分輪（防止分頁途中插入較小 `receive_seq` 被跳過）**：
      - 每一輪在開頭先查詢 `id > min_id_exclusive` 的 `MAX(id)` 作為該輪上限 `max_id_inclusive`（若無符合列則直接回傳 `next_cursor: None` 結束）。
      - 該輪內只在 `id > min_id_exclusive AND id <= max_id_inclusive` 範圍內依 `(receive_seq ASC, id ASC)` 分頁；因 `id` 為嚴格遞增自增鍵，該輪期間新寫入的列必然 `id > max_id_inclusive`，不會混入本輪也不會被本輪游標跳過。
      - 當本輪查無更多列時，回傳空頁並將 `next_cursor` 推進為下一輪起點 `{ min_id_exclusive: max_id_inclusive, max_id_inclusive: None, after_seq_id: None }`。下一輪會把分頁期間新寫入的所有列（不論其 `receive_seq` 大小）依 `(receive_seq ASC, id ASC)` 完整送出，直到無新列為止。
      - 讀取失敗時保留目前 `OfflinePageCursor` 原樣重試，因此不會跳過或重複任何一輪。
    - `HiqliteStore`、`MemoryStore` 與 `Store` trait 預設實作三者共用完全一致的語意。

## 4. 合併與分頁切分邏輯
- `merge_offline_and_pending(offline, pending)`：
  - 鍵值改為 `(receive_seq, offline_id_or_max, original_idx)`，徹底移除固定 `pending=0 / offline=1` 的毫秒平手偏向。
- `ResumeOfflinePage` 改用 `next_cursor: Option<OfflinePageCursor>` 與 `page_last_seq: Option<i64>`。
- `split_pending_at_page` 與 `writer_task` 懶分頁均以 `entry.receive_seq <= page_last_seq` 切分，不再比較 `received_at_ms`。
- `held_pending`、`held_unsent`、`held_presence` 放行時機：
  - 第一輪（`is_first_round == true`）每一頁依 `entry.receive_seq <= page_last_seq` 逐步放行並與該頁合併。
  - 第一輪讀完（該輪回傳空頁準備進入第二輪，或直接結束）時，立即放行所有剩餘的 `held_pending`、`held_unsent`、`held_presence`，確保 `<resume>` 當下既有的暫存項目嚴格排在第二輪晚存入的離線訊息之前；而第二輪內的新離線訊息仍依自身 `receive_seq` 排序。
- `inject_offline_delay` 仍固定傳入 `msg.created_at_ms`，確保 XEP-0203 `<delay stamp>` 行為不變。

## 5. 壓力測試診斷強化
`run_storm_suite` 與 `run_ws_storm_suite` 偵測到順序顛倒時，記錄每個顛倒位置的索引與前後各數則（如前後 4 則）訊息編號，並在失敗訊息中連同 `seed` 一併印出，方便後續除錯。
