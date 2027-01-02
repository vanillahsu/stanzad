# Proposal: 20-fix-resume-message-order

## 問題背景
CI Run `53281124447`（`ubuntu-latest`）中，`s1_stress_resume_takeover_q1024_60_seeds` 在 seed `1008` 發生 1 次訊息順序顛倒。

根因在於 `crates/stanzad/src/handlers/sm.rs` 的 `merge_offline_and_pending` 與 `crates/stanzad/src/session.rs` 的 `split_pending_at_page`／延遲分頁合併皆以毫秒時間戳 `created_at_ms` 排序，並在同一毫秒以固定優先序（`pending` 在前、`offline` 在後）打破平手。實務上兩個方向都可能發生：
- 斷線時 `m-189` 寫入離線資料庫、工作階段隨即休眠、`m-190` 在同一毫秒進入 `pending` → 恢復後會倒置為 `190, 189`。
- 休眠中的 `pending` 收到 `133, 134`，隨後溢位淘汰或寫入離線資料庫的 `135` 落在同一毫秒 → 若單純把 rank 對調，則會反過來讓 `135` 排在 `133, 134` 前面。

## 目標
以**嚴格遞增的接收順序值 `receive_seq`**取代毫秒加固定 rank 作為跨離線資料庫與 SM 記憶體佇列合併、分頁切分與查詢排序的唯一依據，同時維持 XEP-0203 `<delay>` 原本的毫秒時間戳不變。

## 範圍
1. 新增程序級嚴格遞增順序產生器 `next_receive_seq()`（`max(UTC 微秒, 上一個值 + 1)`）與開機底線初始化 `seed_receive_seq_floor(floor)`。
2. 訊息進入 `handle_message` 時只取一次 `(now_ms, receive_seq)`，一路沿用至 `send_message_or_pending`（含二次檢查）、`enqueue_offline_with_seq`，以及所有暫存轉存離線路徑（`persist_session_to_offline`、`persist_unsent_frames_checked`）。
3. 新增資料庫 migration `migrations/4_offline_receive_seq.sql`（不修改 1～3），為 `offline_messages` 新增 `receive_seq` 欄位與複合索引 `(recipient_jid, receive_seq, id)`，舊資料以決定性公式 `created_at_ms * 1000 + id` 回填。
4. `list_offline`、`drain_offline`、`list_offline_page_ordered`、`merge_offline_and_pending`、`split_pending_at_page` 與寫入工作懶分頁合併全面改用 `receive_seq`。
5. `HiqliteStore::start` 於 migration 後讀取 `MAX(receive_seq)` 初始化 `LAST_RECEIVE_SEQ` 底線，防止重啟或系統時間倒退讓新訊息排到已保存離線訊息前面，並於設計文件明確記錄多節點與空資料庫限制。
6. 補齊單元測試、TCP/WebSocket 短間隔 `<resume>` 整合測試、跨頁同毫秒邊界測試、舊版 DB 升級測試，並強化壓力測試失敗診斷輸出。
