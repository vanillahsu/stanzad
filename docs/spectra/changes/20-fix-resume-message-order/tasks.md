# Tasks: 20-fix-resume-message-order

## 1. 先寫會失敗的測試（TDD Red）
- [x] 1.1 在 `handlers/sm.rs` 新增單元測試，涵蓋同毫秒 `offline` 早於 `pending`、`pending` 早於 `offline` 與兩者交錯三種情況，確認修正前失敗。
- [x] 1.2 在 `tests/sm_integration.rs` 新增 TCP 與 WebSocket 整合測試：斷線後隔 0～12ms `<resume>` 並持續送訊，驗證零遺失、零重複、零順序顛倒。
- [x] 1.3 新增跨頁同毫秒邊界測試，確認同一毫秒的離線與 `pending` 訊息橫跨分頁時順序正確。
- [x] 1.4 新增舊版資料庫（migrations 1～3）升級至 migration 4 的測試，驗證舊資料回填、重啟底線初始化與 `<delay>` 毫秒時間戳不變。
- [x] 1.5 強化 `run_storm_suite` 與 `run_ws_storm_suite` 的順序顛倒診斷輸出（印出 `seed` 與顛倒處前後各數則編號）。

## 2. 實作修正（TDD Green）
- [x] 2.1 在 `store/mod.rs` 新增 `next_receive_seq()` 與 `seed_receive_seq_floor()`；擴充 `OfflineMessage`、`OfflineEnqueueItem`、`Store` trait（`enqueue_offline_with_seq`、`list_offline_page_ordered`）。
- [x] 2.2 新增 `migrations/4_offline_receive_seq.sql`，更新 `HiqliteStore`（含開機 `MAX(receive_seq)` 底線初始化與索引分頁查詢）及 `MemoryStore`。
- [x] 2.3 更新 `SmOutboundEntry`、`OutboundFrame::StanzaWithMeta`、`Router::send_message_or_pending`、`handlers/message.rs`（單次取號共用），以及 `persist_session_to_offline`／`persist_unsent_frames_checked` 保留原 `receive_seq`。
- [x] 2.4 更新 `merge_offline_and_pending`、`ResumeOfflinePage`、`split_pending_at_page` 與 `writer_task` 懶分頁全部改用 `receive_seq`；確認 `<delay>` 仍使用 `created_at_ms`。

## 3. 驗證與收尾
- [x] 3.1 `spectra validate 20-fix-resume-message-order` 通過。
- [x] 3.2 `cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`（預設與 `--features luau`）、`cargo test --locked` 全部通過。

## 4. 補修：分頁途中存入較早 `receive_seq` 訊息不遺漏
- [x] 4.1 先寫會失敗的整合測試（SM TCP、SM WebSocket、非 SM）與第二輪讀取錯誤重試測試，並清理 `resume_same_ms_cross_page_boundary_preserves_order` 註解。
- [x] 4.2 新增 `OfflinePageCursor` / `OfflinePageResult` 並於 `Store` 預設實作、`HiqliteStore`、`MemoryStore` 實作兩層 ID 區間快照分輪，於 `run_store_contract` 加入雙 Store 共用測試。
- [x] 4.3 更新 `session.rs` 的 SM 與非 SM 分頁路徑及 `held_*` 第一輪結束放行邏輯。
- [x] 4.4 驗證 `spectra validate`、`fmt`、`clippy`（預設與 `luau`）與 `cargo test --locked` 全數通過。
