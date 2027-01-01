## 1. 核心：設定、`store` 批次寫入與 `handlers/sm.rs`

- [x] 1.1 在 `config.rs` 新增 `SmConfig`（`sm_max_unacked = 1024`、`sm_max_unacked_bytes = 16 MiB`、`sm_max_global_bytes = 256 MiB`、`sm_max_resumed_per_account = 8`、`sm_max_resumed_sessions = 4096`、`sm_ttl_secs = 300`、`sm_request_every = 16`、`sm_ack_idle_ms = 5000`）並加上驗證；驗證：`Config` 單元測試通過。
- [x] 1.2 [after: 1.1] 在 `store/{mod,memory,hiqlite}.rs` 新增批次寫入離線訊息方法 `enqueue_offline_batch`（同時限制每批則數與位元組數上限，失敗不清除呼叫端記憶體資料）；驗證：`MemoryStore` 與 `HiqliteStore` 契約測試通過。
- [x] 1.3 [after: 1.2] 擴充 `handlers/sm.rs`：`SmOutboundEntry` 保存 `sender_bare`、`received_at_ms`、`offline_id`；分離 `unacked`（已寫出並計入 `outbound_h`）與 `pending`（休眠期間收到、不計入 `outbound_h`、但計入則數與位元組上限）；實作 `is_offline_persistable` 排除 MAM/Carbons/MUC/PEP/`error`/`headline`；驗證：單元測試涵蓋所有排除類型與 `pending` 不增加 `outbound_h`。
- [x] 1.4 [after: 1.3] 在 `handlers/sm.rs` 實作 `u32` wrapping 距離檢查（重播不重新計數、連續恢復兩次序號正確、`h` 過大統一回 `undefined-condition` + `handled-count-too-high`）、`offline_id` 在 `<a/>` 與 `<resume h="..."/>` 皆可回傳刪除、以及 `SmRegistry` 全域/單帳號/在線最大用量淘汰與轉存（`drain_and_persist` 失敗保留記憶體資料）；驗證：單元測試全數通過。

## 2. `session.rs` 與 `router.rs` 接線

- [x] 2.1 [after: 1.4] 在 `router.rs` 區分「在線」與「休眠」狀態（盤點所有 `is_online` / `online_jids` / 送達數呼叫點；訊息進休眠 `pending` 且無其他在線連線時觸發推播），並加入 `takeover` 通道與 `HibernatedSm` 狀態交接（Carbons、CSI、presence）。
- [x] 2.2 [after: 2.1] 在 `session.rs` 實作：正常 `</stream:stream>` 關閉不休眠並立即轉存+廣播 `unavailable`；綁定前受理 `<resume>`（支援休眠恢復與**活著舊連線接管且中斷卡住寫入，目標 2s 內**）；`<resumed/>` → 嚴格重播（不重計數）→ 即時訊息；重新 bind 同 full JID 時先完成舊連線轉存（含時限）才回 bind 成功。
- [x] 2.3 [after: 2.2] 在 `session.rs` 將 `record_outbound` 移至 `writer_task` 實際寫出點（`<enabled/>` 後首個 stanza 起算）、定期送 `<r/>`、大量補收期間並行讀取 `<a/>`（啟用 SM 離線訊息等 `<a/>` 或 `<resume h="..."/>` 才刪 DB），並於 `SIGTERM` 關機前分批轉存（逾時或第二次 SIGTERM 跳過時記錄未寫入則數）。
- [x] 2.4 [after: 2.3] 新增 `crates/stanzad/tests/sm_integration.rs`（真實連線測試）：3000 則補收邊讀邊 `<a/>`、1000 則未讀斷線重連、卡住寫入接管、休眠新訊息+presence+推播、連續恢復兩次與 `u32::MAX -> 0` 溢位、重 bind 等轉存、正常關閉不休眠、`SIGTERM` 轉存、`<a/>`/`<resume>` `handled-count-too-high`、全域上限結束最大在線連線；時序測試連續跑 5 次通過。

## 3. `ws.rs` 完整對稱支援

- [x] 3.1 [after: 2.4] 在 `ws.rs` 補齊斷線廣播 `unavailable`（`<close/>` 正常關閉不休眠）、SM 休眠、綁定前 `<resume>`、活著舊連線接管、主動 `<r/>` 與 `<a/>` 確認刪離線訊息。
- [x] 3.2 [after: 3.1] 補齊 `ws.rs` 真實連線測試（恢復、接管舊連線、逾時轉存、`<close/>` 不休眠與 `unavailable`），時序測試連跑 5 次通過，並跑 `cargo fmt --check`、`cargo clippy`（預設與 `luau`）、`cargo test --locked`。

## 4. Round 5 強化與 WebSocket 並發壓測

- [x] 4.1 實作 Round 5 Items 1–10（`backlog_rx` 閘控於 `!sm_enable_pending`、WS Ping/Pong/分段重組、WS 獨立良構 XML 與命名空間、space-wait 部分 `<a/>` 重送 `<r/>`、`deferred_live_queue` 保序、保留 DB `sender_jid`/`created_at_ms` 與等冪 `<delay>`、`Store::list_offline_page` 游標分頁與 `defer_offline_catchup` 記憶體限制、`begin_hibernating`/`wait_hibernating` 零競態交接、統一 `dispatch_or_persist_eviction`）。
- [x] 4.2 [after: 4.1] 新增嚴格迴歸測試 `r1`、`r2`、`r3`、`r5`、`r6`、`r6b`、`r7`、`r9`、`r10`、`r11` 與 60-seed WebSocket 壓測 `ws_s1`/`ws_s2`（逐 frame 驗證良構 XML 與命名空間，全關後斷言 `total_bytes() == 0 && active_sessions() == 0`），並完成 fast 5x、stress 3x、`cargo fmt --check`、`cargo clippy`（預設與 `luau`）、`cargo test --locked` 驗證。
- [x] 4.3 [after: 4.2] Round 6 最終 3 項修正：多頁積壓接管順序（`held_pending`/`held_unsent`/`held_presence`）、`HiqliteStore::list_offline_page` SQL 端 UTF-8 位元組上限、`list_offline_page` 讀取失敗保留游標並以指數退避重試（退避期間即時訊息暫留 `deferred_live_queue`）。
- [x] 4.4 [after: 4.3] Round 6 驗證：`u2`/`u2_ws`/`u3`/`u5`/`r6_offline_read_failure_retries_without_dropping_cursor`/`r6_double_takeover_and_mid_hold_disconnect`、store CJK 契約測試、時序測試 5x、壓力測試（TCP + WS）驗證（註：高負載下出現兩次低機率 WS seed 偶發遺失，見 Round 7 根因）、`cargo fmt --check`、`cargo clippy`（預設與 `luau`）、`cargo test --locked`、`spectra validate`。
- [x] 4.5 [after: 4.4] Round 7 3 項修正：測試端取消安全 `WsFrameReader`、`WsReadError::{Io,Protocol}` 區分傳輸錯誤（休眠）與協定錯誤（不休眠）、`drain_writer_queues` 改 `async` 以 `recv().await` 排空及綁定回覆失敗共用 `abort_failed_bind`（涵蓋 `PersistGuard`、離線轉存與取代時補送 `unavailable`）。
- [x] 4.6 [after: 4.5] Round 7/8 驗證：`r7_` 測試、`r8_ws_bind_reply_failure_persists_and_broadcasts_unavailable_on_replace`、`r8_ws_bind_reply_failure_fresh_login_no_spurious_unavailable`、`ws_s1`/`ws_s2` 12 輪與 TCP `s1`/`s2`、`cargo fmt --check`、`cargo clippy --workspace`（預設與 `luau`）、`cargo test --locked`、`spectra validate`。
