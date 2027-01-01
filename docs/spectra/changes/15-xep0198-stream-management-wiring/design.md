## Context

本設計為修訂版，逐項回應第一批收尾後對 XEP-0198 的 **13 項審查要求**。預設參數採用使用者核准值：
- `sm_max_unacked = 1024` 則（單連線）
- `sm_max_unacked_bytes = 16 MiB`（單連線）
- `sm_max_global_bytes = 256 MiB`（全域，可設定）
- `sm_max_resumed_per_account = 8`（單帳號休眠上限，可設定）
- `sm_max_resumed_sessions = 4096`（全域休眠 session 數上限）
- `sm_ttl_secs = 300`（5 分鐘，可設定）
- `sm_request_every = 16`（每 16 則主動送 `<r/>`）
- `sm_ack_idle_ms = 5000`（空閒 5s 且有未確認訊息時主動送 `<r/>`）
- `sm_ack_timeout_secs = 60`（送出 `<r/>` 後超過 60s 未收到 `<a/>` 視為異常斷線並休眠）

> **明確限制與已知取捨**：
> - SM 未確認佇列與即時通道屬於本機記憶體暫態狀態，**不保證**行程當機（crash / `SIGKILL`）或斷電時零遺失；本設計保證的是所有受控路徑（恢復逾時、驅逐、淘汰、正常 SIGTERM 關閉、未要求 `resume` 的斷線、主動 `</stream:stream>` / `<close/>`）皆將符合條件的訊息轉存離線資料庫。
> - **已知取捨**：逾時轉存時，同帳號的其他裝置可能已收過同一則訊息，之後該帳號重新連線補收時可能重複收到。這是刻意選擇重複而不是遺失。

## Goals / Non-Goals

**Goals:**

- 完整覆蓋下列 13 項關鍵設計要求，並以真實 TCP/TLS 與 WebSocket 連線測試驗證。

**Non-Goals:**

- 本變更不實作跨節點 SM session 遷移（多節點 resume 留待後續）。
- 不將 SM 未確認緩衝區寫入 Raft（避免高頻寫入拖垮 `hiqlite`）。

## Decisions

### 1. Concurrent Ack Reading During Bulk Delivery (Prevent Deadlock)

**問題**：主迴圈若在 `send_bulk_replies` 阻塞等待 `<a/>`，佇列滿時就永遠讀不到客戶端的 `<a/>` 而死鎖。

**設計**：
- 將大量送出（離線補收、MAM、MUC 歷史）拆為獨立的背景/排程器狀態機（存放於 `SessionState.pending_bulk` 或每連線 `bulk_feeder` task），**主讀取迴圈永遠不被大量送出阻塞**，持續讀取並處理 `<a h="..."/>` 與 `<r/>`。
- 當 `sm_session.unacked_len() >= sm_max_unacked` 或 `unacked_bytes >= sm_max_unacked_bytes` 時，停止從 `pending_bulk` 推入新 stanza、主動送出 `<r/>`，直到客戶端 `<a h="..."/>` 釋放空間才繼續送出下一批。
- **驗證測試**：塞入 **3000 則** 離線訊息（遠超 `1024` 上限），客戶端邊讀邊送 `<a h="..."/>`，確認不死鎖且 3000 則全數依序送達並自資料庫刪除。

### 2. Live-Session Takeover on `<resume>`

**問題**：手機切換 Wi-Fi/5G 時，舊 TCP 連線通常尚未斷開，工作階段仍在線而不在休眠清單中，若只查休眠表會誤回 `item-not-found`。

**設計**：
- `SmRegistry` 同時維護 `active: HashMap<String, ActiveSmHandle>`（含舊連線的 `takeover_tx: oneshot::Sender<TakeoverRequest>` 與寫入中斷訊號 `CancellationToken`/abort）與 `hibernated: HashMap<String, HibernatedSm>`。
- **接管必須立即中斷卡住的寫入（目標 2 秒內完成）**：舊連線可能正卡在 30 秒的 socket 寫入中，接管時立刻中斷寫入 task，**正在寫的那一則 stanza 視為未確認**；同時等待舊連線正在處理的入站 stanza 處理完畢，確保交接的 `inbound_h` 正確。
- 當 `Authenticated` 階段收到 `<resume previd="..." h="..."/>`：
  1. 先查 `hibernated`。
  2. 若不在 `hibernated` 而在 `active`，驗證 `owner.to_bare() == bare_jid` 後，觸發立即接管，舊連線關閉 socket（**不廣播 `unavailable`**）並交還最新 `SmSession`（含 `unacked`、`pending`、`rx` 未寫出 stanza）。
  3. 交接完成後立刻檢查 `client_h`、**刪除 `client_h` 已確認的 `offline_id` 離線訊息**、發送 `<resumed/>` 並依序重播未確認訊息。
- **驗證測試**：**不先關閉舊連線**且舊連線停止讀取至寫入卡住後，另開新連線送 `<resume>`，確認 2 秒內接管完成、舊連線關閉、新連線收到 `<resumed/>` 並接續收發。

### 3. Hibernated Session Delivery, `pending` Queue, Push, and Presence Buffering

**問題**：休眠期間收到的新訊息不能放進 `unacked`（會違反「只在實際寫出時計數」並讓過大的 `h` 誤刪從未送出的訊息）。

**設計**：
- 進入休眠時，**保留該 `FullJid` 在 `Router` 中的註冊**，並明確區分「**在線（online）**」與「**休眠（hibernating）**」狀態。
- **只有異常斷線才進入休眠**；客戶端主動送出 `</stream:stream>`（WebSocket 為 `<close/>`）屬於正常關閉，必須立刻結束 SM 工作階段、轉存未確認訊息並廣播 `unavailable`。
- 休眠期間收到的新聊天 `<message>` 一律放進獨立的 **`pending` 佇列**（**不增加 `outbound_h`**，但計入單連線 `1024` 則／`16 MiB` 與全域 `256 MiB` 上限）；恢復後實際寫出時才移入 `unacked` 並遞增 `outbound_h`。若滿載，立即結束休眠、轉存全部符合條件的訊息並補送 `unavailable`。
- **休眠期間仍要觸發推播**：訊息進入 `pending` 佇列時，若該帳號沒有其他「真正在線（非休眠）」的連線，必須和離線一樣呼叫推播；並全面盤點 `is_online`、`online_jids` 與送達數量的所有呼叫點。
- **聯絡人 `<presence>` 變化**：以 `HashMap<Jid, String>`（裝置 presence 用完整 JID 避免手機離線覆蓋電腦在線，訂閱類可為 bare JID）暫存於 `HibernatedSm.pending_presence_status`；`subscribe`、`subscribed`、`unsubscribe`、`unsubscribed` 另存於 `pending_presence_subs` 且不會被一般 presence 覆蓋；兩者皆計入單連線與全域位元組上限，並於 `clear_all_entries` 一併清除，`<resume>` 完成重播後依序補送。
- **其他 stanza（Carbons、MUC、PEP、名冊推送）**：休眠期間經 `send_to_full` / `send_to_bare` / `send_to_bare_except` 一律進入 `pending`（Carbons fan-out 亦納入休眠中的 session）；是否能轉存仍由 `is_offline_persistable` 決定。
- **驗證測試**：休眠期間從 Bob 送訊息給 Alice 並切換聯絡人 presence；確認若無其他在線裝置有觸發推播，且 Alice `<resume>`（不重送 `<presence/>`）後同時收到該訊息與最新 presence。

### 4. Strict Wire Ordering, Replay Without Re-Counting, and `h` Counting

**問題**：客戶端依實際收到的順序計算 `h`；重播若再次呼叫 `record_outbound` 會導致序號錯位。

**設計**：
- `<enabled/>` 由 `writer_task` 寫出成功後才安裝 `SmSession` 與 `ActiveSmHandle`，**緊接著寫出的第一個 stanza** 才開始計數（`outbound_h` 從 `0` 變 `1`）。
- **先檢查空間、先計數並放入 `unacked`，再寫入 socket**（避免客戶端在計數前就立即回 `<a/>` 或寫入被中斷前已收到完整 stanza，誤觸 `handled-count-too-high`）。若寫入失敗或被中斷，該筆留在 `unacked` 並於恢復時以原序號重播，絕不再移入 `pending`。
- **重播不能重新計數**：重播的 stanza 保留原本的序號，絕不再次呼叫 `record_outbound`；連續恢復兩次也必須維持序號完全一致。
- `<resume>` 復原期間，`writer_task` 進入 **`Replaying` 狀態**：
  1. 先寫出 `<resumed xmlns='urn:xmpp:sm:3' h='...' previd='...'/>`。
  2. 依序寫完 `replay` 佇列中所有未確認 stanza（**期間嚴禁即時 `rx` 插隊**）。
  3. 只有 `replay` 全部寫完，才切回 `Live` 狀態處理 `pending`、即時 `rx` 與新的 `bulk`。
- **驗證測試**：恢復瞬間同時塞入即時訊息，驗證 wire 順序嚴格為 `<resumed/>` → 依序重播訊息 → 新即時訊息，連續恢復兩次雙方 `h` 完全一致。

### 5. Graceful Shutdown (`SIGTERM`), Batched Persistence, and Crash Limitation

**設計**：
- 在 `cli.rs` 兩階段關機中，於關閉 `HiqliteStore` **之前**：
  1. 停止接受新連線並向所有在線連線廣播 `</stream:stream>`。
  2. 收集所有 **在線 SM session** 的 `unacked` + `pending` + 即時 `rx` 未寫出訊息，以及 **`SmRegistry.hibernated` 全部休眠 session** 的 `unacked` + `pending`。
  3. 新增批次寫入 store 方法 **`enqueue_offline_batch`**，**同時限制每批則數與位元組數上限**（避免超過 `hiqlite` 單筆寫入大小限制），絕不逐筆等待。
  4. **批次寫入失敗時必須記錄 `tracing::error!` 且不能先清掉記憶體資料**；若因 `drain_timeout` 到期或第二次 `SIGTERM` 跳過而未能寫完，**必須明確記錄未寫入的則數**。
- **明確寫明限制**：程式當機（crash / `SIGKILL`）或斷電仍會遺失尚未落盤的記憶體中訊息。
- **驗證測試**：線上與休眠 SM session 皆有未確認訊息時觸發優雅關機，確認訊息批次寫入 `offline_messages`。

### 6. All Removal Paths Persist Eligible Messages

**設計**：
- 將「淘汰／移除 → 轉存符合條件的訊息」封裝為單一強制 helper `SmRegistry::drain_and_persist(...)`，所有移除路徑一律必須經過它（禁止裸 `retain` / `remove` 丟棄）：
  1. `prune_expired`（TTL 到期）
  2. `hibernate`（超過全域 `4096`、單帳號 `8`、或全域 `256 MiB` 上限淘汰最舊者）
  3. `resume` 失敗或接管異常
  4. **未要求 `resume="true"` 的 SM 連線斷線**（立刻轉存未確認＋未送出訊息）
  5. 連線因慢速或寫入逾時被驅逐
- **驗證測試**：涵蓋 `prune_expired`、超過上限淘汰、以及 `resume="false"` SM 連線斷線立即轉存。

### 7. Eligibility Filter for Offline Persistence

**設計**：
- 定義純函式 `is_offline_persistable(el: &XmlElement) -> bool`，僅轉存真正的對話 `<message>`（且沒有 `offline_id: Some(_)`）：
  - **排除**：
    - 非 `<message>` stanza（IQ、Presence 等）
    - 已經有 `offline_id: Some(_)` 的訊息（原本就在 `offline_messages` 中，避免重複！）
    - MAM 查詢結果（含 `<result xmlns='urn:xmpp:mam:2'>`）
    - Message Carbons（含 `<sent>` / `<received xmlns='urn:xmpp:carbons:2'>`）
    - MUC 群組訊息與歷史（`type="groupchat"` 或來自 MUC domain）
    - PEP 事件通知（含 `<event xmlns='http://jabber.org/protocol/pubsub#event'>`）
    - `type="error"` 與 `type="headline"`
- **驗證測試**：將上述所有類型放進未確認佇列並觸發轉存，斷言唯有正常 1-on-1 chat / normal `<message>` 進入 `offline_messages`。

### 8. Preserve Original Sender and Original Received Timestamp

**設計**：
- `SmOutboundEntry` 記錄：
  - `stanza_xml: String`
  - `sender_bare: BareJid`（原寄件人）
  - `received_at_ms: i64`（伺服器最初收到該訊息的 UTC epoch ms）
  - `offline_id: Option<i64>`
- 轉存進 `offline_messages` 時，直接使用 `entry.sender_bare` 與 `entry.received_at_ms`；後續補收時 `inject_offline_delay` 產生的 `<delay stamp="..."/>` 自然就是**原始時間而非轉存時間**。
- **驗證測試**：訊息在時間 `T0` 收到、在 `T0 + 5s` 逾時轉存，補收時驗證 `<delay stamp="..."/>` 等於 `T0`。

### 9. Failed Resume Followed by Same Full-JID Re-Bind

**設計**：
- 無論舊的同 `FullJid` 連線是**休眠中**還是**仍在線**，當新連線完成相同 `FullJid` 的 Resource Bind 時，**必須先完成舊連線符合條件訊息的轉存（含等待時限 `REBIND_PERSIST_TIMEOUT`），才回覆 `<iq type='result'><bind>...` 成功**，確保新連線隨即讀取離線訊息時不會漏讀。
- **驗證測試**：舊 session 休眠或仍在線且有未確認訊息 → 新連線 Bind 同一 `FullJid` → 立即讀離線訊息確認已包含未確認訊息。

### 10. State Restored Upon Resumption (Carbons, CSI, Presence)

**設計**：
- `SmSession` / `HibernatedSm` 保存：
  - `carbons_enabled: bool`：`<resume>` 取得新 `session_id` 後，立刻在 `Router` 為新 `session_id` 重新套用 `set_carbons_enabled`（並移除舊 `session_id` 的紀錄）。
  - `csi_state: CsiState`：保留原本的 `active` / `inactive` 狀態與合併中的 presence。
  - `initial_presence_sent: bool` 與 `inherited_presence: bool`：原封不動交接，聯絡人不會看到閃爍離線。
- **驗證測試**：啟用 Carbons 後斷線 `<resume>`，確認新 `session_id` 仍持續收到 carbon 副本。

### 11. `h` Out-of-Range Error (`handled-count-too-high`)

**設計**：
- 在 `<a h='N'/>` 與 `<resume h='N' previd='...'/>` 兩條路徑中，使用模 `2^32` 距離檢查：
  ```rust
  let unacked = outbound_h.wrapping_sub(last_acked_h);
  let delta = client_h.wrapping_sub(last_acked_h);
  if delta > unacked { /* handled-count-too-high */ }
  ```
- 若越界（`delta > unacked`），依 XEP-0198 **一律只有一種回應**：
  - `<stream:error><undefined-condition xmlns='urn:ietf:params:xml:ns:xmpp-streams'/><handled-count-too-high xmlns='urn:xmpp:sm:3'/></stream:error></stream:stream>` 關閉串流，**絕對不能將全部訊息誤判為已確認**，並將未確認訊息安全轉存離線佇列。
- **驗證測試**：分別對 `<a h="..."/>` 與 `<resume h="..."/>` 送出超出已送出數量的 `h`，確認串流一律以 `undefined-condition` + `handled-count-too-high` 關閉且訊息未被刪除。

### 12. Global Memory Cap and Per-Account Hibernation Limit

**設計**：
- `SmRegistry` 追蹤全域 `total_unacked_bytes: usize`（**含所有在線與休眠 session 的 `unacked` + `pending` 位元組**）與每個帳號的休眠 session 清單（以休眠時間排序）：
  - 全域記憶體上限：`sm_max_global_bytes = 256 MiB`（可設定）。
  - 單帳號休眠 session 上限：`sm_max_resumed_per_account = 8`（可設定）。
  - 全域休眠 session 數上限：`sm_max_resumed_sessions = 4096`。
- 任一上限超過時：先以 FIFO 順序淘汰最舊的休眠 session 並經由 `drain_and_persist` 轉存；**若已無可淘汰的休眠 session 而總量仍超過 `sm_max_global_bytes`，則淘汰記憶體用量最大的在線 SM 連線並將其未確認＋`pending`＋未送出訊息轉存離線佇列**，絕不無限增加記憶體。
- **驗證測試**：在測試中調小 `sm_max_global_bytes` 與 `sm_max_resumed_per_account`，驗證休眠超額淘汰與無休眠時結束用量最大在線連線並轉存。

### 13. Full WebSocket Parity (`ws.rs`)

**設計**：
- 補齊 `ws.rs` 原本缺少的：
  - 斷線時若 `!ctx.router.has_full_jid(&full_jid)` 廣播 `unavailable`（與 `session.rs` 一致，且繼承 `inherited_presence`）。
  - 啟用 SM 時的休眠、綁定前 `<resume>`、活著舊連線接管（takeover）、逾時轉存。
  - 與 `session.rs` 共用同一套 `SmSession` / `SmRegistry` / `is_offline_persistable` / `persist_eligible_to_offline`。
- **驗證測試**：`ws.rs` 真實連線涵蓋 `<resume>`、接管活著的舊連線、逾時轉存與斷線 `unavailable`。

## Implementation Contract

- **In scope**（確認設計後才開始實作）：上述 13 項設計 + 對應 `sm_integration.rs` 真實連線測試（含 **`2^32 - 1 → 0` 溢位測試**與 **WS 3 項測試**）。
- **Out of scope**：跨節點 SM resume、crash/power-loss 零遺失保證。

## Risks / Trade-offs

- [高併發下多個休眠 session 同時到期可能集中寫入 SQLite] → `drain_and_persist` 分批寫入 `offline_messages`，避免阻塞清理 task。
- [`u32` 距離檢查在 `unacked` 超過 `2^31` 時才會歧義] → 單連線 `sm_max_unacked = 1024` 遠小於 `2^31`，模 `2^32` 距離檢查數學上完全無歧義。

## Round 3 Fixes & Hardening (Items 1–10)

在完成 Round 2 實作與 `sm_probe3` 壓測後，追加以下 10 項精準修正，並由 `sm_integration.rs` 的 `n1`–`n6` 與 60-seed `s1`/`s2` 並發壓測驗證：

1. **Ack Deadline Reset & Wake (`n1`, `n2`)**：每次 `<a/>` 確認有推進進度時，重設 `ack_wait_since`（若仍有未確認則設為 `Some(Instant::now())`，清空則設為 `None`）並呼叫 `ack_notify.notify_one()`，喚醒 `writer_task` 外層與內層 space-wait 迴圈重算逾時 deadline；逾時斷線前二次檢查 `unacked_len() > 0` 與 `Instant::now() >= since + ack_timeout`。
2. **Queue Close Before Drain (`s1`, `s2`)**：`drain_writer_queues` 在 `try_recv()` 排空前先呼叫 `sm_out_rx.close()` 與 `rx.close()`，避免關機／接管視窗內漏掉新入列 stanza。
3. **Offline Catchup Deduplication on Resume (`n6`, `s1`, `s2`)**：三條 `<resume>` 成功路徑（hibernated、live takeover、retry）在 `initial_presence_sent` 為真時載入 `list_offline`，跳過已存在於 `replay`/`pending` 的 `offline_id`，其餘放入 `post_replay_queue`（保留 `offline_id: Some(id)`，僅在收到 `<a/>` 後刪除），並在 reader loop 以 `SmSession::offline_ids()` 去重，避免後續 `<presence/>` 重複投遞或訊息滯留 DB。
4. **Immediate Inbound Counting on `<enable/>` (`n3`)**：收到 `<enable/>` 當下即在 reader loop 啟用 `sm_enabled_requested` 與 `early_inbound_h: AtomicU32`（outbound 仍於 `<enabled/>` flush 後才開始計數）；該視窗內的 `<r/>` 正確回報入站 `h`，回覆經 `sm_out_tx` 保留 `offline_id`；重複 `<enable/>` 回傳 `<failed xmlns='urn:xmpp:sm:3'><unexpected-request/></failed>` 而不覆寫。
5. **Complete Byte Accounting (`n5`)**：單連線與全域 `record_active_bytes` 同步計入 `unacked_bytes`、`sm_out_bytes` 與 `post_replay_bytes`（含 space-wait 期間移入 `post_replay_queue` 的 frame），超限立刻關閉並轉存。
6. **Takeover `HandledCountTooHigh` Cleanup (`n4`)**：接管失敗（`Err(error_xml)`）時呼叫 `ctx.router.unregister` 並於 `!has_full_jid` 時補送 `unavailable`，確保 `active_sessions()` 歸零。
7. **Eviction Fallback & Maintenance Order**：`Router::dispatch_eviction` 在 channel 關閉時回傳 `Some(ev)`（不再丟棄）；`cli.rs` 將 `sm_maint_stop_tx` 與 `accept_stop_tx` 分離，確保清理 worker 等到所有連線退出且 `active_sessions() == 0 && pending_persists() == 0` 後才停止。
8. **Eviction Persistence Tracking**：`handle_eviction_batch` 以 `begin_persist()` / RAII `PersistGuard` (`end_persist()`) 包覆轉存，確保 rebind 與關機等待完整完成。
9. **Evicted Session Persistence on Hibernate**：`hibernate_session` 因上限淘汰舊 session 時，經由 `persist_evicted_sessions` 轉存離線並於離線時補送 `unavailable`。
10. **Bounded Retry on Transient Batch Errors**：`persist_session_to_offline` 對暫時性 `enqueue_offline_batch` 錯誤最多重試 3 次（初始 + 20ms + 50ms）；若仍失敗，明確記錄 `owner`、`sm_id`、`persisted_before_err` 與未寫入 `count`。

## Round 4 Fixes & Stage 3 (`ws.rs` Parity)

在 Round 3 壓測收斂後，追加以下 10 項強化與 Stage 3 WebSocket 對稱重構：

1. **Batched Offline Backlog in SM Mode (`q4`, `w2`)**：將 DB 離線補收改經獨立 `backlog_tx`/`backlog_rx`/`backlog_queue` 排程（不計入 `sm_out_bytes`，不因資料庫積壓大小斷線），隨 `<a/>` 釋放空間才逐步推入，且於 backlog 排空前優先於即時 `rx`。
2. **Guaranteed `ActiveBytesGuard` Cleanup (`q1`, `w1`)**：新增 `ActiveBytesGuard` RAII helper，涵蓋 takeover `HandledCountTooHigh`、takeover timeout 與 hibernated `HandledCountTooHigh` 等所有異常退出路徑，杜絕全域位元組計數洩漏。
3. **Separate `next_r_deadline` on Partial Ack (`q3`)**：`ack_wait_since` 僅在伺服器實際送出 `<r/>` 時設定；部分 `<a/>` 若仍有未確認則清除 `ack_wait_since` 並改設獨立 `next_r_deadline`（不被回覆客戶端 `<r/>` 的 nonza 寫入重設）。
4. **Chronological Offline + Pending Merge (`q2`)**：`merge_offline_and_pending` 依 `(created_at_ms, source_rank, original_idx)` 排序，同毫秒平手時 `pending = 0` 優先於 `offline = 1`（避免剛溢位落盤的新訊息插到較早的 `pending` 訊息之前）。
5. **Shared `dispatch_or_persist_eviction` & `PersistGuard::for_account` (`w3`, `w4`)**：統一使用 `handlers::sm::dispatch_or_persist_eviction`（包含 `handlers/message.rs` re-check 分支與 `session.rs` 所有 resume 路徑），並將 `Router` 的 `pending_persists` 細化為 per-account `pending_persists_for(&bare_jid)`（全域 `pending_persists()` 保留給關機 drain）。
6. **Retry `ResumeOutcome` Exhaustiveness**：`try_resume_prebind` 完整處理 `Resumed`、`HandledCountTooHigh`（轉存 + `unavailable` + `ActiveBytesGuard`）與 `Failed`（`dispatch_or_persist_eviction`）。
7. **Item 9 Note (`load_offline_for_resume`)**：三處 `load_offline_for_resume` 目前固定傳入 `true`，以確保未送 `<presence/>` 即遭慢速溢位的 `n6_slow_socket` 恢復時能立即補收；`resume_queued_offline_ids` 去重確保後續 `<presence/>` 不會重複投遞。
8. **Stage 3 (`ws.rs` Full Parity)**：`session.rs` 抽出共用 `try_resume_prebind` 與 `run_bound_transport`（`TransportMode::{XmlStream, WebSocket}`），`ws.rs` 移除重複迴圈並支援 `<close/>` 正常登出、異常斷線休眠、綁定前 `<resume>` 以及 **TCP ↔ WebSocket 雙向跨傳輸 resume 與 live takeover**。

## Round 5 Fixes & Hardening (Items 1–10 + WS Stress Tests)

在完成 Round 4 與 `sm_probe5` 探測後，追加以下 10 項精準修正，並由 `sm_integration.rs` 的 `r1`、`r2`、`r3`、`r5`、`r6`、`r6b`、`r7`、`r9`、`r10`、`r11` 與 60-seed `ws_s1`/`ws_s2` 並發壓測驗證：

1. **Gate Backlog Before `<enabled/>` (`r3`)**：在 `session.rs` 將 `backlog_rx`、`backlog_queue`、`deferred_live_queue` 與懶載離線分頁皆閘控於 `!sm_enable_pending`（收到 `<enable/>` 時設為 `true`，僅於 `<enabled/>` 寫出且 `sm_shared` 安裝後清除），確保管線化 `<enable/><presence/>` 不會在 `<enabled/>` 之前送出任何 `<message>` 或遺留 DB 訊息。
2. **WebSocket Ping/Pong & Fragmented Frames (`r6`, `r6b`)**：在 `ws.rs` 新增 `WsFrame`、`WsFragmentBuf`（受 `MAX_STANZA_BYTES` 限制、允許分段期間穿插控制 frame）、`read_ws_frame`、`write_ws_frame_with_timeout` 與 `write_pong_frame_with_timeout`；綁定前直接處理 Ping/Pong/Close 與分段重組，綁定後將 Ping 導向 `pong_tx` 經 `writer_task`（含主迴圈與內層 space-wait `select!`）單線程寫出，避免 frame 交錯。
3. **Standalone Well-Formed WebSocket XML Frames (`r7`)**：在 `handlers/sm.rs` 新增 `build_handled_count_too_high_error_ws()`（宣告 `xmlns:stream` 且不附尾隨 `</stream:stream>`）；在 `ws.rs` 新增 `ws_stream_error_xml` 與 `ensure_ws_xmlns`，確保每個 outbound WebSocket frame 皆為獨立良構 XML 且攜帶正確命名空間（`jabber:client`、`urn:xmpp:sm:3`、`urn:ietf:params:xml:ns:xmpp-framing`、`xmlns:stream`）。
4. **Partial Ack During Space-Wait Re-Sends `<r/>` (`r2`)**：在 `writer_task` 內層 space-wait 迴圈中，收到部分 `<a/>` 清除 `ack_wait_since` 但空間仍不足時重設 `waiting_for_ack_space = false`，立即重送 `<r/>` 並重啟 `ack_wait_since`，防止沉默客戶端永不斷線。
5. **Preserve Live-vs-Backlog Order (`r1`)**：在 `writer_task` 新增 `deferred_live_queue` / `deferred_live_bytes` 承接 space-wait 期間抵達的即時 `rx` frame，並嚴格於 `backlog_queue` 排空後才寫出（`drain_writer_queues` 同樣保持順序）。
6. **Preserve Offline Metadata & Idempotent `<delay>` (`r5`)**：新增 `offline_msg_to_sm_entry` 保留資料庫原始 `sender_jid` 與 `created_at_ms` 並套用已確認等冪的 `inject_offline_delay`，同時用於 `load_offline_for_resume` 與懶載分頁。
7. **Cursor-Based `list_offline_page` & Memory Bounding (`r9`)**：在 `store/{mod,memory,hiqlite}.rs` 新增 `Store::list_offline_page(recipient, after_id, max_count, max_bytes)` 游標分頁（`id > after_id ORDER BY id ASC`）；在 `handlers/mod.rs` 與 `handlers/presence.rs` 新增 `defer_offline_catchup` / `offline_catchup_requested` 避免初始 `<presence/>` 無上限載入；`session.rs` 將 `backlog_bytes` 與 `deferred_live_bytes` 一併計入 `record_active_bytes`。
8. **Zero-Race Hibernation Transition (`r10`)**：在 `router.rs` 新增 `begin_hibernating` / `finish_hibernating` / `wait_hibernating`（鎖內註冊 `notified_owned()` 避免遺失喚醒）；`session.rs` 以 RAII `HibernatingGuard` 包覆 `unregister_active_sm` → `hibernate_session`，`<resume>` 遇到未命中時呼叫 `wait_hibernating(previd, 500ms)` 再重試。
9. **Unified Eviction Path (Item 10)**：將 `writer_task` 中兩處直接呼叫 `persist_sessions_to_offline` 改為 `dispatch_or_persist_eviction(&writer_ctx, ev).await`。
10. **Round 4 Item 9 Kept Unchanged**：`load_offline_for_resume` 依使用者指示維持傳入 `true`，確保 `n6_slow_socket` 不需重送 `<presence/>` 即可補收，並由 `resume_queued_offline_ids` 去重防止重複投遞。

## Round 6 Fixes & Hardening (Final 3 Items)

1. **Multi-Page Backlog Takeover Ordering (`u2`, `u3`)**：
   - `load_offline_for_resume` 回傳 `ResumeOfflinePage`（含 `msgs`、`next_cursor`、`page_last_ts`、`read_failed`），所有三處 `merge_offline_and_pending` 呼叫點皆改用 `split_pending_at_page(pending, &page)`：若仍有下一頁（`next_cursor.is_some()`），僅將 `received_at_ms <= page_last_ts` 的 `pending` 與當頁離線訊息合併送出，其餘較新的項目保留在 `held_pending`；`unsent_frames` 與 `pending_presence` 亦置於 `held_unsent` / `held_presence`，直到游標讀至相應時間或 EOF 才依序釋出。
   - 若初次讀取失敗（`read_failed == true`），保留所有 `pending` 於 `held_pending`，游標設為 `Some(0)` 以便重試。
   - `held_pending`、`held_unsent`、`held_presence` 的位元組計入 `held_bytes` 並納入所有 `record_active_bytes` 計算；`drain_writer_queues` 會依序排空三者，確保中途斷線、連續接管（double takeover）或關機皆不遺失訊息。
2. **SQL-Side Byte Cap in `HiqliteStore::list_offline_page` (`u5`)**：
   - 改為兩階段 SQL 查詢：先僅查詢 `id` 與 UTF-8 位元組長度 `length(CAST(stanza_xml AS BLOB)) AS byte_len`（避免 SQLite `length(TEXT)` 計算字元數造成多位元組文字誤差），在 Rust 累加計算出不超過 `max_bytes` 的邊界（保證若存在符合條件的列，至少回傳 1 列），再以 `id > $2 AND id <= $3 LIMIT $4` 讀取實際內容。
   - 契約測試新增多位元組中文（CJK）內容驗證；`u5_hiqlite_page_bounded_memory_and_cjk` 以真實 `HiqliteStore` 驗證效能與記憶體邊界。
3. **Offline Read Failure Backoff Retry Without Clearing Cursor**：
   - `load_offline_for_resume` 與 `writer_task` 懶載分頁遇到 `list_offline_page` 錯誤時，記錄 `tracing::error!`、**保留既有游標不清空**，並設定指數退避 `offline_retry_at`（初始 `100ms`，每次加倍上限 `5s`），於 `writer_task` 的 `select!` 迴圈中排程重試，期間仍正常處理 `<a/>`、`<r/>`、WebSocket Ping/Pong 與關閉指令。
   - **退避期間即時訊息策略**：選擇**暫留於 `deferred_live_queue` 暫緩送出**（於 `next_item` 判斷中加上 `offline_retry_at.is_none()`），避免未讀出的舊離線積壓被新即時訊息插隊而破壞順序；待讀取恢復並排空 backlog 後再依序送出。

## Round 7 Fixes & Hardening (3 Final Items)

1. **Cancel-Safe WebSocket Test Reader (`tests/sm_integration.rs`)**：
   - 第六輪偶發的 WS 壓力測試遺失（`ws_s2` seed `4004`、`ws_s1` seed `3026`）真正根因為測試端 `timeout_at(end, stanzad::ws::read_text_frame(...))` 不具取消安全：逾時落在 frame 讀到一半時丟棄已讀位元組，導致 frame 邊界錯位。
   - 新增共用 `WsFrameReader` 持有內部 `Vec<u8>` 緩衝，逾時僅包單次具取消安全的 `TcpStream::read()`；所有 WS 測試共用此讀取器（含 `WsProbeClient::read`、`ws_read_until_timeout`、`r5_ws_frames` 與 `u2_ws_takeover_multi_page_with_live`），並以 `r7_ws_reader_cancel_safe_across_timeout` 驗證跨逾時分段重組。
2. **WebSocket Transport Errors Hibernate; Protocol Errors Do Not (`ws.rs`, `session.rs`)**：
   - 新增 `WsReadError::{Io, Protocol}`；`read_ws_frame` 將所有 `read_exact` I/O 錯誤（含標頭與 payload 中途的 `UnexpectedEof`）回傳為 `WsReadError::Io`（頂層標頭 `UnexpectedEof` 仍回 `Ok(None)`），並將真正的協定錯誤（長度、控制 frame、非 UTF-8、opcode、XML 格式、大小上限）回傳為 `WsReadError::Protocol`。
   - 登入前迴圈遇到 `WsReadError::Io` 直接結束，不對已斷的連線寫錯誤；綁定後在 `read_next_event_mode` 將 `Io` 轉為 `SessionReadError::Io` 觸發休眠，`Protocol` 轉為 `SessionReadError::Xml` 送出錯誤並乾淨關閉（**不休眠**）。
3. **Async `drain_writer_queues` & Bind-Reply Failure Drain (`session.rs`, `ws.rs`)**：
   - `drain_writer_queues` 改為 `async fn`：`close()` 後對 `sm_out_rx` 與 `rx` 皆改用 `while let Some(x) = ...recv().await` 排到 `None`，避免傳送端在 `close()` 前取得名額但尚未寫入時被 `try_recv()` 提早跳過；鎖 `sm_shared` 僅在兩個 `recv().await` 結束後取得，不跨 `.await` 持鎖。
   - 綁定回覆建立或寫出失敗（`session.rs`、`ws.rs` 共 4 處分支）統一呼叫共用 `abort_failed_bind`：在 `router.unregister` **之前**即取得 `PersistGuard::for_account` 涵蓋至轉存完成，以 `recv().await` 排空並轉存離線佇列，且若 `handle.has_inherited_presence()` 與 `!router.has_full_jid(full_jid)` 皆為真，建立 `inherited_presence = true` 的 `SessionState` 廣播 `unavailable`（由 `r8_ws_bind_reply_failure_persists_and_broadcasts_unavailable_on_replace` 與 `r8_ws_bind_reply_failure_fresh_login_no_spurious_unavailable` 驗證）。

## Migration Plan

無資料庫 schema 變更（沿用既有 `offline_messages` 表）。

## Open Questions

- 無。五個預設值（`1024` / `16 MiB` / `300s` / `16` / `5000ms`）已依指示採用，並新增 `sm_max_global_bytes = 256 MiB`、`sm_max_resumed_per_account = 8` 供確認。
