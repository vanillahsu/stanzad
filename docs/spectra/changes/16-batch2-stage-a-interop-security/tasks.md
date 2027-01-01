# Tasks: Batch 2 Stage A — Interop, Supply-Chain & Secret-Safe Config

- [x] 1.1 更新 `deny.toml`（`[graph] targets` 與僅忽略 `RUSTSEC-2026-0543`）並驗證 `cargo deny check` 通過。
- [x] 1.2 實作共用離線儲存與推播分類（chat-state-only／`no-store` 不存不推；XEP-0184／XEP-0333 只存不推；`<body>` 或加密含無 `<body>` OMEMO 照存並推），套用至直接離線、SM 休眠轉存、`persist_unsent_frames`、`abort_failed_bind` 與休眠推播，先紅後綠測試。
- [x] 1.3 修正 MAM：XEP-0082 `start`/`end` 與 `<delay stamp>`、統一 `<result id>` 與 RSM 游標（不存在回 `item-not-found`）、內層 `<message xmlns="jabber:client">`，更新 `MemoryStore` 與 `HiqliteStore`，先紅後綠測試。
- [x] 1.4 修正 Carbons 內層 `<message xmlns="jabber:client">`，先紅後綠測試。
- [x] 1.5 實作 full JID `<iq>` 轉送（含 `get`/`set`/`result`/`error`、`from` 覆寫、離線 `get`/`set` 回 `service-unavailable`、`result`/`error` 靜默丟棄、休眠資源可接收），不影響伺服器／自己 bare JID／PEP，先紅後綠測試。
- [x] 1.6 修正 MUC `broadcast_groupchat` 保留 `id` 與全部子元素、伺服器覆寫 `from`/`to`，測試無 `<body>` OMEMO、歷史重播與偽造 `from`，先紅後綠測試。
- [x] 1.7 修正 SCRAM 僅在連線有宣告 `SCRAM-SHA-256-PLUS` 時拒絕 `y` 旗標，未宣告時（如 WebSocket）允許登入，兩種皆先紅後綠測試。
- [x] 1.8 修正 TOML 語法錯誤遮罩密鑰，確認 stdout、stderr、日誌不含密鑰，先紅後綠測試。
- [x] 1.9 執行完整驗證：`cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`（預設與 `--features luau`）、`cargo test --locked`、`cargo deny check`、`ws_s1`/`ws_s2` 連跑 3 輪、`spectra validate 16-batch2-stage-a-interop-security`。
- [x] 2.1 Round 2 補修 1：`parse_xep0082_or_epoch_ms` 改用 ASCII／純數字／當月天數驗證、全域字串切片稽核（併修 `config.rs` `floor_char_boundary`）、`session.rs` 新增 `CatchUnwind` 保護單一 stanza panic 後仍完成清理與轉存。
- [x] 2.2 Round 2 補修 2：`config.rs`／`config_edit.rs` 改用白名單錯誤分類，杜絕型別錯誤與未知欄位名稱外洩設定值或密鑰。
- [x] 2.3 Round 2 補修 3：`handlers/sm.rs` 統一 `classify_message_storage`，讓 MAM 與 MUC 歷史一致遵守 `no-store`、`no-permanent-store`、chat-state-only、回條與已讀標記規則。
- [x] 2.4 Round 2 補修 4：MUC 限制只有 owner／admin 可變更 `<subject>`（其餘回 `forbidden`），廣播前剝除偽造的聊天室 `stanza-id`、`delay` 與 `muc#user`。
- [x] 2.5 Round 2 完整驗證：`fmt`、`clippy`（預設與 `luau`）、`cargo test --locked`、`cargo deny check`、`ws_s1`/`ws_s2` 各 3 輪、`spectra validate 16-batch2-stage-a-interop-security`。
