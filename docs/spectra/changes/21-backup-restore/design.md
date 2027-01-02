# Design: 21-backup-restore

## 1. 對應 hiqlite 0.17.0 行為的關鍵設計

1. **啟用 `backup` feature 並停用內建 cron 與內建清理**：
   - `Cargo.toml` 為 `hiqlite` 加入 `"backup"` feature，並直接依賴已在 `Cargo.lock` 的 `rusqlite 0.43`（`bundled`）供還原前唯讀檢查與預先清除 FAST token。
   - `HiqliteStore` 透過共同啟動路徑 `apply_disabled_hiqlite_cron` 設定：
     - 在 `data_dir` 內以 `OpenOptions::create_new(true)` 與權限 `0600` 建立唯一暫存檔（`.stanzad-hql-cron-<pid>-<seq>.toml`，不跟隨符號連結、不使用系統暫存目錄 `TMPDIR`，結束後刪除，啟動時亦清理中斷遺留檔），供 `NodeConfig::from_toml` 解析 `backup_cron = "0 0 0 30 2 * *"`（2 月 30 日，合法 cron 語法但 `upcoming().next()` 永遠為 `None`）。
     - `backup_keep_for_local = Duration::from_secs(365 * 50 * 86400)`（約 50 年，使 `ts_threshold < TS_MIN`，停用 `hiqlite` 內建 `backup_local_cleanup`，保留清理完全由 `stanzad` 控制）。
2. **環境變數與 `.env` 防護**：
   - 因為 `NodeConfig::from_toml` 會呼叫 `dotenvy::dotenv()` 從工作目錄往上層載入 `.env`，防護必須放在 `HiqliteStore` 的共同啟動路徑（`start` 與 `start_from_backup`）：
     - 呼叫 `from_toml` 之前檢查所有 `HQL_*` 環境變數（涵蓋 `HQL_BACKUP_*`、`HQL_SECRETS_FILE`、`HQL_DANGER_RAFT_STATE_RESET` 等）。
     - 呼叫 `from_toml` 之後（不論成功或失敗）、在 `start_node`／`start_node_from_backup` 之前**再次檢查**所有 `HQL_*` 環境變數，徹底阻斷 `.env` 載入 `HQL_BACKUP_RESTORE`、`HQL_BACKUP_CRON`、`HQL_SECRETS_FILE` 等任何 `HQL_*` 變數。
   - CLI 入口（`serve`、`user add`、`user passwd`、`backup create`、`backup list`、`restore`）亦於最前端檢查環境變數以及工作目錄／上層目錄的 `.env` 是否定義 `HQL_*`，拒絕執行且不輸出變數值。
3. **60 秒重複備份偵測與單一執行控制**：
   - `BackupManager` 持有 `tokio::sync::Mutex<()>` 確保伺服器端一次只執行一個備份。
   - 執行 `client.backup()` 前先快照 `<data_dir>/state_machine/backups/` 中所有合法 `backup_node_1_<ts>.sqlite` 檔名；完成後重新掃描，若出現新檔才回報成功並回傳完整路徑與大小；若沒有新檔（觸發 hiqlite 60 秒節流）則回報 `backup_rate_limited`，附帶最新一份的檔名與 UTC 時間，CLI 以非 0 結束碼退出。
4. **管理 Socket 獨立長逾時**：
   - `AdminRequest` 新增 `BackupCreate`，`send_admin_request_with_timeout` 允許呼叫端指定逾時；`backup create` 使用獨立的 `ADMIN_BACKUP_CLIENT_READ_TIMEOUT = 600s`（10 分鐘），不沿用 `user add` 的 15 秒。逾時回傳 `Indeterminate`，CLI 明確印出「結果不明，請用 `stanzad backup list` 確認」，絕不自動重送或降級直接開庫。
   - `backup create` 走管理 socket 的權限、擁有者與失敗降級規則完全沿用 `user add`；無既有資料庫時拒絕執行，絕不建立空資料庫。
   - `--output <檔案>` 由 CLI 端執行：目標已存在時拒絕覆蓋；在目標同目錄建立 `0600` 權限暫存檔、`fsync` 後以 `hard_link` + 移除暫存檔原子落盤（不覆蓋既有檔案），並 `fsync` 上層目錄。
5. **停機還原與兩階段原子切換（`stanzad restore <備份檔> [--config <路徑>] [--yes]`）**：
   - **避免直接對正式 `data_dir` 還原**：hiqlite 把備份移到定位後、建立第一份快照前若中斷，既有 `state_machine/lock` 會讓下次啟動的 `auto-heal` 刪除資料庫並從空 Raft log 重建，導致空資料庫。因此改為工作目錄還原＋切換紀錄檔：
   - 未帶 `--yes`：不修改磁碟任何資料，對來源檔做唯讀驗證並印出將取代的內容後退出。
   - 帶 `--yes`：
     1. 檢查服務已停止（管理 socket 不可連線，且若既有 `state_machine/lock` 存在則以不建立新檔的方式 `try_lock` 確認無活體行程持有）；檢查 `data_dir`（或最近一層既有上層目錄）擁有者。
     2. 唯讀驗證來源檔（`rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY`）：`PRAGMA integrity_check == "ok"`、`_metadata` 有非空 `meta`、包含 `accounts`/`roster_items`/`offline_messages` 表、`_migrations` 的 `MAX(id) <= CURRENT_MAX_MIGRATION_ID`。
     3. **複製來源前檢查磁碟空間**（包含全新主機）：需求為 `backup_size * 3 + 32 MiB`（工作目錄內的來源副本＋還原 SQLite＋初始快照與 WAL；舊資料改採同檔案系統 `rename` 不佔額外空間）。
     4. 取得 `<data_dir>/.stanzad-switchover.lock` 獨佔鎖；若存在未完成的切換紀錄檔先完成恢復，否則清理上次中斷遺留的 `.stanzad-restore-work-*` 與 `.stanzad-hql-cron-*`（僅刪本程式命名前綴）。
     5. 在 `data_dir` 內建立 `0700` 工作目錄 `.stanzad-restore-work-<ts>-<pid>-<seq>/`，以 `0600`、`create_new` 複製來源備份至 `<work_dir>/source.sqlite` 並 `fsync`。
     6. **在可寫的 `<work_dir>/source.sqlite` 上先清除 `fast_tokens`（`DELETE FROM fast_tokens`）並 `fsync`**，確保還原出的 SQLite 與第一份 Raft 快照自始不含 FAST token。
     7. 以暫存工作目錄作為 `data_dir`（搭配臨時 loopback 連接埠）執行 `HiqliteStore::start_from_backup`（具啟動時限）、執行 `try_migrate::<Migrations>()`、初始化 `receive_seq` 底線、查詢驗證並確認 `fast_tokens` 為 0，最後正常 `shutdown()`（移除工作目錄內的 `state_machine/lock`）並刪除 `<work_dir>/source.sqlite`。**此階段任何失敗或逾時皆直接清除工作目錄，正式資料完全不變。**
     8. **切換前完整 `fsync` 新資料（斷電保護）**：因 hiqlite 0.17.0 的 SQLite 使用 `synchronous = OFF` 且正常關閉不 `fsync` 資料庫，在寫入切換紀錄檔前先確認工作目錄不含 `state_machine/lock`，並由內而外對 `logs`、`state_machine/db`、`state_machine/snapshots` 內每個檔案呼叫 `sync_all`，再依序 `fsync` 各子目錄、`state_machine/` 與工作目錄本身。任一步驟失敗即中止還原並清除工作目錄，正式資料完全不變。
     9. **切換紀錄檔與兩階段 `rename`**：
        - 原子寫入並 `fsync` `<data_dir>/.stanzad-restore-switchover.json`（含 `work_dir`、`pre_restore_dir`、`existing_items`、`staged_items`），再 `fsync(data_dir)`。
        - 第一階段：將 `existing_items`（`logs`、`state_machine/db`、`state_machine/snapshots`，以及若存在則包含舊的 `state_machine/lock` 異常結束標記）依序 `rename` 至 `pre_restore_<UTC>/`（`0700`），每步 `fsync` 來源與目標上層目錄。
        - 第二階段：將 `staged_items`（`logs`、`state_machine/db`、`state_machine/snapshots`，絕不含 `state_machine/lock`）從 `work_dir` 依序 `rename` 至正式位置，每步 `fsync` 來源與目標上層目錄。**既有的 `state_machine/backups/` 全程不動、完整保留。**
        - 第三階段：移除空的工作目錄與切換紀錄檔，並 `fsync(data_dir)`。
     10. **所有開庫入口的開機恢復**：`HiqliteStore::start`、`serve`、`user`、`backup create`、`restore` 在啟動 hiqlite 前皆取得 `.stanzad-switchover.lock` 並呼叫 `recover_or_cleanup_restore_state(data_dir)`：有紀錄檔即冪等地重跑第一至第三階段（即使恢復途中再次中斷也能接續完成），無紀錄檔則清理本程式命名的殘留工作目錄與暫存檔。
     11. 印出還原結果、舊資料 `pre_restore_*` 路徑（若有）與提醒，絕不自動刪除 `pre_restore_*`。
   - 鎖定錯誤識別新增 `is held by another live process`。

## 2. 自動備份與指標
- `Config` 新增 `[backup]`：
  - `enabled: bool`（預設 `true`）
  - `interval_hours: u64`（預設 `24`，驗證範圍 `1..=8760`）
  - `keep_days: u64`（預設 `7`，驗證範圍 `1..=3650`）
- 排程器 `spawn_backup_scheduler`：
  - 依 `list_local_backups` 最新檔案時間計算下次執行延遲；若無備份或已逾期則立即補做。
  - 失敗時記錄錯誤（不含密鑰或訊息內容）、遞增 `stanzad_backup_failures_total`，並在退避後重試，不中斷服務；關機時透過 `shutdown_rx` 結束。
  - 新備份成功後更新 `stanzad_backup_last_success_timestamp_seconds`，並執行保留清理：只刪除符合 `backup_node_1_<ts>.sqlite` 且超過 `keep_days` 的檔案，永遠保留最新一份，絕不觸碰不認得的檔案。
