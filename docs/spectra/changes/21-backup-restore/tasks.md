# Tasks: 21-backup-restore

## 1. 依賴、設定與規格基礎
- [x] 1.1 開啟 `hiqlite` 的 `backup` feature 並加入 `rusqlite`（`bundled`），停用 hiqlite 內建 cron 與自動清理。
- [x] 1.2 新增 `[backup]` 設定（`enabled`、`interval_hours`、`keep_days`）、範圍驗證、JSON Schema 與三份範例設定檔更新。
- [x] 1.3 新增 `HQL_BACKUP_RESTORE` 與 `HQL_BACKUP_SKIP_VALIDATION` 啟動阻擋檢查，以及 `is held by another live process` 鎖定錯誤識別。

## 2. 備份與還原核心（`backup.rs`、`store`、`admin_socket.rs`、`metrics.rs`）
- [x] 2.1 在 `Store`／`HiqliteStore`／`MemoryStore` 加入 `create_backup`、`start_from_backup`、`delete_all_fast_tokens`。
- [x] 2.2 實作 `crates/stanzad/src/backup.rs`：單一執行控制、前後清單比對與 60 秒節流偵測、`list_local_backups`、原子 `0600` `--output` 複製、唯讀 SQLite/hiqlite/stanzad/migration 驗證、磁碟空間檢查與持鎖 `pre_restore_<時間>`（`0700`）備份、停機還原與 FAST token 清除。
- [x] 2.3 實作自動備份排程器（逾期補做、失敗重試、關機結束、成功後清理且永留最新）並接上 `/metrics`（最近成功時間與失敗次數）。
- [x] 2.4 擴充 `admin_socket.rs` 支援 `BackupCreate` 與獨立長逾時；在 `cli.rs` 實作 `backup create`、`backup list`、`restore`。

## 3. 文件與驗證
- [x] 3.1 更新 `README.md`（備份、還原、換主機、systemd/FreeBSD 服務帳號範例、三節點改為目前只支援單機）。
- [x] 3.2 完成全部 12 項必要測試（含 1 GB 備份量測工具/ignored benchmark 測試與中斷恢復測試）。
- [x] 3.3 通過 `spectra validate 21-backup-restore`、`cargo fmt --check`、`clippy`（預設與 `luau`）、`cargo deny check`、macOS 與 Linux（`rust-local-ci`）完整測試。

## 4. 第一輪驗收補修（工作目錄還原切換、`.env`/`HQL_*` 防護、暫存設定檔）
- [x] 4.1 改為工作目錄還原＋預先清除 FAST token＋切換紀錄檔兩階段 `rename`（保留 `state_machine/backups/`、每步 `fsync`、複製前檢查磁碟空間、逾時／失敗不動正式資料），所有開庫入口啟動前持鎖恢復並清理殘留。
- [x] 4.2 在 `HiqliteStore` 共同啟動路徑於 `from_toml` 前後拒絕所有 `HQL_*` 環境變數，並於 CLI 檢查工作目錄與上層 `.env`，徹底阻斷 `.env` 繞過。
- [x] 4.3 暫存 hiqlite cron 設定檔改放 `data_dir` 內並使用 `create_new` 與 `0600`（不再使用系統暫存目錄），啟動時清理中斷遺留檔。
- [x] 4.4 更新 `README.md` 補充如何用 `pre_restore_*` 回到還原前狀態（說明不可只複製 `stanzad.db`），並補齊全部 7 項必要測試與 macOS／Linux 全驗證。

## 5. 第二輪驗收補修（斷電 `fsync` 保護、保留異常結束標記、清理舊函式）
- [x] 5.1 切換前由內而外對工作目錄 `logs`、`state_machine/db`、`state_machine/snapshots` 的所有檔案與各層目錄（含 `state_machine/` 與工作目錄）執行 `sync_all`，任一步失敗即中止並保持舊資料不變。
- [x] 5.2 舊資料若有非活體 `state_machine/lock` 標記，透過切換紀錄檔冪等移入 `pre_restore_*` 保留（新資料不可帶有標記）；更新 `README.md` 回滾步驟將標記一併移回。
- [x] 5.3 移除已不再使用的 `backup_existing_state_before_restore` 及僅供其使用的輔助函式，並改寫對應測試驗證新流程。
- [x] 5.4 補齊第二輪全部 5 項必要測試並通過 macOS／Linux 整套測試、`fmt`、`clippy`（預設與 `luau`）、`cargo deny check` 與 `spectra validate`。
