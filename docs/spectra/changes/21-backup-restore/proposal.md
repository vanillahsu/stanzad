# Proposal: 21-backup-restore

## 背景與動機
`stanzad` 目前沒有正式的線上備份、自動定期備份與停機還原機制，且 `persistent-store` 規格原本排除 `hiqlite` 的 `backup` feature。營運端需要能在服務執行中安全產出一致性的 SQLite 備份、由 `stanzad` 自行排程與輪替保留、並在停機後（包含全新主機）以單一指令安全還原。

## 目標
1. 啟用 `hiqlite 0.17.0` 的 `backup` feature（僅單機本地備份與還原，不啟用 `s3`），並以 `MODIFIED` 規格更新 `persistent-store`。
2. 提供 CLI 指令：
   - `stanzad backup create [--config <路徑>] [--output <檔案>]`
   - `stanzad backup list [--config <路徑>]`
   - `stanzad restore <備份檔> [--config <路徑>] [--yes]`
3. 新增 `[backup]` 設定區塊（`enabled`、`interval_hours`、`keep_days`），由 `stanzad` 自行排程與保留清理，停用 `hiqlite` 內建 cron 與自動刪除。
4. 暴露備份指標於 `/metrics`，阻擋 `HQL_BACKUP_RESTORE`／`HQL_BACKUP_SKIP_VALIDATION` 環境變數，並更新 README 與範例設定檔。

## 非目標（不做）
- 多節點叢集備份／還原
- S3 物件儲存上傳
- 備份檔加密
- 帳號管理功能變更
- 封存其他 Spectra change
