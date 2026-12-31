## Context

`stanzad` 的目標部署平台為 Linux 與 FreeBSD。參考 `rradius` 的維運設計，將 `tuning`（系統參數診斷）、`config schema`（單一來源結構定義）與 `config set` / `config edit`（保留註解原子寫入）整合進同一個執行檔，可大幅降低上線設定錯誤風險。

## Goals / Non-Goals

**Goals:**

- 將 OS 讀取與調優規則判定完全分離，讓所有規則都能在任何開發平台（含 macOS）跑單元測試。
- 透過 `toml_edit` 保留既有 TOML 註解與排版，任何驗證失敗都絕不覆寫原檔。
- 透過 `schemars` 從 `Config` struct 直接產生 JSON Schema，並遮罩 `secret` 預設值。

**Non-Goals:**

- `stanzad tuning` 不會自動修改系統 `sysctl`（只提供唯讀診斷與建議指令）。
- 不實作遠端設定中心或 Web UI 表單。

## Decisions

### Pure Tuning Rules Separated from OS Readers

`tuning.rs` 定義 `SystemSnapshot` 結構與純函式 `evaluate_tuning(&SystemSnapshot) -> Vec<TuningFinding>`，依 `nofile`、`somaxconn`、TCP rmem/wmem max 給出 `Ok` / `Warn` 與具體 Linux `sysctl -w` / FreeBSD `sysctl` 建議字串。OS 讀取器獨立於 `#[cfg(target_os = "...")]` 函式。

### Comment-Preserving Atomic Config Editing

`config_edit.rs` 以 `toml_edit::DocumentMut` 修改指定 dotted key（保留所有註解與順序），寫入前先以 `Config::from_toml_str` + `validate()` 驗證完整設定合法；寫檔流程為：解析 symlink 目標路徑 → 在同目錄建立暫存檔 → Unix 設權限 `0640` → `sync_all()` → 原子 `rename()`。

### Single-Source JSON Schema with Secret Redaction

為 `Config` 及子 struct 加上 `schemars::JsonSchema` derive，`stanzad config schema` 輸出 JSON Schema，並對欄位名稱含 `secret`、`password` 或 `key` 的屬性移除任何明文 default 值與加上 `x-sensitive: true`。

## Implementation Contract

- **In scope**：`tuning.rs`、`config_edit.rs`、`cli.rs` 子命令 `tuning [--json]`、`config schema`、`config set <key> <val> --config <path>`、`config edit --config <path>`。
- **Out of scope**：自動執行 `sysctl` 修改、Web 設定頁、TUI（屬於 `12-status-tui`）。
- **Observable contract**：
  - `stanzad tuning --json` 回傳合法 JSON 陣列（含 `check`、`status`、`current`、`recommended`、`hint`）。
  - `stanzad config schema` 回傳合法 JSON Schema 且不含明文 secret default。
  - `stanzad config set` 修改合法欄位後保留原檔註解且權限為 `0640`；修改非法值或未知欄位時回傳 exit code `2` 且原檔內容位元組完全不變。

## Risks / Trade-offs

- [本機 cargo cache 若無 `toml_edit` / `schemars`] → 先查快取，缺少時單獨以 `BypassSandbox: true` 拉取，或優先複用快取版本。

## Migration Plan

純新增維運子命令，不影響既有 `server` / `check` / `user` / `version`。

## Open Questions

- 無。
