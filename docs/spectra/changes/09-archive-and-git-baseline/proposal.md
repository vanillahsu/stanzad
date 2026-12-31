## Why

目前 `/Users/vanilla/works/git/stanzad` 的 `.gitignore` 僅排除 `.spectra/`，且尚無初始 git commit，導致 `spectra scope` 與 `spectra drift` 無法讀取版本歷史；同時已實作並驗證完成的 `01`～`08` 尚未歸檔進 `docs/spectra/specs/` 成為主規格樹。

## What Changes

- 擴充 `.gitignore`，排除 `target/`、`data/`、`*.db`、`*.db-wal`、`*.db-shm`、`.DS_Store`、`._*` 與本機測試憑證（`*.pem`、`*.key`）。
- 檢查並建立初始英文 git commit（涵蓋 `01`～`08` 的程式碼、測試、migrations、packaging 與 Spectra changes）。
- 依序執行 `spectra archive` 將 `01`～`08` 歸檔合併進 `docs/spectra/specs/`（保留 `04` 的 Task `4.1` 實機驗收備註為後續人工確認項目）。

## Capabilities

Affected specs: none

## Impact

- 修改檔案：`.gitignore`。
- 目錄變更：`docs/spectra/specs/`（接收 `01`～`08` 合併規格）、`docs/spectra/changes/archive/`（歸檔 `01`～`08`）。
