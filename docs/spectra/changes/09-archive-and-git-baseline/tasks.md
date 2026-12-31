## 1. Git 基線與 Spectra 歸檔

- [x] 1.1 更新 `.gitignore` 排除 `target/`、`data/`、`*.db*`、`.DS_Store`、`._*`、`*.pem`、`*.key`；驗證：`git status` 不再追蹤編譯與暫存檔。
- [x] 1.2 [after: 1.1] 建立初始英文 git commit（subject 與 body 為英文）；驗證：`git log -1` 顯示乾淨提交且 `git status` 無未追蹤雜檔。
- [x] 1.3 [after: 1.2] 依序執行 `spectra archive` 歸檔 `01`～`08`（若 `04` 因 `4.1` 阻擋則確認狀態並保留紀錄），並確認 `spectra list --specs` 顯示主規格樹；驗證：`spectra validate --specs` 通過。
