# Tasks: Online `user add` / `user passwd` via Local Unix Domain Socket

- [x] 1.1 在 `config.rs` 與 `examples/stanzad.toml` 新增 `[admin]` 區段（`enabled`、`socket_path`、`max_connections`）與 `[auth] scram_iterations`（預設 600000，統一建帳號／改密碼／假 salt 迭代次數，既有帳號維持各自儲存值並載明升級差異說明），驗證 OS `sun_path` 長度上限（macOS/FreeBSD <= 103 bytes、Linux <= 107 bytes）並在超長錯誤中印出路徑、系統上限及修改 `admin.socket_path` 或停用 `[admin]` 的方式。
- [x] 1.2 實作 `admin_socket.rs`：確保先取得資料庫鎖定後才清理殘留 socket 並建立新 socket；於 `0700` 專用目錄內建立 Unix socket（不動全域 `umask`）、`peer_cred()` 檢查僅允許服務帳號或 root、限制同時連線數（預設 8）、建立失敗即停止啟動、僅開放 `user_add`／`user_passwd`、檢查網域與憑證、無憑證稽核日誌。
- [x] 1.3 實作 `user_passwd` 嚴格無競爭全數登出：先寫入新憑證 → 撤銷 FAST token → 遞增帳號 `auth_epoch` → 踢除本機所有線上連線並失效所有休眠 SM 工作階段（未送達訊息無損轉存離線）；部分步驟失敗時仍踢除連線並明確回報成功／失敗步驟與非 0 結束碼；登入先記下 `auth_epoch` 再讀憑證；`bind`/`resume` 在同一個 `Router` 鎖內複查 `auth_epoch` 並登記；叢集模式於 CLI 明確提示 v1 僅中斷本節點連線。
- [x] 1.4 更新 `cli.rs`：`user add`／`user passwd` 使用 `config.auth.scram_iterations` 算好 SCRAM 憑證；僅於 `NotFound`／`ConnectionRefused` 退回直連 DB，`PermissionDenied` 與已送出但無回覆（結果不明）絕不退回或重送；直連前檢查執行者 UID 與資料目錄擁有者一致；對已存在／不存在／跨網域／DB 鎖定皆回明確錯誤與非 0 結束碼。
- [x] 1.5 撰寫整合與真實執行檔 CLI 測試（15 輪競爭、`user_passwd` 無損轉存、部分失敗、實際伺服器與 CLI 情境）並通過完整驗證。
- [x] 2.1 Round 2 A.1：`admin_socket.rs` 僅在新建目錄時設定 `0o700`，絕不 `chmod` 既有目錄；既有目錄若為 symlink、非本人 UID 或含 `0o077` 權限即失敗啟動並印出現況與修復指引。
- [x] 2.2 Round 2 A.2：`Router` / `session.rs` / `admin_socket.rs` 透過 `eviction_done_tx` 等待所有被踢連線完成 `persist_unsent_frames_checked`（上限 5s，client timeout 15s），任一失敗或逾時回報 `partial_failure`。
- [x] 2.3 Round 2 A.3：抽出共用 `revoke_fast_tokens` 並於線上 admin 與離線直連 DB 的 `user passwd` 皆呼叫之。
- [x] 2.4 Round 2 A.4：`AdminCredential::to_scram` 檢查 `MAX_ITERATIONS`；`user add`/`user passwd` 印出明確成功訊息與斷線裝置數；直連 DB 鎖定失敗時隱藏 hiqlite `panicked` / `RUST_BACKTRACE` 雜訊。
