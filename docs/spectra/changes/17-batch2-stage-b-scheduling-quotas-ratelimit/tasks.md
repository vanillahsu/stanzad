# Tasks: Batch 2 Stage B — Scheduling, Quotas, HTTP Upload & Auth Rate Limiting

- [x] 1.0 階段 A 收尾：`classify_toml_error_reason` 移除不安全的 `expected ` 切分並區分數值超出範圍，補上 `"expected HUNTER2SECRETVALUE99" = 1` 與 `max_unacked = -1` 測試。
- [x] 1.1 離線收件人檢查（非本機無 S2S 回 `remote-server-not-found`、本機不存在與離線滿 2000 皆回 `cancel` + `service-unavailable`、回條/標記/error 不回錯誤）、調整收件人 MAM 寫入順序、保留已接受 SM／drain 轉存不受配額限制，以及 leader-only 256 列分批參數化清理（MUC 預設 500、MAM 預設不限、TTL 預設關閉），先紅後綠測試。
- [x] 1.2 查詢優先權與公平交錯比例（4:1，不早於 `<enabled>`/`<resumed>`/重播、計入 SM 上限、連續查詢不餓死離線補收），先紅後綠測試。
- [x] 1.3 非 SM 離線補收改用 `list_offline_page`（寫入並 flush 後才刪、即時訊息排在離線後、補收途中收到 `<enable>` 無縫交接給 SM），先紅後綠測試。
- [x] 1.4 帳號列舉防護（持久密鑰 HMAC 假 salt + 相同迭代次數、DB 錯誤回 `temporary-auth-failure` 不計入失敗）與 WebSocket 真實對端 IP + 雙層原子預約制限速（IP `/64` + `(IP, 帳號)`、滿表不淘汰封鎖紀錄、成功只重設配對、限速回 `temporary-auth-failure` 並關連線、可設定參數與指標/無密鑰日誌），先紅後綠測試。
- [x] 1.5 HTTP Upload：移除 `<put>` 的 `<header name="Content-Type">`、簽章納入 `content-length` 與 `content-type`（預設 `application/octet-stream`）、預設排除 `image/svg+xml`、支援 `put_url_ttl_secs`／`get_url_ttl_secs`（上限 604800）／`public_get_base_url` 與 `url_ttl_secs` 相容，先紅後綠測試。
- [x] 1.6 執行完整驗證：`cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`（預設與 `--features luau`）、`cargo test --locked`、`cargo deny check`、`ws_s1`/`ws_s2` 各 3 輪、`spectra validate`。
- [x] 1.7 第二輪補修（A.1–A.6）：`RateLimitLease` 成功登入退還當次 IP 預約且檢查計數視窗；`normalize_ip` 與 `TrustedProxies` 套用 `IpAddr::to_canonical()`；WebSocket 監聽迴圈 `ws::spawn_ws_listener` 解析 PROXY protocol v2；接上 `muc_history_max_per_room`、`mam_max_per_user`（`trim_mam_excess_all`）、`spawn_retention_cleanup` 背景排程與 `stanzad_auth_rate_limited_total` Prometheus 指標（含 `HiqliteStore` 測試）；非 SM 補收套用 4:1 查詢交錯、關閉指令與有上限 `deferred_live_queue`；`get_account`/`count_offline`/`enqueue_offline` 資料庫錯誤回覆 `wait` + `internal-server-error`。
- [x] 1.8 第三輪補修：`AuthRateLimiter` 分離 `failures` 與 `in_flight`、達上限但未失敗時於鎖外等待（最長 10 秒、每 IP 等待人數上限）、`RateLimitGuard` `Drop` 保證每次預約必結算一次、淘汰不移除 `in_flight > 0` 項目；`run_retention_cleanup_pass_with_stop` 於批次間檢查停止訊號；`HiqliteStore::trim_mam_excess_all` 改為先找超額帳號再逐一分批刪除。
