## Context

本變更將 `rradius` 已驗證的 Luau 沙箱、跨平台打包與電信邊緣全家桶整合模式（`rradius` + `emfor`）帶進 `stanzad`，作為 Phase 3 營運就緒的最後一塊拼圖。

## Goals / Non-Goals

**Goals:**

- 提供安全隔離的 Luau 沙箱插件執行環境（可用於反垃圾、防詐過濾、Webhook）。
- 支援選配 `rradius` 認證後端與 `emfor` 外部依賴健康整合。
- 產出符合 FreeBSD 與 Linux 實戰規範的打包與啟動腳本。

**Non-Goals:**

- 不相容任意未受限的 `Prosody` Lua C module。
- 不強制預設開啟 `rradius` 或 `emfor`（皆為選配設定）。

## Decisions

### Sandboxed Luau Runtime with Active GC and SSRF Guard

每 worker 維護一顆預編譯 bytecode `deep_clone()` 的 Luau VM，移除 `require`/`loadstring`/`getfenv`/`setfenv` 後呼叫 `sandbox(true)`。掛載僅計 CPU 時間的中斷器（超時持久報錯、`10ms` 讓出但避開 `=__mlua_async_poll`）；在請求結束且記憶體接近上限門檻時主動呼叫 `gc_collect()` 防 OOM。對外 HTTP API 強制 allowlist、禁 redirect/proxy/dot-segment/framing headers、並使用獨立 DNS 信號量。

### Optional rradius Auth and emfor Health Integration

透過 `auth.backend` 設定切換本機 `SCRAM` 或選配 `rradius` 後端，並以 `emfor` 零跳點健康狀態輔助選擇外部 S3 / Push / `rradius` 節點；所有整合皆以 trait 隔離，未啟用時零額外執行開銷。

### FreeBSD rc.d and Cross-Platform Packaging

FreeBSD `rc.d` 腳本利用 `rc.subr` 的 `su -m` 降權，**絕對不對 `daemon(8)` 傳 `-u`**，並採用雙 PID 檔（`-P` 與 `-p`）。Linux / FreeBSD `aarch64` 打包流程明確設定 `JEMALLOC_SYS_WITH_LG_PAGE=16`。

## Implementation Contract

- **In scope**：`plugins/luau.rs`、`auth/rradius.rs`、`ops/emfor.rs`、`packages/{freebsd,systemd,deb,rpm}/`。
- **Out of scope**：插件市集 UI、未沙箱化的 Lua C API。
- **Observable contract**：
  - 無窮迴圈 Luau 插件在 CPU 限時內被中斷並回報錯誤，不阻塞其他連線。
  - 插件嘗試 `require` / `loadstring` 或存取非 allowlist / 內網 IP 時被拒絕。
  - 請求結束後接近記憶體上限的 VM 會主動回收記憶體。
  - FreeBSD `rc.d` 腳本不含 `daemon -u` 且包含 `-P` / `-p` 雙 PID 檔參數。

## Risks / Trade-offs

- [Luau 沙箱中斷器在 async yield 邊界可能誤觸發] → 嚴格沿用 `rradius` 慣例避開 `=__mlua_async_poll` 並補齊回歸測試。

## Migration Plan

所有插件與整合皆為選配；現有 Phase 1–3 部署不修改設定即可照常運作。

## Open Questions

- 無。
