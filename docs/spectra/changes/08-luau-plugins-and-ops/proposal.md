## Why

`Prosody` 之所以受到社群喜愛，很大原因是容易寫 Lua 插件；但單執行緒 Lua 缺少記憶體與 CPU 沙箱隔離，也難與企業既有認證與服務探索整合。本變更加入 **`mlua` Luau 沙箱插件**、選配 **`rradius` 認證後端**、**`emfor` 健康檢查整合**，以及 **FreeBSD Ports / `rc.d` / `deb` / `rpm` 跨平台打包**。

## What Changes

- 實作 `plugins/luau.rs`：每 worker 一顆 Luau VM、`deep_clone()` 預編譯 bytecode、移除 `require`/`loadstring`/`getfenv`/`setfenv` 後 `sandbox(true)`；CPU 時間中斷器（超時持久報錯、`10ms` 讓出但避開 `=__mlua_async_poll`）、記憶體上限與請求結束後高水位主動 `gc_collect()`；內建受 SSRF 防護（allowlist、禁 redirect/proxy/dot-segment/framing headers、獨立 DNS 信號量）的 HTTP helper，支援反垃圾訊息、防詐過濾與 Webhook。
- 實作 `auth/rradius.rs`：選配將帳號認證委派給 `rradius`（企業統一帳號），預設仍為本機 `SCRAM-SHA-256`。
- 實作 `ops/emfor.rs`：選配讀取本機 `emfor` 狀態或提供健康探測端點對接外部依賴（S3 / Push Gateway / `rradius`）。
- 新增跨平台打包定義：FreeBSD Ports / `rc.d`（`su -m` 降權，**勿對 `daemon(8)` 傳 `-u`**，雙 PID 檔 `-P`/`-p`）、`deb` / `rpm` / `systemd` unit，ARM64 打包設定 `JEMALLOC_SYS_WITH_LG_PAGE=16`。

## Capabilities

### New Capabilities

- `luau-plugins-and-ops`: Sandboxed Luau plugin runtime with CPU/memory limits and SSRF-safe HTTP client, optional `rradius` authentication backend, `emfor` health integration, and FreeBSD/Linux packaging artifacts.

### Modified Capabilities

None.

## Impact

- 依賴：`07-muc-omemo-and-s2s`。
- 新增檔案：`crates/stanzad/src/plugins/mod.rs`、`crates/stanzad/src/plugins/luau.rs`、`crates/stanzad/src/auth/rradius.rs`、`crates/stanzad/src/ops/emfor.rs`、`packages/freebsd/`、`packages/systemd/`、`packages/deb/`、`packages/rpm/`。
- 新增依賴：`mlua`（`luau` feature，按需 feature gate）。
