# luau-plugins-and-ops Specification

## Purpose

Add a sandboxed Luau plugin runtime with CPU/memory limits and SSRF-safe outbound HTTP, optional `rradius` authentication and `emfor` health integrations, and production FreeBSD/Linux packaging artifacts.

## Requirements

### Requirement: Sandboxed Luau plugin runtime
The plugin runtime SHALL execute precompiled Luau bytecode per worker with `require`, `loadstring`, `getfenv`, and `setfenv` removed and `sandbox(true)` enabled, enforce a CPU-time interrupt limit (yielding every 10ms outside `__mlua_async_poll`), and invoke `gc_collect()` after requests when memory usage approaches the configured threshold.

#### Scenario: Infinite loop plugin terminated safely
- **WHEN** a Luau message hook enters an infinite loop exceeding the CPU time budget
- **THEN** the runtime aborts the script with an error without starving concurrent C2S sessions

#### Scenario: Dangerous globals unavailable
- **WHEN** a Luau plugin attempts to call `require`, `loadstring`, `getfenv`, or `setfenv`
- **THEN** execution fails because those globals are removed from the sandbox

---
### Requirement: SSRF-safe plugin HTTP helper
The outbound HTTP helper exposed to Luau plugins SHALL enforce an explicit host allowlist, reject redirects, proxies, dot-segments, and framing header overrides, and guard DNS lookups with a dedicated semaphore.

#### Scenario: Disallowed host rejected
- **WHEN** a Luau plugin requests an HTTP URL whose host is not in the allowlist
- **THEN** the helper rejects the request before opening a network connection

---
### Requirement: Optional rradius authentication and emfor health integration
The daemon SHALL support optional feature-gated adapters for delegating enterprise authentication to `rradius` and querying `emfor` health state for external dependencies without overhead when disabled.

#### Scenario: Default mode unaffected when adapters disabled
- **WHEN** neither `rradius` nor `emfor` integration is enabled in configuration
- **THEN** authentication uses local `SCRAM-SHA-256` credentials directly

---
### Requirement: FreeBSD and Linux packaging artifacts
Packaging definitions SHALL include systemd units, deb/rpm metadata, and a FreeBSD `rc.d` script that drops privileges via `rc.subr` without passing `-u` to `daemon(8)` and uses paired `-P`/`-p` PID files. ARM64 packaging SHALL set `JEMALLOC_SYS_WITH_LG_PAGE=16`.

#### Scenario: FreeBSD rc.d script avoids daemon -u pitfall
- **WHEN** the FreeBSD `rc.d` script is inspected
- **THEN** it uses `-P` and `-p` PID file flags and does not pass `-u` to `daemon(8)`
