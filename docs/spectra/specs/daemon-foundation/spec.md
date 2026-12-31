# daemon-foundation Specification

## Purpose

Establish the foundational Rust daemon workspace, platform build guards, strict configuration loading, CLI contract, injection-safe logging, observability HTTP endpoints, and two-phase graceful shutdown behavior for `stanzad`.

## Requirements

### Requirement: Workspace layout and compiler lints
The repository SHALL define a Cargo workspace containing `crates/stanzad` with both a `[lib]` target and a thin `[[bin]]` entry point, while excluding `crates/stanzad/fuzz` as an independent workspace with its own lockfile. The library and binary roots SHALL enforce `#![deny(clippy::unwrap_used, clippy::expect_used)]` and `#![recursion_limit = "256"]`.

#### Scenario: Clean workspace verification
- **WHEN** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --locked` are executed at the repository root
- **THEN** all three commands exit with status 0 without warnings or unwrap/expect violations

#### Scenario: Isolated fuzz workspace
- **WHEN** the root `Cargo.toml` is inspected
- **THEN** `crates/stanzad/fuzz` is listed in `workspace.exclude` and has its own `Cargo.toml` workspace definition

---
### Requirement: Platform build guards and aligned allocator
The repository SHALL provide `.cargo/config.toml` setting `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"`, `ac_cv_func__malloc_thread_cleanup="no"`, and `ac_cv_func__pthread_mutex_init_calloc_cb="no"`. The daemon SHALL wrap its global jemalloc allocator with cache-line alignment (64 bytes, or 128 bytes on macOS aarch64) and perform a FreeBSD-only startup check verifying malloc fork/cleanup hooks are not provided by the main binary.

#### Scenario: Platform environment flags present
- **WHEN** `.cargo/config.toml` is parsed
- **THEN** `[env]` defines `LIBSQLITE3_FLAGS`, `ac_cv_func__malloc_thread_cleanup`, and `ac_cv_func__pthread_mutex_init_calloc_cb` with the required values

#### Scenario: Aligned allocator compiles cleanly
- **WHEN** the daemon binary is compiled on the host target
- **THEN** the global allocator uses the cache-line-aligned wrapper without unsafe violations outside the allocator shim

---
### Requirement: Strict TOML configuration loading
The configuration loader SHALL parse TOML preserving field order and apply `#[serde(deny_unknown_fields)]` to every configuration struct so unknown keys are rejected before the server starts.

#### Scenario: Valid configuration accepted
- **WHEN** a user runs `stanzad check --config <valid.toml>`
- **THEN** the process exits with code `0`

#### Scenario: Unknown field rejected
- **WHEN** a user runs `stanzad check --config <unknown_field.toml>` containing an unrecognized key
- **THEN** the process writes an error message to stderr and exits with code `2`

---
### Requirement: Hand-written CLI and exit codes
The CLI SHALL parse arguments without `clap` and expose `server`, `check`, and `version` subcommands. Exit codes SHALL be `0` for normal completion, `1` for fatal runtime errors, and `2` for CLI usage or configuration errors.

#### Scenario: Version subcommand
- **WHEN** a user invokes `stanzad version`
- **THEN** the command prints the package version to stdout and exits with code `0`

#### Scenario: Invalid subcommand
- **WHEN** a user invokes `stanzad unknown-cmd`
- **THEN** the command prints usage guidance to stderr and exits with code `2`

---
### Requirement: Injection-safe logging
The logging subsystem SHALL escape ASCII control characters and Unicode line separators (`\u{2028}` and `\u{2029}`) before emitting log lines, use lossy non-blocking appender writes, and bound flush duration during shutdown.

#### Scenario: Control characters escaped
- **WHEN** a log message contains `\r`, `\n`, `\u{2028}`, or `\u{2029}`
- **THEN** the formatted output escapes those characters instead of emitting raw line breaks

---
### Requirement: Zero-dependency observability endpoints
The daemon SHALL serve `/livez`, `/readyz`, and `/metrics` over HTTP/1.1 without an external HTTP framework, enforcing a bounded concurrency semaphore and read/write timeouts.

#### Scenario: Liveness and readiness probes
- **WHEN** an HTTP client sends `GET /livez` and `GET /readyz` while the server is ready
- **THEN** both endpoints return `200 OK`

#### Scenario: Readiness drops during shutdown
- **WHEN** shutdown begins and an HTTP client sends `GET /readyz`
- **THEN** the endpoint returns `503 Service Unavailable`

#### Scenario: Metrics exposition
- **WHEN** an HTTP client sends `GET /metrics`
- **THEN** the endpoint returns `200 OK` with `text/plain` Prometheus metric lines

---
### Requirement: Signal handling and two-phase graceful shutdown
The daemon SHALL restore `SIGPIPE` to `SIG_DFL` for non-server CLI commands while keeping `SIG_IGN` in `server`, register `SIGHUP` for build-then-swap configuration reload preparation via `Live<T>`, and execute two-phase shutdown on `SIGTERM`/`SIGINT` (flip readiness to 503, run drain hooks with a deadline, then flush logs). A second `SIGTERM` SHALL skip the remaining drain wait. A panic originating inside `/hiqlite` or `/openraft` SHALL flush logs and exit immediately with status `1`.

#### Scenario: Two-phase shutdown order
- **WHEN** shutdown is triggered while a drain hook is registered
- **THEN** readiness transitions to not-ready before the drain hook runs, and log flush executes after draining completes
