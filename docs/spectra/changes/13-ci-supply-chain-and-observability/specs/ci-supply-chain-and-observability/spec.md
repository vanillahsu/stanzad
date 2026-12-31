## Purpose

Enable real structured JSON logging (`logging.json = true`), add a least-privilege CI workflow with Luau and ARM64 checks, add supply-chain/license policy files (`deny.toml`, `about.toml`), and provide a commented `examples/stanzad.toml` configuration template.

## ADDED Requirements

### Requirement: Structured JSON logging output
When `logging.json` is set to `true`, the logging subsystem SHALL emit valid JSON log lines via `tracing-subscriber`'s `json` feature while preserving control-character escaping and bounded shutdown flushing.

#### Scenario: JSON log mode emits parseable JSON
- **WHEN** the JSON log formatter serializes a log event containing `\n` or `\u{2028}`
- **THEN** the emitted line parses as valid JSON and contains no raw line breaks

### Requirement: Least-privilege CI workflow
The repository SHALL include `.github/workflows/ci.yml` declaring `permissions: { contents: read }`, checking `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` (default and `--features luau`), `cargo test --locked`, `sh -n packages/freebsd/stanzad.in`, and documenting/setting `JEMALLOC_SYS_WITH_LG_PAGE=16` for ARM64 builds.

#### Scenario: CI workflow enforces quality gates and ARM64 env
- **WHEN** `.github/workflows/ci.yml` is inspected
- **THEN** it specifies `contents: read`, runs default and `luau` clippy/test gates, and sets `JEMALLOC_SYS_WITH_LG_PAGE: "16"` for ARM64

### Requirement: Supply-chain policy and example config
The repository SHALL provide `deny.toml`, `about.toml`, and a commented `examples/stanzad.toml` covering core listeners, storage, and optional Phase 2/3 sections.

#### Scenario: Policy files and example TOML present
- **WHEN** `deny.toml`, `about.toml`, and `examples/stanzad.toml` are inspected
- **THEN** `deny.toml` defines allowed SPDX licenses, `about.toml` configures license generation, and `examples/stanzad.toml` parses as valid TOML
