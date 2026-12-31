# status-tui Specification

## Purpose

Provide a read-only CLI status command and interactive `ratatui` terminal dashboard (`stanzad status --tui`) that polls `/livez`, `/readyz`, and `/metrics` with RAII terminal restoration and `TestBackend` rendering tests.

## Requirements

### Requirement: Pure Prometheus metrics parsing and snapshot model
The status module SHALL parse Prometheus text exposition lines from `/metrics` into a structured `StatusSnapshot`, ignoring comment and blank lines and handling unreachable endpoints without panicking.

#### Scenario: Parse valid Prometheus text
- **WHEN** `parse_prometheus_metrics` receives `# HELP ...`, `# TYPE ...`, and metric lines such as `stanzad_ready 1`
- **THEN** comments are skipped and `stanzad_ready` is recorded with value `1`


<!-- @trace
source: 12-status-tui
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/message.rs
  - crates/stanzad/src/handlers/presence.rs
  - README.md
  - crates/stanzad/src/config.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/muc.rs
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/push.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: TestBackend-verifiable ratatui dashboard
The `render_dashboard` function SHALL draw liveness, readiness, parsed metrics, and error status cleanly into a `ratatui::Frame` so it can be verified headlessly with `TestBackend`.

#### Scenario: Headless dashboard rendering
- **WHEN** `render_dashboard` renders a populated `StatusSnapshot` onto an 80x24 `TestBackend`
- **THEN** the rendered buffer contains the `stanzad` title, readiness state, and metric entries


<!-- @trace
source: 12-status-tui
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/message.rs
  - crates/stanzad/src/handlers/presence.rs
  - README.md
  - crates/stanzad/src/config.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/muc.rs
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/push.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: RAII terminal restoration
Interactive `status --tui` mode SHALL wrap raw mode and alternate screen lifecycle in a `Drop` guard so exiting via `q`, error, or drop restores terminal state cleanly without using `unwrap()` or `expect()`.

#### Scenario: Non-TTY status mode prints plain summary
- **WHEN** a user invokes `stanzad status` without `--tui`
- **THEN** the command prints a plain-text status summary without enabling raw mode

<!-- @trace
source: 12-status-tui
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/message.rs
  - crates/stanzad/src/handlers/presence.rs
  - README.md
  - crates/stanzad/src/config.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/muc.rs
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/push.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->