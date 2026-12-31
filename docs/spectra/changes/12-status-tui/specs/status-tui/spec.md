## Purpose

Provide a read-only CLI status command and interactive `ratatui` terminal dashboard (`stanzad status --tui`) that polls `/livez`, `/readyz`, and `/metrics` with RAII terminal restoration and `TestBackend` rendering tests.

## ADDED Requirements

### Requirement: Pure Prometheus metrics parsing and snapshot model
The status module SHALL parse Prometheus text exposition lines from `/metrics` into a structured `StatusSnapshot`, ignoring comment and blank lines and handling unreachable endpoints without panicking.

#### Scenario: Parse valid Prometheus text
- **WHEN** `parse_prometheus_metrics` receives `# HELP ...`, `# TYPE ...`, and metric lines such as `stanzad_ready 1`
- **THEN** comments are skipped and `stanzad_ready` is recorded with value `1`

### Requirement: TestBackend-verifiable ratatui dashboard
The `render_dashboard` function SHALL draw liveness, readiness, parsed metrics, and error status cleanly into a `ratatui::Frame` so it can be verified headlessly with `TestBackend`.

#### Scenario: Headless dashboard rendering
- **WHEN** `render_dashboard` renders a populated `StatusSnapshot` onto an 80x24 `TestBackend`
- **THEN** the rendered buffer contains the `stanzad` title, readiness state, and metric entries

### Requirement: RAII terminal restoration
Interactive `status --tui` mode SHALL wrap raw mode and alternate screen lifecycle in a `Drop` guard so exiting via `q`, error, or drop restores terminal state cleanly without using `unwrap()` or `expect()`.

#### Scenario: Non-TTY status mode prints plain summary
- **WHEN** a user invokes `stanzad status` without `--tui`
- **THEN** the command prints a plain-text status summary without enabling raw mode
