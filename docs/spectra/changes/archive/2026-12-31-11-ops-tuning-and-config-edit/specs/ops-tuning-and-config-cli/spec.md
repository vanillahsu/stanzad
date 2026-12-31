## Purpose

Add read-only OS tuning diagnostics (`tuning`), single-source redacted JSON Schema generation (`config schema`), and comment-preserving atomic configuration editing (`config set` / `config edit`) to the `stanzad` CLI.

## ADDED Requirements

### Requirement: Pure-rule OS tuning diagnostics
The CLI SHALL provide `stanzad tuning [--json]` separating OS metric collection (`RLIMIT_NOFILE`, `somaxconn`, TCP buffer limits) from pure evaluation rules returning `ok`/`warn` findings with platform-appropriate remediation hints.

#### Scenario: Low file descriptor limit triggers warning
- **WHEN** `evaluate_tuning` receives a snapshot with `nofile_soft = 1024`
- **THEN** the evaluator emits a warning finding recommending a higher file descriptor limit

### Requirement: Single-source JSON schema with secret redaction
The CLI SHALL expose `stanzad config schema` generating JSON Schema directly from the `Config` types while removing default secret values and marking sensitive fields (`secret`, `password`, `key`).

#### Scenario: Schema omits plaintext secret defaults
- **WHEN** `stanzad config schema` is invoked
- **THEN** stdout contains valid JSON Schema with `storage.secret_raft` and `storage.secret_api` marked sensitive and carrying no plaintext default

### Requirement: Comment-preserving atomic config editing
The CLI SHALL provide `stanzad config set <key> <value> --config <path>` (and `config edit --config <path>`) using `toml_edit` to preserve comments, validating the full config before saving, resolving symlinks, writing a temp file with mode `0640` and `sync_all`, and atomically renaming it into place.

#### Scenario: Valid edit preserves comments and invalid edit leaves file untouched
- **WHEN** `config set` updates a valid key in a commented TOML file and is then invoked with an unknown key or invalid value
- **THEN** the valid edit preserves comments and sets mode `0640`, while the invalid edit exits with code `2` and leaves the existing file byte-for-byte unchanged
