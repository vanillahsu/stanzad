# Proposal: Online `user add` / `user passwd` via Local Unix Domain Socket

## Why

When `stanzad server` is running, the embedded hiqlite/SQLite store holds an exclusive lock on its data directory, so running `stanzad user add` or `stanzad user passwd` directly against the database fails with a lock error. Administrators need a safe, local-only way to create accounts and rotate passwords while the server is live without exposing any TCP admin port or sending plaintext passwords over IPC.

## What Changes

- Add an optional/default local Unix domain socket listener (`[admin] socket_path`, default in the configured runtime directory, e.g. `./data/stanzad-admin.sock`) created with mode `0600` (owner read/write only) and safe stale-socket cleanup on server startup.
- Restrict the admin socket strictly to two operations: `user_add` and `user_passwd`.
- Compute the SCRAM-SHA-256 credential (salt, iterations, stored_key, server_key) on the CLI client side so plaintext passwords never cross the socket.
- Validate that the target JID's domain equals `server.domain`.
- In `stanzad user add` / `stanzad user passwd`: try connecting to the configured Unix socket first; if the socket is unavailable, fall back to direct store access, and if the database is locked by another process, print a clear, actionable error message (never panic).

## Impact

- Affected files: `crates/stanzad/src/{config,cli}.rs`, new `crates/stanzad/src/admin_socket.rs`, `examples/stanzad.toml`, and integration tests.
- No TCP ports opened; no database schema changes.
