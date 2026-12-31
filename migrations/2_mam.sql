-- Phase 2 deterministic schema for XEP-0313 MAM and XEP-0484 FAST tokens.
-- All timestamps are supplied explicitly from Rust as UTC epoch milliseconds.
-- Do NOT use CURRENT_TIMESTAMP or other non-deterministic SQL functions.

CREATE TABLE IF NOT EXISTS mam_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stanza_id TEXT NOT NULL UNIQUE,
    owner_jid TEXT NOT NULL,
    peer_jid TEXT NOT NULL,
    direction TEXT NOT NULL,
    stanza_xml TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mam_owner_ts_id
    ON mam_messages (owner_jid, created_at_ms, id);

CREATE INDEX IF NOT EXISTS idx_mam_owner_peer_ts_id
    ON mam_messages (owner_jid, peer_jid, created_at_ms, id);

CREATE TABLE IF NOT EXISTS fast_tokens (
    token_hash BLOB PRIMARY KEY NOT NULL,
    bare_jid TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fast_tokens_owner
    ON fast_tokens (bare_jid);
