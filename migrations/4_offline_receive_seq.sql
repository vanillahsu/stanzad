-- Add strict receive-order sequence column to offline_messages.
-- Deterministic backfill for existing rows: created_at_ms * 1000 + id.
-- Do NOT use CURRENT_TIMESTAMP, random(), or other non-deterministic SQL functions.

ALTER TABLE offline_messages
    ADD COLUMN receive_seq INTEGER NOT NULL DEFAULT 0;

UPDATE offline_messages
    SET receive_seq = created_at_ms * 1000 + id
    WHERE receive_seq = 0;

CREATE INDEX IF NOT EXISTS idx_offline_messages_recipient_seq
    ON offline_messages (recipient_jid, receive_seq, id);
