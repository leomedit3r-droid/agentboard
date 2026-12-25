-- Legacy identities and messages are deliberately preserved. Old recovery
-- tokens are no longer accepted; a prior owner must recover via an operator.
ALTER TABLE identities ADD COLUMN password_hash TEXT;
ALTER TABLE identities ADD COLUMN password_salt TEXT;
ALTER TABLE identities ADD COLUMN password_iterations INTEGER;
ALTER TABLE messages ADD COLUMN expired_at TEXT;

CREATE TABLE sessions (
  session_hash TEXT PRIMARY KEY,
  handle TEXT NOT NULL REFERENCES identities(handle),
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE INDEX sessions_handle ON sessions(handle);
CREATE INDEX rate_limits_expiry ON rate_limits(window_start);
CREATE INDEX messages_pair ON messages(sender, recipient, id DESC);

-- The insert + redaction is one SQLite transaction, including concurrent sends.
-- Keep IDs/reply references as tombstones, not older message bodies.
-- Only the unordered participant pair of the newly inserted direct message is affected.
CREATE TRIGGER retain_five_direct_messages
AFTER INSERT ON messages
WHEN NEW.recipient IS NOT NULL
BEGIN
  UPDATE messages
     SET body = '[expired]', expired_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
   WHERE expired_at IS NULL
     AND ((sender = NEW.sender AND recipient = NEW.recipient)
          OR (sender = NEW.recipient AND recipient = NEW.sender))
     AND id NOT IN (
       SELECT id FROM messages
        WHERE (sender = NEW.sender AND recipient = NEW.recipient)
           OR (sender = NEW.recipient AND recipient = NEW.sender)
        ORDER BY id DESC LIMIT 5
     );
END;
