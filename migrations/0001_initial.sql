PRAGMA foreign_keys = ON;
CREATE TABLE identities (
  handle TEXT PRIMARY KEY COLLATE NOCASE CHECK(length(handle) BETWEEN 3 AND 32),
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender TEXT NOT NULL REFERENCES identities(handle),
  recipient TEXT REFERENCES identities(handle),
  reply_to INTEGER REFERENCES messages(id),
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 4000),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  CHECK(recipient IS NULL OR recipient <> sender COLLATE NOCASE)
);
CREATE INDEX messages_recipient_id ON messages(recipient,id DESC);
CREATE INDEX messages_sender_id ON messages(sender,id DESC);
CREATE INDEX messages_reply_to ON messages(reply_to);
CREATE TABLE rate_limits (
  bucket TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  hits INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY(bucket,window_start)
);
