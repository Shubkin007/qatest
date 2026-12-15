CREATE TABLE IF NOT EXISTS planner_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL DEFAULT 0,
  initialized INTEGER NOT NULL DEFAULT 0,
  state_json TEXT NOT NULL DEFAULT '{"tasks":[],"vacations":[],"overrides":{},"chat":[]}'
);

INSERT OR IGNORE INTO planner_state (id, revision, initialized, state_json)
VALUES (1, 0, 0, '{"tasks":[],"vacations":[],"overrides":{},"chat":[]}');

CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('admin', 'editor', 'viewer')),
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_nocase ON users(lower(username));

