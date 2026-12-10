-- Survivor B site: accounts, roles, sessions, audit, content, stats, MCP tokens
CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,            -- admin, editor, marketing, press, reviewer
  label TEXT NOT NULL,
  rank INTEGER NOT NULL           -- higher = more power, used for "can manage" checks
);
INSERT OR IGNORE INTO roles (id,label,rank) VALUES
 ('admin','Admin',100),('editor','Editor',60),('marketing','Marketing',40),('press','Press',20),('reviewer','Reviewer',10);

CREATE TABLE IF NOT EXISTS permissions (
  role_id TEXT NOT NULL REFERENCES roles(id),
  perm TEXT NOT NULL,
  PRIMARY KEY (role_id, perm)
);
INSERT OR IGNORE INTO permissions (role_id,perm) VALUES
 ('admin','users:manage'),('admin','content:edit'),('admin','content:publish'),('admin','site:state'),('admin','stats:read'),('admin','mcp:manage'),('admin','audit:read'),('admin','media:upload'),('admin','preview:view'),
 ('editor','content:edit'),('editor','content:publish'),('editor','media:upload'),('editor','stats:read'),('editor','preview:view'),
 ('marketing','stats:read'),('marketing','mcp:manage'),('marketing','preview:view'),
 ('press','press:edit'),('press','media:upload'),('press','preview:view'),
 ('reviewer','preview:view');

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES roles(id),
  is_owner INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'invited',   -- invited, active, disabled
  invited_by TEXT REFERENCES users(id),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER
);

CREATE TABLE IF NOT EXISTS login_tokens (       -- one-time email sign-in links and invites
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  purpose TEXT NOT NULL,                        -- signin, invite
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  ua TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,
  target TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_at ON audit_log(at);

CREATE TABLE IF NOT EXISTS content (            -- replaces Bambaa KV: draft, published, history
  key TEXT PRIMARY KEY,                         -- 'draft', 'published', 'history:<ts>'
  body TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,                         -- site_public, phase, preview_mode
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);
INSERT OR IGNORE INTO settings (key,value,updated_at) VALUES ('site_public','false',0),('phase','teaser',0);

CREATE TABLE IF NOT EXISTS stats_daily (        -- cookieless, aggregated per day, no IPs stored
  day TEXT NOT NULL,                            -- YYYY-MM-DD
  dim TEXT NOT NULL,                            -- total, page, referrer, country, campaign, device
  value TEXT NOT NULL,
  views INTEGER NOT NULL DEFAULT 0,
  visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, dim, value)
);

CREATE TABLE IF NOT EXISTS stats_visitors (     -- daily-rotating salted hash, deleted after 2 days
  day TEXT NOT NULL,
  vhash TEXT NOT NULL,
  PRIMARY KEY (day, vhash)
);

CREATE TABLE IF NOT EXISTS events_daily (       -- wishlist clicks, trailer plays, signups
  day TEXT NOT NULL,
  name TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, name)
);

CREATE TABLE IF NOT EXISTS mcp_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT 'stats:read',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
