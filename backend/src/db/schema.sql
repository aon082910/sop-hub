-- SOP-Hub schema

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  name          TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'member', -- 'admin' | 'member'
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspaces (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name       TEXT NOT NULL,
  owner_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Branding for the branded PDF export (company name, accent colour, theme, logo, cover page, contents, footer).
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS brand JSONB NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS workspace_members (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role         TEXT NOT NULL DEFAULT 'member',
  PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE IF NOT EXISTS folders (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_folders_workspace ON folders(workspace_id);

CREATE TABLE IF NOT EXISTS guides (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  author_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title         TEXT NOT NULL DEFAULT 'Untitled Guide',
  description   TEXT NOT NULL DEFAULT '',
  status        TEXT NOT NULL DEFAULT 'draft', -- 'draft' | 'published'
  share_slug    TEXT UNIQUE,
  tags          TEXT[] NOT NULL DEFAULT '{}',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE guides ADD COLUMN IF NOT EXISTS folder_id UUID REFERENCES folders(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_guides_folder ON guides(folder_id);

CREATE TABLE IF NOT EXISTS steps (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  guide_id      UUID NOT NULL REFERENCES guides(id) ON DELETE CASCADE,
  position      INTEGER NOT NULL,
  title         TEXT NOT NULL DEFAULT '',
  instruction   TEXT NOT NULL DEFAULT '',
  image_path    TEXT,
  click_x_pct   REAL,
  click_y_pct   REAL,
  redacted      BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE steps ADD COLUMN IF NOT EXISTS redaction_rects JSONB NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_steps_guide_position ON steps(guide_id, position);

CREATE TABLE IF NOT EXISTS guide_chat_messages (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  guide_id   UUID NOT NULL REFERENCES guides(id) ON DELETE CASCADE,
  user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
  role       TEXT NOT NULL, -- 'user' | 'assistant'
  content    TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---- Sign-in (AoN Sign-In Spec 2.0.1) ----

-- Accounts sign in with a username or their email. The first account on a new install is
-- AUTH_USERNAME (default aon0829) with no email and no password: it is claimed with the setup code
-- from the log. An empty password_hash means "no password yet" (claim with a setup code).
ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT;
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (lower(username));

-- Browser sessions (S-SESS-*): only the SHA-256 of the cookie token is stored.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- Browser-extension tokens (S-TOK-1): "sh_" + 32 random bytes, stored as SHA-256, limited to the
-- capture routes, listed in Settings with last-used time and revocable.
CREATE TABLE IF NOT EXISTS api_tokens (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  token_hash   TEXT UNIQUE NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);

-- Server settings an admin can change (registration_enabled, S-ACCT-4).
CREATE TABLE IF NOT EXISTS app_settings (
  key   TEXT PRIMARY KEY,
  value JSONB NOT NULL
);

-- ---- Second step and single sign-on (AoN Sign-In Spec 2.0.1, sections 11 and 12) ----

-- Second step with an authenticator app (S-2FA-*): on when totp_secret is set. The secret is sealed with
-- AES-256-GCM under a key kept in its own file (SOPHUB_KEY_FILE, default /config/totp.key), never in this
-- database. totp_last_step is the step of the last accepted code (no replay). backup_codes is a JSON list
-- of SHA-256 hashes of the unused backup codes.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS backup_codes TEXT;

-- Single sign-on (S-OIDC-*): oidc_key is "<issuer>|<sub>", bound once. source is 'local' (password) or
-- 'sso' (made at its first single sign-on, password_hash '!sso': no password verifies against it).
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_key TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'local';
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oidc_key ON users (oidc_key) WHERE oidc_key IS NOT NULL;

-- How a session was made: 'password' or 'sso'. Binding single sign-on by hand needs a password session.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'password';
