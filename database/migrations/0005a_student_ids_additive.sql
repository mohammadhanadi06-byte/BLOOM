-- 0005a: ADDITIVE ONLY. No data is changed or removed. Safe on every database.
-- Run each ALTER once; if one fails with "duplicate column name" that column already exists - skip that line.
ALTER TABLE users ADD COLUMN student_id TEXT;                       -- BLOOM001..; NULL for owner/admins/legacy email accounts
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN first_login_at TEXT;                   -- NULL = never completed first login
ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0; -- bumping it signs the account out everywhere
ALTER TABLE users ADD COLUMN password_changed_at TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_student_id ON users(student_id) WHERE student_id IS NOT NULL;

-- brute-force protection (per student-id/email key and per IP)
CREATE TABLE IF NOT EXISTS login_attempts (
  k TEXT PRIMARY KEY,
  fails INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0
);
