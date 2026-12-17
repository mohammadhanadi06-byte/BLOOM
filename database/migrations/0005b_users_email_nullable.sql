-- 0005b: make users.email NULLABLE. Run ONLY IF the preflight shows  email notnull = 1.
-- If email is already nullable (notnull = 0) DO NOT RUN THIS FILE - there is nothing to fix.
-- Requires 0005a first. Rebuilds the table in one batch and copies every row (ids are preserved, so
-- favorites / quiz_attempts / user_state / announcements keep pointing at the same users).
-- It assumes the columns the Worker already relies on exist (status, bio, permissions_json, email_verified, batch_id).
-- If PRAGMA table_info(users) shows a column that is not listed below, STOP and add it to both lists first.
PRAGMA defer_foreign_keys = ON;
CREATE TABLE users_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE,                       -- nullable now (UNIQUE still allows many NULLs)
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student',
  status TEXT NOT NULL DEFAULT 'pending_approval',
  bio TEXT,
  permissions_json TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0,
  batch_id INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  student_id TEXT,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  first_login_at TEXT,
  token_version INTEGER NOT NULL DEFAULT 0,
  password_changed_at TEXT
);
INSERT INTO users_new (id,name,email,password_hash,role,status,bio,permissions_json,email_verified,batch_id,created_at,student_id,must_change_password,first_login_at,token_version,password_changed_at)
  SELECT id,name,email,password_hash,role,status,bio,permissions_json,email_verified,batch_id,created_at,student_id,must_change_password,first_login_at,token_version,password_changed_at FROM users;
DROP TABLE users;
ALTER TABLE users_new RENAME TO users;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_student_id ON users(student_id) WHERE student_id IS NOT NULL;
-- sanity: row count must equal the number you saw in the preflight
SELECT COUNT(*) AS users_after_migration FROM users;
