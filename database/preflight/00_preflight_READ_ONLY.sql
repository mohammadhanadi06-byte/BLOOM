-- READ-ONLY. Run against the LIVE database BEFORE anything else and keep the output.
--   npx wrangler d1 export bloom-db --remote --output backup-$(date +%F).sql     <- backup first
--   npx wrangler d1 execute bloom-db --remote --file database/preflight/00_preflight_READ_ONLY.sql
-- 1) real column list. In the result, the row  name='email'  has notnull = 1 (NOT NULL) or 0 (nullable).
PRAGMA table_info(users);
-- 2) how many accounts exist and which roles/statuses
SELECT COUNT(*) AS total_users FROM users;
SELECT role, status, COUNT(*) AS n FROM users GROUP BY role, status;
-- 3) the existing Owner account(s) (never touched by the migrations)
SELECT id, name, email, role, status, created_at FROM users WHERE role = 'owner' OR LOWER(email) = 'mohammadhanadi06@gmail.com';
-- 4) any foreign keys pointing at users (matters for the rebuild in 0005b)
SELECT m.name AS tbl, f."from" AS col, f."table" AS refs FROM sqlite_master m, pragma_foreign_key_list(m.name) f WHERE m.type='table' AND f."table"='users';
-- 5) full CREATE statement of users
SELECT sql FROM sqlite_master WHERE type='table' AND name='users';
