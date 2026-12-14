# Applying the database changes to your EXISTING D1 (nothing is dropped or reset)

> **Do not use `wrangler d1 migrations apply` / `npm run migrate`.** It runs every file in order, and 0002/0004 stop with "duplicate column" if the column already exists. Use the `d1 execute --file` commands below, one at a time.

Back up first:  `npx wrangler d1 export bloom-db --remote --output backup.sql`

| File | What it does | Needed? |
|---|---|---|
| 0001_baseline_if_missing.sql | `CREATE TABLE IF NOT EXISTS` only — no-op where tables exist | safe, always |
| 0002_material_extra.sql | adds `materials.extra_json` (multiple files/videos/checklist) | **yes**, if the column is missing |
| 0003_user_state.sql | new table `user_state` (per-student settings sync) | **yes** |
| 0004_users_batch.sql | adds `users.batch_id` (optional) | optional |

Check what already exists:
```
npx wrangler d1 execute bloom-db --remote --command "PRAGMA table_info(materials)"
npx wrangler d1 execute bloom-db --remote --command "PRAGMA table_info(users)"
```
Run (in order) only what is missing:
```
npx wrangler d1 execute bloom-db --remote --file database/migrations/0001_baseline_if_missing.sql
npx wrangler d1 execute bloom-db --remote --file database/migrations/0002_material_extra.sql   # skip if extra_json exists
npx wrangler d1 execute bloom-db --remote --file database/migrations/0003_user_state.sql
npx wrangler d1 execute bloom-db --remote --file database/migrations/0004_users_batch.sql      # optional; skip if batch_id exists
```
Your Worker also needs the auth columns it already used (`users.status`, `email_verified`, `permissions_json`, table `email_tokens`). If `PRAGMA table_info(users)` lacks them, tell me — they were part of your earlier auth migration, which was not in the files I received.
`schema.sql` was reconstructed from the Worker's SQL (your original schema file was not provided); use it for fresh databases only.
