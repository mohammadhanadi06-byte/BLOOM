# BLOOM D1 database updates

Back up the live database before changing its schema:
```sh
npx wrangler d1 export bloom-db --remote --output bloom-db-backup.sql
```

## Preflight
Run the read-only check:
```sh
npx wrangler d1 execute bloom-db --remote --file database/preflight/00_preflight_READ_ONLY.sql
```

Confirm the `users` table columns, whether `email` is nullable, the Owner row, and existing user count. Do not run a table-rebuild migration if the listed columns do not match the real table.

## Student ID schema
Apply the additive migration if its columns are missing (skip individual ALTER statements that report duplicate columns):
```sh
npx wrangler d1 execute bloom-db --remote --file database/migrations/0005a_student_ids_additive.sql
```

If preflight reports `users.email` has `notnull = 1`, apply the nullable-email migration. It rebuilds `users` while copying all rows and preserving IDs, so first compare every real column with the migration's column list and rehearse on a backup copy. If `email` is already nullable (`notnull = 0`), do not run it.
```sh
npx wrangler d1 execute bloom-db --remote --file database/migrations/0005b_users_email_nullable.sql
```

The app needs `users.email` to allow NULL because student accounts do not require an email address. The Worker does not automatically rebuild this table.

## Other existing migrations
Use `0001` through `0004` only when their corresponding tables/columns are missing. Do not blindly apply the full migration directory to an existing database. `schema.sql` is a reference for a fresh database, not a replacement for the live database.

## Authentication behavior
Students are created by Owner/admin from the Student IDs tab. Each receives a Student ID and fixed password. No self-registration, OTP, email verification, password change, forced first-login change, password reset, or recovery flow exists. The Owner account remains separate and keeps its existing credentials.
