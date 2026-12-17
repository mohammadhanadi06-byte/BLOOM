# BLOOM — Al Neelain University · Faculty of Pharmacy · Batch 18

## Project contents
- `frontend/` — PWA published to GitHub Pages.
- `worker/worker.js` — Cloudflare Worker API.
- `database/` — schema reference, migrations, and migration instructions.
- `wrangler.toml` — Worker and D1 binding configuration.
- `.github/workflows/pages.yml` — publishes the frontend.

## Authentication decision
BLOOM is a study-resource and progress-tracking platform. Students do not self-register. The Owner/admin creates student accounts and gives each student a Student ID and a fixed password. Students sign in with those two values and can use the app immediately. Passwords do not expire and students cannot change or recover them. There is no OTP, email verification, or password-reset flow. Student email is not required for login.

The Owner account remains separate and keeps its existing email/password credentials. The Worker never overwrites an existing Owner. Passwords are stored as PBKDF2 hashes; the credentials Excel file is the Owner's secure copy of the original passwords.

## Deploy
1. Upload the contents of this folder to `mohammadhanadi06-byte/BLOOM` and keep the folder structure.
2. In GitHub Pages, select GitHub Actions.
3. Set the real D1 `database_id` in `wrangler.toml`.
4. Configure `JWT_SECRET` in Cloudflare Worker secrets.
5. Back up the existing D1 database and follow `database/README.md`. In particular, run migration `0005b_users_email_nullable.sql` only if the preflight says `users.email` is NOT NULL.
6. Deploy the Worker, then verify `/health`.
7. Sign in as Owner and use **Student IDs → Create / prepare BLOOM001–080**. Save the generated credentials Excel securely before closing the dialog.

The Worker creates missing schema objects additively. It does not automatically create student accounts or replace permanent passwords.
