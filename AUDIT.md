# BLOOM implementation audit — fixed-password authentication revision

## Authentication verified in this revision
- Owner uses the existing Owner email/password account. Existing Owner rows are not overwritten. A newly bootstrapped Owner is not forced to change the initial password.
- Students use an admin-issued Student ID and fixed password. There is no self-registration.
- Owner sign-in performs additive schema setup only; it does not silently create student accounts.
- Owner/admin creates or prepares BLOOM001–BLOOM080 from the Student IDs tab in batches. Each newly created account receives a random 12-character password. Old accounts still marked as requiring first-login change are assigned a new fixed password only when the Owner explicitly runs this action. Existing permanent accounts are skipped.
- The generated credentials are shown once and downloadable as Excel/CSV. D1 stores PBKDF2 password hashes only; plaintext passwords are not stored. The Owner must retain the credentials file securely.
- Students are not forced to change passwords. Password change, first-login change, reset, recovery, OTP, and email-verification flows are removed. Student email is not required or used for login.
- Existing `must_change_password`, `first_login_at`, `token_version`, and `password_changed_at` columns may remain in D1 for compatibility with prior data; they no longer gate or alter student login.

## Database caveat
- `users.email` must permit NULL because new student accounts do not need email. Back up the database and inspect `PRAGMA table_info(users)`. If `email` is `NOT NULL`, carefully review and apply `database/migrations/0005b_users_email_nullable.sql`; do not run it if email is already nullable or if the real table has columns not included in that migration.
- The Worker adds missing auth/support columns and tables additively. It does not rebuild `users` automatically.

## Regression checks
- Worker integration tests exercise Owner login, no silent student seeding, student ID/password login, immediate access without password change, fixed password uniqueness, no self-registration, and removed password-change/reset routes.
- Frontend inline JavaScript and Worker syntax are checked with Node.
- Study materials, semester/subject navigation, favorites, quizzes, announcements, tracker, and PWA shell were retained from the supplied archive; they were not all browser-end-to-end tested in this patch.
