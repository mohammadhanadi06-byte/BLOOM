# BLOOM v3ii.4 — fixed Student ID login

This revision applies the final simplified authentication decision.

- Students sign in only with the admin-issued Student ID and fixed password.
- No student self-registration, OTP, email verification, forced password change, password-change screen, password reset, or recovery flow.
- Owner remains a separate account and its existing password is retained. New Owner bootstrap does not force a password change.
- The Worker no longer pre-seeds 80 student password hashes with no matching credentials file. The Owner creates/prepares BLOOM001–BLOOM080 from the dashboard; passwords are generated randomly, returned once, and can be downloaded in an Excel file.
- Existing accounts with the old `must_change_password=1` flag are assigned a newly generated fixed password only when Owner explicitly runs Create / prepare BLOOM001–080. Existing accounts already using a permanent password are not changed.
- Student password hashes remain PBKDF2 hashes; plaintext passwords are not stored in D1.
- Existing study materials, favorites, quizzes, announcements, tracker, and PWA design are retained.

Database note: if the preflight shows `users.email` is NOT NULL, migration `0005b_users_email_nullable.sql` must be reviewed against the actual table and applied after a backup.
