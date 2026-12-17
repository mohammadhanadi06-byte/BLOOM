# BLOOM API — fixed-password Student ID login
Base: `https://bloom-api.mohammadhanadi06.workers.dev`

## Authentication
- `POST /auth/login`: Owner uses `account_type: "owner"`, `email`, and `password`. Students use `account_type: "student"`, `student_id`, and `password`.
- `POST /auth/register`: closed; students cannot self-register.
- `GET /auth/me`: current signed-in account.
- There are no OTP, email-verification, first-login, password-change, password-reset, or password-recovery routes.
- Student passwords are fixed by BLOOM administration. The Worker stores only password hashes.

## Student accounts (Owner / admins with `users` permission)
- `GET /admin/students?q=&status=active|suspended`
- `POST /admin/students/bulk` with `{from,to}` (maximum 10 IDs per request). Creates missing IDs and can prepare a fixed password for legacy accounts that still have the old first-login flag. Already-established accounts are never changed.
- `POST /admin/students` with optional `{student_id,name,email}`.
- `PATCH /admin/students/:id` with `{name?,email?}`.
- `PATCH /admin/users/:id/status` to suspend or activate.
- Newly generated fixed passwords are returned once to the Owner/admin so they can be saved in the credentials Excel file. They are never stored in plaintext and cannot be retrieved from the Worker later.

## Other endpoints
Public: `GET /`, `/health`, `/universities`, `/batches`.
Content: `/semesters`, `/subjects`, `/materials`; `PUT /materials/:id/extra`.
Favorites: `GET/POST /favorites`, `DELETE /favorites/:materialId`.
Announcements: `GET/POST/PATCH/DELETE /announcements`.
Per-account sync: `GET/PUT /me/state`.
Quizzes: `/quizzes`, `/quizzes/:id`, `/quizzes/:id/questions`, `/quiz-questions/:id`, `/quizzes/:id/submit`, `/quiz-attempts`.
Admin: `GET /admin/users`, `PATCH /admin/users/:id/status`, `POST /admin/admins`, `DELETE /admin/admins/:id`.
