# BLOOM API  (base: https://bloom-api.mohammadhanadi06.workers.dev) — JSON, `Authorization: Bearer <token>`
Public: `GET /`, `/health`, `/universities`, `/batches`
Auth: `POST /auth/register|login|verify-email|resend-verification|forgot-password|reset-password` · `GET /auth/me` · `POST /auth/change-password` · `PATCH /auth/profile` · `DELETE /auth/account`
Content (read: any approved user; write: owner/admin with `materials` permission): `/semesters`, `/subjects`, `/materials` (GET/POST/PATCH/DELETE)
**NEW** `PUT /materials/:id/extra` body `{extra:{files,videos,checklist,code}}` (materials perm; needs 0002)
Favorites: `GET/POST /favorites`, `DELETE /favorites/:materialId`
Announcements: `GET` (any user) · `POST`, **NEW `PATCH /:id`** (pin/edit), `DELETE /:id` (owner/admin). POST accepts `title` + (`body`|`text`|`message`) + (`category`|`type`) + (`is_pinned`|`pinned`); GET adds `text,type,pinned,author,createdAt`.
**NEW** `GET /me/state`, `PUT /me/state` body `{state:{...}}` (≤512 KB) — per-account theme, fonts, wallpaper style, tracker, calendar, notes, scores (needs 0003). Each student only ever reads/writes their own row.
Quizzes: `/quizzes`, `/quizzes/:id`, `/quizzes/:id/questions`, `/quiz-questions/:id`, `/quizzes/:id/submit`, `/quiz-attempts`
Admin: `GET /admin/users`, `PATCH /admin/users/:id/status`, `POST /admin/admins`, `DELETE /admin/admins/:id` · `GET /search?q=`
Errors: `{success:false,error}`; 503 "Database migration required" when a new migration is not applied yet.
