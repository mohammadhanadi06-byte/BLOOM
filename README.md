# BLOOM — Al Neelain University · Faculty of Pharmacy · Batch 18

```
BLOOM/
├─ frontend/          index.html, config.js, manifest.webmanifest, sw.js, icons/   → GitHub Pages
├─ worker/worker.js   Cloudflare Worker API (extends your old worker; all old endpoints kept)
├─ database/          schema.sql (reference), migrations/0001..0004, README.md (how to run them)
├─ wrangler.toml      Worker + D1 binding (database_id is a PLACEHOLDER you must fill)
├─ package.json       wrangler helper scripts
├─ .github/workflows/pages.yml   publishes /frontend to GitHub Pages
├─ API.md             endpoint reference
└─ AUDIT.md           what is synced to the backend and what is still device-only
```

## 1. Upload to GitHub
1. Open https://github.com/mohammadhanadi06-byte/BLOOM → **Add file → Upload files**, drag the *contents* of this folder (keep the folders), commit to `main`.
2. **Settings → Pages → Source: GitHub Actions** (the included workflow publishes `frontend/`). Site: https://mohammadhanadi06-byte.github.io/BLOOM/
   (Alternative: Source "Deploy from a branch", folder `/frontend` is not selectable — use the workflow.)

## 2. Things only YOU can do (need your Cloudflare account)
1. Put your real D1 id in `wrangler.toml` → `database_id`.
2. `npm install` then `npx wrangler login`.
3. Secrets (never put them in files):
   `npx wrangler secret put JWT_SECRET` (required) · `RESEND_API_KEY` (email codes; without it sign-up returns 503) · `OWNER_SETUP_KEY` (optional).
   Optional variable `MAIL_FROM` (dashboard → Worker → Settings → Variables).
4. Migrations on the existing DB: follow `database/README.md` (back up first; nothing is dropped).
5. `npx wrangler deploy` → https://bloom-api.mohammadhanadi06.workers.dev
6. Check: open `https://bloom-api.mohammadhanadi06.workers.dev/health` → `{"success":true,"api":"online","database":"connected"}`.

## 3. If login still says "connection error"
- `/health` must answer in the browser. If not: Worker not deployed, wrong D1 id, or `JWT_SECRET` missing (`/auth/login` returns 500 "JWT_SECRET secret is not configured").
- Frontend reads `config.js` (`API_BASE_URL`). CORS is already `*`.
