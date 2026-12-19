const WORKER_VERSION = "v3ii.18"; // keep equal to APP_VERSION in frontend/index.html (see DEPLOY.md)
const OWNER_EMAIL = "mohammadhanadi06@gmail.com";

const CORS_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Setup-Key",
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: CORS_HEADERS });

const isValidHttpUrl = (val) => {
  if (!val) return true;
  try {
    const u = new URL(val);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
};

/* ==================== CRYPTO & JWT HELPERS ==================== */
const te = new TextEncoder();
const toHex = (buf) =>
  Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
const fromHex = (hex) =>
  new Uint8Array((hex.match(/.{1,2}/g) || []).map((b) => parseInt(b, 16)));

const b64uEncode = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

const b64uDecode = (str) => {
  const pad = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return `pbkdf2_sha256$${toHex(salt)}$${toHex(bits)}`;
}

async function verifyPassword(password, stored) {
  if (!stored) return false;
  if (stored.startsWith("pbkdf2_sha256$")) {
    const [, saltHex, hashHex] = stored.split("$");
    const key = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: fromHex(saltHex), iterations: 100000, hash: "SHA-256" },
      key,
      256
    );
    return toHex(bits) === hashHex;
  }
  return password === stored;
}

async function signJWT(payload, secret) {
  const header = b64uEncode(te.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64uEncode(
    te.encode(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7 }))
  );
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey("raw", te.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, te.encode(data));
  return `${data}.${b64uEncode(sig)}`;
}

async function verifyJWT(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const key = await crypto.subtle.importKey("raw", te.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("HMAC", key, b64uDecode(sig), te.encode(`${header}.${body}`));
  if (!ok) return null;
  const payload = JSON.parse(new TextDecoder().decode(b64uDecode(body)));
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

/* ==================== SCHEMA & AUTH HELPERS ==================== */
async function getUserCols(db) {
  const res = await db.prepare("PRAGMA table_info(users)").all();
  return new Set((res.results || []).map((c) => c.name));
}

function normalizeUserRow(row) {
  if (!row) return null;
  const isOwner = String(row.email || "").toLowerCase() === OWNER_EMAIL.toLowerCase() || row.role === "owner";
  const role = isOwner ? "owner" : row.role === "pending" ? "student" : row.role || "student";
  const status = row.status || (row.role === "pending" ? "pending_approval" : row.role === "suspended" ? "suspended" : row.role === "rejected" ? "rejected" : "approved");
  let permissions = {};
  if (isOwner) {
    permissions = { materials: true, quizzes: true, users: true };
  } else if (role === "admin") {
    try {
      permissions = row.permissions_json ? JSON.parse(row.permissions_json) : { materials: true, quizzes: true, users: false };
    } catch {
      permissions = { materials: true, quizzes: true, users: false };
    }
  }
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    role,
    status,
    bio: row.bio || "",
    permissions,
    created_at: row.created_at,
    student_id: row.student_id || null,
    must_change_password: false,
    first_login_done: true,
    email_status: row.email ? "added" : "not_added", // the email is optional extra data only; it is never verified or used for recovery
  };
}

/* ---- student-ID auth helpers (0005a) ---- */
const STUDENT_ID_RE = /^[A-Z0-9][A-Z0-9_-]{2,19}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_BULK_PER_CALL = 10; // PBKDF2 is CPU heavy: the dashboard creates the 80 accounts in batches of 10
const FIXED_PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"; // no 0/O/1/l/I
function genStudentPassword(len = 12) {
  const out = []; const limit = 256 - (256 % FIXED_PASSWORD_ALPHABET.length);
  while (out.length < len) {
    for (const b of crypto.getRandomValues(new Uint8Array(len * 2))) {
      if (b < limit && out.length < len) out.push(FIXED_PASSWORD_ALPHABET[b % FIXED_PASSWORD_ALPHABET.length]);
    }
  }
  return out.join("");
}
const clientIp = (request) => request.headers.get("CF-Connecting-IP") || "unknown";
const RL = { userMax: 5, ipMax: 30, windowMs: 15 * 60000, lockMs: 15 * 60000 };
async function rlLockedFor(env, keys) {
  try {
    for (const [k] of keys) {
      const r = await env.DB.prepare("SELECT locked_until FROM login_attempts WHERE k = ?").bind(k).first();
      if (r && r.locked_until > Date.now()) return Math.ceil((r.locked_until - Date.now()) / 1000);
    }
  } catch (e) { if (!missingSchema(e)) throw e; }
  return 0;
}
async function rlFail(env, keys) {
  try {
    const now = Date.now();
    for (const [k, max] of keys) {
      const r = await env.DB.prepare("SELECT fails, window_start FROM login_attempts WHERE k = ?").bind(k).first();
      const fresh = !r || now - r.window_start > RL.windowMs;
      const fails = fresh ? 1 : r.fails + 1;
      await env.DB.prepare(
        `INSERT INTO login_attempts (k, fails, window_start, locked_until) VALUES (?, ?, ?, ?)
         ON CONFLICT(k) DO UPDATE SET fails = excluded.fails, window_start = excluded.window_start, locked_until = excluded.locked_until`
      ).bind(k, fails, fresh ? now : r.window_start, fails >= max ? now + RL.lockMs : 0).run();
    }
  } catch (e) { if (!missingSchema(e)) throw e; }
}
async function rlClear(env, k) { try { await env.DB.prepare("DELETE FROM login_attempts WHERE k = ?").bind(k).run(); } catch (e) { if (!missingSchema(e)) throw e; } }
const isEmailNotNullError = (e) => /NOT NULL constraint failed: users\.email/i.test(String((e && e.message) || e));
const emailNotNullResp = () => json({ success: false, error: "users.email is still NOT NULL in the database. Apply database/migrations/0005b_users_email_nullable.sql (see database/README.md)." }, 503);
const issueToken = (u, env) => signJWT({ sub: u.id, email: u.email || null, role: u.role, tv: u.token_version || 0 }, env.JWT_SECRET);
const safeEq = async (a, b) => (await sha(String(a))) === (await sha(String(b)));

/* ---- v2 helpers (added; nothing above/below was removed) ---- */
const MAX_JSON_BYTES = 512 * 1024;
const isStaff = (u) => !!u && (u.role === "owner" || u.role === "admin");
const missingSchema = (e) => /no such (table|column)/i.test(String((e && e.message) || e));
const migrationNeeded = (name) =>
  json({ success: false, error: `Database migration required: apply ${name} to the D1 database (see database/README.md).` }, 503);
// Frontend announcement shape (type / pinned / text / author / createdAt) alongside the stored columns.
function annOut(r) {
  return {
    ...r,
    text: r.body,
    type: r.category && r.category !== "general" ? r.category : "Update",
    pinned: !!r.is_pinned,
    author: r.author_name || "Admin",
    createdAt: r.created_at ? String(r.created_at).replace(" ", "T") + "Z" : r.created_at,
  };
}

function hasPerm(user, perm) {
  if (!user) return false;
  if (user.role === "owner") return true;
  if (user.role === "admin") return !!(user.permissions && user.permissions[perm]);
  return false;
}

async function authenticate(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) return null;
  const payload = await verifyJWT(token, env.JWT_SECRET);
  if (!payload || !payload.sub) return null;
  const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(payload.sub).first();
  const user = normalizeUserRow(row);
  if (!user || user.status !== "approved") return null;
  // token_version invalidates previously issued sessions when account security state changes
  if ((payload.tv || 0) !== (row.token_version || 0)) return null;
  return user;
}

function normalizeCorrectAnswer(ans) {
  const s = String(ans ?? "").trim().toUpperCase();
  if (["0", "1", "2", "3"].includes(s)) return ["A", "B", "C", "D"][Number(s)];
  if (["A", "B", "C", "D"].includes(s)) return s;
  return "A";
}

const sha = async (s) => toHex(await crypto.subtle.digest("SHA-256", te.encode(s)));


/* ---- additive setup: creates only missing schema objects; student accounts are created by Owner ---- */
const dupCol = (e) => /duplicate column name/i.test(String((e && e.message) || e));
async function addCol(env, table, col, ddl) {
  try { await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${col} ${ddl}`).run(); return true; }
  catch (e) { if (dupCol(e)) return false; throw e; }
}
async function ensureSchema(env) {
  const cols = await getUserCols(env.DB);
  const addedStatus = !cols.has("status") && (await addCol(env, "users", "status", "TEXT"));
  const want = [["student_id", "TEXT"], ["must_change_password", "INTEGER NOT NULL DEFAULT 0"], ["first_login_at", "TEXT"],
    ["token_version", "INTEGER NOT NULL DEFAULT 0"], ["password_changed_at", "TEXT"]];
  for (const [c, ddl] of want) if (!cols.has(c)) await addCol(env, "users", c, ddl);
  if (addedStatus) {
    await env.DB.prepare("UPDATE users SET status = CASE role WHEN 'pending' THEN 'pending_approval' WHEN 'suspended' THEN 'suspended' WHEN 'rejected' THEN 'rejected' ELSE 'approved' END WHERE status IS NULL").run();
  }
  await env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_student_id ON users(student_id) WHERE student_id IS NOT NULL").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS login_attempts (k TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS user_state (user_id INTEGER PRIMARY KEY, state_json TEXT NOT NULL, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS bloom_setup (k TEXT PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  try { await addCol(env, "materials", "extra_json", "TEXT"); } catch (e) { if (!missingSchema(e)) throw e; }
}
let bootDone = false;
async function bootstrapOnce(env) {
  if (bootDone) return;
  try {
    await ensureSchema(env);
    bootDone = true;
  } catch (e) {
    console.error("BLOOM additive setup could not finish:", String((e && e.message) || e));
    throw e;
  }
}

/* ==================== MAIN WORKER HANDLER ==================== */
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (!env.DB) {
      return json({ success: false, error: "Database binding DB is missing." }, 500);
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;

    try {
      /* ---------- PUBLIC HEALTH & META ---------- */
      if (method === "GET" && path === "/") {
        return json({ success: true, message: "BLOOM API is running 🌱", database: "Connected" });
      }
      if (method === "GET" && path === "/health") {
        await env.DB.prepare("SELECT 1").first();
        return json({ success: true, api: "online", database: "connected", version: WORKER_VERSION });
      }
      if (method === "GET" && path === "/version") return json({ success: true, version: WORKER_VERSION }); // lets the app warn the Owner when the deployed Worker is older than the app
      if (method === "GET" && path === "/universities") {
        const result = await env.DB.prepare("SELECT * FROM universities ORDER BY id DESC").all();
        return json({ success: true, count: result.results.length, universities: result.results });
      }
      if (method === "GET" && path === "/batches") {
        const result = await env.DB.prepare("SELECT * FROM batches ORDER BY id ASC").all();
        return json({ success: true, batches: result.results });
      }

      if (!env.JWT_SECRET) {
        return json({ success: false, error: "JWT_SECRET secret is not configured in Worker." }, 500);
      }

      /* ---------- AUTHENTICATION ---------- */
      if (method === "POST" && path === "/auth/register") {
        // Self-registration is closed: only accounts created by the Owner/admin in the dashboard can sign in.
        return json({ success: false, error: "Registration is closed. Ask your administrator for your BLOOM ID." }, 403);
      }

      if (method === "POST" && path === "/auth/login") {
        const body = await request.json().catch(() => ({}));
        const password = String(body.password || "");
        // Two separate sign-in types - never mixed:
        //   owner   -> Owner email + fixed password
        //   student -> Student ID + fixed password (email is never asked for)
        // The client sends account_type; for older clients the type is inferred from the fields/identifier.
        const anyIdent = String(body.student_id || body.identifier || body.email || "").trim();
        let type = String(body.account_type || "").toLowerCase();
        if (type !== "owner" && type !== "student") {
          type = body.student_id ? "student" : body.email ? "owner" : anyIdent.includes("@") ? "owner" : "student";
        }
        const isOwner = type === "owner";
        const ident = String(isOwner ? body.email || body.identifier || "" : body.student_id || body.identifier || "").trim();
        if (!ident || !password) {
          return json({ success: false, error: isOwner ? "Email and password are required." : "Student ID and password are required." }, 400);
        }
        if (isOwner && !ident.includes("@")) return json({ success: false, error: "Enter the email address of the Owner account." }, 400);
        if (!isOwner && ident.includes("@")) return json({ success: false, error: "Students sign in with their Student ID, not an email." }, 400);
        const idKey = "u:" + ident.toLowerCase();
        const keys = [[idKey, RL.userMax], ["ip:" + clientIp(request), RL.ipMax]];
        const wait = await rlLockedFor(env, keys);
        if (wait) return json({ success: false, error: `Too many failed attempts. Try again in ${Math.ceil(wait / 60)} minute(s).` }, 429);
        let row;
        try {
          row = isOwner
            ? await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(ident.toLowerCase()).first()
            : await env.DB.prepare("SELECT * FROM users WHERE student_id = ?").bind(ident.toUpperCase()).first();
        } catch (e) { if (missingSchema(e)) return migrationNeeded("0005a_student_ids_additive.sql"); throw e; }
        if (isOwner && row && row.student_id) row = null; // student accounts never sign in on the Owner path (also works before the student_id column exists)
        if (!row || !(await verifyPassword(password, row.password_hash))) {
          await rlFail(env, keys);
          return json({ success: false, error: isOwner ? "Invalid email or password." : "Invalid Student ID or password." }, 401);
        }

        // Upgrade legacy plaintext passwords automatically on login
        if (!String(row.password_hash || "").startsWith("pbkdf2_sha256$")) {
          const upgraded = await hashPassword(password);
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(upgraded, row.id).run();
        }

        const user = normalizeUserRow(row);
        // No email verification step exists: sign-in depends only on the password and the account status.
        if (user.status === "pending_approval") {
          return json({ success: false, error: "Your account is Pending Approval by Batch 18 administration." }, 403);
        }
        if (user.status === "rejected") {
          return json({ success: false, error: "Your batch membership request was rejected." }, 403);
        }
        if (user.status === "suspended") {
          return json({ success: false, error: "Your account has been suspended. Contact the Owner." }, 403);
        }

        if (isOwner && String(env.AUTO_SETUP || "") !== "off") await bootstrapOnce(env);
        await rlClear(env, idKey);
        const token = await issueToken({ ...user, token_version: row.token_version }, env);
        return json({ success: true, token, user });
      }

      /* ---------- OWNER BOOTSTRAP (server-side only; never overwrites an existing Owner) ---------- */
      if (method === "POST" && path === "/admin/bootstrap-owner") {
        if (!env.OWNER_SETUP_KEY || !env.OWNER_INITIAL_PASSWORD) return json({ success: false, error: "Owner bootstrap is not configured." }, 404);
        if (!(await safeEq(request.headers.get("X-Setup-Key") || "", env.OWNER_SETUP_KEY))) return json({ success: false, error: "Forbidden." }, 403);
        const existing = await env.DB.prepare("SELECT id FROM users WHERE role = 'owner' OR LOWER(email) = ?").bind(OWNER_EMAIL.toLowerCase()).first();
        if (existing) return json({ success: true, created: false, message: "An Owner account already exists; nothing was changed." });
        const ph = await hashPassword(String(env.OWNER_INITIAL_PASSWORD));
        await env.DB.prepare(
          "INSERT INTO users (name, email, password_hash, role, status, must_change_password) VALUES ('Owner', ?, ?, 'owner', 'approved', 0)"
        ).bind(OWNER_EMAIL.toLowerCase(), ph).run();
        return json({ success: true, created: true, message: "Owner created. Sign in with the Owner credentials." }, 201);
      }


      /* ---------- AUTHENTICATED ROUTES BELOW ---------- */
      const user = await authenticate(request, env);
      if (!user) {
        return json({ success: false, error: "Unauthorized. Please sign in." }, 401);
      }

      // Session restore: the app calls this when it is reopened (returns the saved account incl. the display name from D1).
      if (method === "GET" && path === "/auth/me") {
        return json({ success: true, user });
      }

      if (method === "DELETE" && path === "/auth/account") {
        if (user.role === "owner") return json({ success: false, error: "The owner account cannot be deleted." }, 403);
        if (user.student_id) return json({ success: false, error: "Student accounts are managed by your administrator." }, 403);
        const body = await request.json().catch(() => ({}));
        const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        if (!(await verifyPassword(String(body.password || ""), row.password_hash))) return json({ success: false, error: "Wrong password." }, 403);
        await env.DB.prepare("DELETE FROM user_state WHERE user_id = ?").bind(user.id).run().catch(() => {});
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE user_id = ?").bind(user.id),
          env.DB.prepare("UPDATE announcements SET created_by = NULL WHERE created_by = ?").bind(user.id),
          env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
        ]);
        return json({ success: true });
      }

      if (method === "PATCH" && path === "/auth/profile") {
        // A signed-in user edits ONLY their own display name (and bio). The target is always the token's user id:
        // student_id, email, role, status and password can never be changed from here.
        const body = await request.json().catch(() => ({}));
        let name = "";
        if (body.name !== undefined) {
          name = String(body.name || "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
          if (name.length < 2) return json({ success: false, error: "Please enter your name (at least 2 characters)." }, 400);
          if (name.length > 60) return json({ success: false, error: "The name is too long (maximum 60 characters)." }, 400);
        }
        const cols = await getUserCols(env.DB);
        if (cols.has("bio") && body.bio !== undefined) {
          await env.DB.prepare("UPDATE users SET name = COALESCE(NULLIF(?, ''), name), bio = ? WHERE id = ?")
            .bind(name, String(body.bio || "").slice(0, 500), user.id)
            .run();
        } else if (name) {
          await env.DB.prepare("UPDATE users SET name = ? WHERE id = ?").bind(name, user.id).run();
        }
        const updated = normalizeUserRow(await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first());
        return json({ success: true, user: updated });
      }

      /* ---------- ANNOUNCEMENTS ---------- */
      if (method === "GET" && path === "/announcements") {
        const res = await env.DB.prepare(
          `SELECT a.*, u.name AS author_name
           FROM announcements a
           LEFT JOIN users u ON a.created_by = u.id
           ORDER BY a.is_pinned DESC, a.created_at DESC, a.id DESC`
        ).all();
        return json({ success: true, announcements: (res.results || []).map(annOut) });
      }

      if (method === "POST" && path === "/announcements") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Admin access required." }, 403);
        }
        const body = await request.json();
        const title = String(body.title || "").trim();
        const content = String(body.body || body.text || body.message || "").trim();
        const category = String(body.category || body.type || "general").trim().slice(0, 40);
        const isPinned = body.is_pinned || body.pinned ? 1 : 0;
        const batchId = body.batch_id ? Number(body.batch_id) : null;
        if (!title || !content) return json({ success: false, error: "Title and body are required." }, 400);
        const ins = await env.DB.prepare(
          "INSERT INTO announcements (title, body, category, is_pinned, batch_id, created_by) VALUES (?, ?, ?, ?, ?, ?)"
        )
          .bind(title, content, category, isPinned, batchId, user.id)
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const annMatch = path.match(/^\/announcements\/(\d+)$/);
      if (annMatch && method === "PATCH") {
        if (!isStaff(user)) return json({ success: false, error: "Admin access required." }, 403);
        const body = await request.json().catch(() => ({}));
        const pin = body.pinned !== undefined ? body.pinned : body.is_pinned;
        const title = String(body.title || "").trim();
        const text = String(body.body || body.text || body.message || "").trim();
        const cat = String(body.category || body.type || "").trim().slice(0, 40);
        await env.DB.prepare(
          `UPDATE announcements SET
             is_pinned = CASE WHEN ? IS NULL THEN is_pinned ELSE ? END,
             title = COALESCE(NULLIF(?, ''), title),
             body = COALESCE(NULLIF(?, ''), body),
             category = COALESCE(NULLIF(?, ''), category)
           WHERE id = ?`
        ).bind(pin === undefined ? null : 1, pin ? 1 : 0, title, text, cat, Number(annMatch[1])).run();
        return json({ success: true });
      }
      if (annMatch && method === "DELETE") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Admin access required." }, 403);
        }
        await env.DB.prepare("DELETE FROM announcements WHERE id = ?").bind(Number(annMatch[1])).run();
        return json({ success: true });
      }

      /* ---------- PER-USER STATE (preferences, tracker, calendar, notes ...) ---------- */
      if (path === "/me/state" && (method === "GET" || method === "PUT")) {
        try {
          if (method === "GET") {
            const row = await env.DB.prepare("SELECT state_json, updated_at FROM user_state WHERE user_id = ?").bind(user.id).first();
            let state = null;
            try { state = row && row.state_json ? JSON.parse(row.state_json) : null; } catch { state = null; }
            return json({ success: true, state, updated_at: row ? row.updated_at : null });
          }
          const body = await request.json().catch(() => ({}));
          if (!body.state || typeof body.state !== "object" || Array.isArray(body.state)) {
            return json({ success: false, error: "state object is required." }, 400);
          }
          const txt = JSON.stringify(body.state);
          if (txt.length > MAX_JSON_BYTES) return json({ success: false, error: "State is too large." }, 413);
          await env.DB.prepare(
            `INSERT INTO user_state (user_id, state_json, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
             ON CONFLICT(user_id) DO UPDATE SET state_json = excluded.state_json, updated_at = CURRENT_TIMESTAMP`
          ).bind(user.id, txt).run();
          return json({ success: true });
        } catch (e) {
          if (missingSchema(e)) return migrationNeeded("0003_user_state.sql");
          throw e;
        }
      }

      /* ---------- SEMESTERS ---------- */
      if (method === "GET" && path === "/semesters") {
        const batchId = url.searchParams.get("batch_id");
        const res = batchId
          ? await env.DB.prepare("SELECT * FROM semesters WHERE batch_id = ? ORDER BY semester_number ASC, id ASC").bind(Number(batchId)).all()
          : await env.DB.prepare("SELECT * FROM semesters ORDER BY semester_number ASC, id ASC").all();
        return json({ success: true, semesters: res.results || [] });
      }

      if (method === "POST" && path === "/semesters") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const name = String(body.name || "").trim();
        const semNum = body.semester_number !== undefined && body.semester_number !== "" ? Number(body.semester_number) : null;
        let batchId = body.batch_id ? Number(body.batch_id) : null;
        if (!batchId) {
          const b = await env.DB.prepare("SELECT id FROM batches ORDER BY id ASC LIMIT 1").first();
          batchId = b?.id || 1;
        }
        if (!name) return json({ success: false, error: "Semester name is required." }, 400);
        const ins = await env.DB.prepare("INSERT INTO semesters (batch_id, name, semester_number) VALUES (?, ?, ?)")
          .bind(batchId, name, semNum)
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const semMatch = path.match(/^\/semesters\/(\d+)$/);
      if (semMatch && method === "PATCH") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(semMatch[1]);
        const body = await request.json();
        await env.DB.prepare("UPDATE semesters SET name = COALESCE(NULLIF(?, ''), name), semester_number = ? WHERE id = ?")
          .bind(String(body.name || "").trim(), body.semester_number !== undefined && body.semester_number !== "" ? Number(body.semester_number) : null, id)
          .run();
        return json({ success: true });
      }
      if (semMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(semMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE material_id IN (SELECT id FROM materials WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?))").bind(id),
          env.DB.prepare("DELETE FROM materials WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?))").bind(id),
          env.DB.prepare("DELETE FROM quiz_questions WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?))").bind(id),
          env.DB.prepare("DELETE FROM quizzes WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM subjects WHERE semester_id = ?").bind(id),
          env.DB.prepare("DELETE FROM semesters WHERE id = ?").bind(id),
        ]);
        return json({ success: true });
      }

      /* ---------- SUBJECTS ---------- */
      if (method === "GET" && path === "/subjects") {
        const semesterId = url.searchParams.get("semester_id");
        const res = semesterId
          ? await env.DB.prepare("SELECT * FROM subjects WHERE semester_id = ? ORDER BY id ASC").bind(Number(semesterId)).all()
          : await env.DB.prepare("SELECT * FROM subjects ORDER BY semester_id ASC, id ASC").all();
        return json({ success: true, subjects: res.results || [] });
      }

      if (method === "POST" && path === "/subjects") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const semesterId = Number(body.semester_id);
        const name = String(body.name || "").trim();
        if (!semesterId || !name) return json({ success: false, error: "semester_id and name are required." }, 400);
        if (!isValidHttpUrl(body.cover_url)) return json({ success: false, error: "Invalid cover_url." }, 400);
        const ins = await env.DB.prepare(
          `INSERT INTO subjects (semester_id, name, code, description, cover_url, arabic_name, theory_hours, practical_hours, credit_hours)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            semesterId,
            name,
            String(body.code || "").trim() || null,
            String(body.description || "").trim() || null,
            String(body.cover_url || "").trim() || null,
            String(body.arabic_name || "").trim() || null,
            Number(body.theory_hours || 0),
            Number(body.practical_hours || 0),
            Number(body.credit_hours || 0)
          )
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const subMatch = path.match(/^\/subjects\/(\d+)$/);
      if (subMatch && method === "PATCH") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(subMatch[1]);
        const body = await request.json();
        if (!isValidHttpUrl(body.cover_url)) return json({ success: false, error: "Invalid cover_url." }, 400);
        await env.DB.prepare(
          `UPDATE subjects SET
            name = COALESCE(NULLIF(?, ''), name),
            code = ?,
            description = ?,
            cover_url = ?,
            arabic_name = ?,
            theory_hours = ?,
            practical_hours = ?,
            credit_hours = ?
           WHERE id = ?`
        )
          .bind(
            String(body.name || "").trim(),
            String(body.code || "").trim() || null,
            String(body.description || "").trim() || null,
            String(body.cover_url || "").trim() || null,
            String(body.arabic_name || "").trim() || null,
            Number(body.theory_hours || 0),
            Number(body.practical_hours || 0),
            Number(body.credit_hours || 0),
            id
          )
          .run();
        return json({ success: true });
      }
      if (subMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(subMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE material_id IN (SELECT id FROM materials WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM materials WHERE subject_id = ?").bind(id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM quiz_questions WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM quizzes WHERE subject_id = ?").bind(id),
          env.DB.prepare("DELETE FROM subjects WHERE id = ?").bind(id),
        ]);
        return json({ success: true });
      }

      /* ---------- MATERIALS ---------- */
      if (method === "GET" && path === "/materials") {
        const subjectId = url.searchParams.get("subject_id");
        const res = subjectId
          ? await env.DB.prepare("SELECT * FROM materials WHERE subject_id = ? ORDER BY id ASC").bind(Number(subjectId)).all()
          : await env.DB.prepare("SELECT * FROM materials ORDER BY subject_id ASC, id ASC").all();
        return json({ success: true, materials: res.results || [] });
      }

      if (method === "POST" && path === "/materials") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const subjectId = Number(body.subject_id);
        const title = String(body.title || "").trim();
        const type = String(body.type || "lecture").trim();
        const fileUrl = String(body.file_url || "").trim();
        const videoUrl = String(body.video_url || "").trim();
        if (!subjectId || !title) return json({ success: false, error: "subject_id and title are required." }, 400);
        if (!isValidHttpUrl(fileUrl) || !isValidHttpUrl(videoUrl)) {
          return json({ success: false, error: "file_url and video_url must start with http:// or https://." }, 400);
        }
        const ins = await env.DB.prepare(
          "INSERT INTO materials (subject_id, title, type, description, file_url, video_url) VALUES (?, ?, ?, ?, ?, ?)"
        )
          .bind(subjectId, title, type, String(body.description || "").trim() || null, fileUrl || null, videoUrl || null)
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const matMatch = path.match(/^\/materials\/(\d+)$/);
      if (matMatch && method === "PATCH") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(matMatch[1]);
        const body = await request.json();
        const fileUrl = String(body.file_url || "").trim();
        const videoUrl = String(body.video_url || "").trim();
        if (!isValidHttpUrl(fileUrl) || !isValidHttpUrl(videoUrl)) {
          return json({ success: false, error: "URLs must start with http:// or https://." }, 400);
        }
        await env.DB.prepare(
          `UPDATE materials SET
            title = COALESCE(NULLIF(?, ''), title),
            type = COALESCE(NULLIF(?, ''), type),
            description = ?,
            file_url = ?,
            video_url = ?
           WHERE id = ?`
        )
          .bind(
            String(body.title || "").trim(),
            String(body.type || "").trim(),
            body.description !== undefined ? String(body.description || "").trim() || null : null,
            fileUrl || null,
            videoUrl || null,
            id
          )
          .run();
        return json({ success: true });
      }
      const matExtraMatch = path.match(/^\/materials\/(\d+)\/extra$/);
      if (matExtraMatch && method === "PUT") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json().catch(() => ({}));
        const x = body.extra && typeof body.extra === "object" ? body.extra : {};
        const clean = {
          files: Array.isArray(x.files) ? x.files : [],
          videos: Array.isArray(x.videos) ? x.videos : [],
          checklist: Array.isArray(x.checklist) ? x.checklist : [],
          code: x.code === undefined ? "" : String(x.code).slice(0, 200),
        };
        const txt = JSON.stringify(clean);
        if (txt.length > MAX_JSON_BYTES) return json({ success: false, error: "Material extras are too large." }, 413);
        try {
          const r = await env.DB.prepare("UPDATE materials SET extra_json = ? WHERE id = ?").bind(txt, Number(matExtraMatch[1])).run();
          if (r.meta && r.meta.changes === 0) return json({ success: false, error: "Material not found." }, 404);
        } catch (e) {
          if (missingSchema(e)) return migrationNeeded("0002_material_extra.sql");
          throw e;
        }
        return json({ success: true });
      }
      if (matMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(matMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE material_id = ?").bind(id),
          env.DB.prepare("DELETE FROM materials WHERE id = ?").bind(id),
        ]);
        return json({ success: true });
      }

      /* ---------- FAVORITES (NO LIKES) ---------- */
      if (method === "GET" && path === "/favorites") {
        const res = await env.DB.prepare("SELECT material_id FROM favorites WHERE user_id = ? ORDER BY created_at DESC")
          .bind(user.id)
          .all();
        return json({ success: true, material_ids: (res.results || []).map((r) => r.material_id) });
      }

      if (method === "POST" && path === "/favorites") {
        const body = await request.json();
        const materialId = Number(body.material_id);
        if (!materialId) return json({ success: false, error: "material_id is required." }, 400);
        await env.DB.prepare("INSERT OR IGNORE INTO favorites (user_id, material_id) VALUES (?, ?)")
          .bind(user.id, materialId)
          .run();
        return json({ success: true }, 201);
      }

      const favMatch = path.match(/^\/favorites\/(\d+)$/);
      if (favMatch && method === "DELETE") {
        await env.DB.prepare("DELETE FROM favorites WHERE user_id = ? AND material_id = ?")
          .bind(user.id, Number(favMatch[1]))
          .run();
        return json({ success: true });
      }

      /* ---------- QUIZZES & ATTEMPTS ---------- */
      if (method === "GET" && path === "/quizzes") {
        const res = await env.DB.prepare(
          `SELECT q.*,
            (SELECT COUNT(*) FROM quiz_questions qq WHERE qq.quiz_id = q.id) AS question_count,
            (SELECT qa.percentage FROM quiz_attempts qa WHERE qa.quiz_id = q.id AND qa.user_id = ? ORDER BY qa.submitted_at DESC LIMIT 1) AS last_percentage
           FROM quizzes q
           ORDER BY q.id DESC`
        )
          .bind(user.id)
          .all();
        return json({ success: true, quizzes: res.results || [] });
      }

      const quizMatch = path.match(/^\/quizzes\/(\d+)$/);
      if (quizMatch && method === "GET") {
        const quizId = Number(quizMatch[1]);
        const quiz = await env.DB.prepare("SELECT * FROM quizzes WHERE id = ?").bind(quizId).first();
        if (!quiz) return json({ success: false, error: "Quiz not found." }, 404);
        const includeAns = hasPerm(user, "quizzes");
        const cols = includeAns
          ? "id, quiz_id, question, option_a, option_b, option_c, option_d, correct_answer"
          : "id, quiz_id, question, option_a, option_b, option_c, option_d";
        const qRes = await env.DB.prepare(`SELECT ${cols} FROM quiz_questions WHERE quiz_id = ? ORDER BY id ASC`)
          .bind(quizId)
          .all();
        return json({ success: true, quiz, questions: qRes.results || [] });
      }

      if (method === "POST" && path === "/quizzes") {
        if (!hasPerm(user, "quizzes")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const subjectId = Number(body.subject_id);
        const title = String(body.title || "").trim();
        const questions = Array.isArray(body.questions) ? body.questions : [];
        if (!subjectId || !title || questions.length === 0) {
          return json({ success: false, error: "subject_id, title, and at least 1 question are required." }, 400);
        }
        const ins = await env.DB.prepare("INSERT INTO quizzes (subject_id, title) VALUES (?, ?)")
          .bind(subjectId, title)
          .run();
        const quizId = ins.meta?.last_row_id;
        const stmts = questions.map((q) =>
          env.DB.prepare(
            "INSERT INTO quiz_questions (quiz_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES (?, ?, ?, ?, ?, ?, ?)"
          ).bind(
            quizId,
            String(q.question || "").trim(),
            String(q.option_a || "").trim(),
            String(q.option_b || "").trim(),
            String(q.option_c || "").trim(),
            String(q.option_d || "").trim(),
            normalizeCorrectAnswer(q.correct_answer)
          )
        );
        if (stmts.length) await env.DB.batch(stmts);
        return json({ success: true, id: quizId }, 201);
      }

      const quizQAddMatch = path.match(/^\/quizzes\/(\d+)\/questions$/);
      if (quizQAddMatch && method === "POST") {
        if (!hasPerm(user, "quizzes")) return json({ success: false, error: "Permission denied." }, 403);
        const quizId = Number(quizQAddMatch[1]);
        const q = await request.json();
        if (!String(q.question || "").trim()) return json({ success: false, error: "Question text required." }, 400);
        const ins = await env.DB.prepare(
          "INSERT INTO quiz_questions (quiz_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
          .bind(
            quizId,
            String(q.question || "").trim(),
            String(q.option_a || "").trim(),
            String(q.option_b || "").trim(),
            String(q.option_c || "").trim(),
            String(q.option_d || "").trim(),
            normalizeCorrectAnswer(q.correct_answer)
          )
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const qqMatch = path.match(/^\/quiz-questions\/(\d+)$/);
      if (qqMatch && method === "DELETE") {
        if (!hasPerm(user, "quizzes")) return json({ success: false, error: "Permission denied." }, 403);
        await env.DB.prepare("DELETE FROM quiz_questions WHERE id = ?").bind(Number(qqMatch[1])).run();
        return json({ success: true });
      }

      if (quizMatch && method === "DELETE") {
        if (!hasPerm(user, "quizzes")) return json({ success: false, error: "Permission denied." }, 403);
        const quizId = Number(quizMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM quiz_attempts WHERE quiz_id = ?").bind(quizId),
          env.DB.prepare("DELETE FROM quiz_questions WHERE quiz_id = ?").bind(quizId),
          env.DB.prepare("DELETE FROM quizzes WHERE id = ?").bind(quizId),
        ]);
        return json({ success: true });
      }

      const quizSubmitMatch = path.match(/^\/quizzes\/(\d+)\/submit$/);
      if (quizSubmitMatch && method === "POST") {
        const quizId = Number(quizSubmitMatch[1]);
        const body = await request.json();
        const answers = body.answers || {};
        const qRes = await env.DB.prepare("SELECT * FROM quiz_questions WHERE quiz_id = ? ORDER BY id ASC").bind(quizId).all();
        const questions = qRes.results || [];
        if (questions.length === 0) return json({ success: false, error: "Quiz has no questions." }, 404);

        let score = 0;
        const results = questions.map((q, idx) => {
          const rawSelected = Array.isArray(answers) ? answers[idx] : answers[String(q.id)] ?? answers[idx];
          const selected = rawSelected ? normalizeCorrectAnswer(rawSelected) : null;
          const correct = normalizeCorrectAnswer(q.correct_answer);
          const isCorrect = selected === correct;
          if (isCorrect) score++;
          return { question_id: q.id, question: q.question, selected, correct, is_correct: isCorrect };
        });

        const total = questions.length;
        const percentage = Math.round((score / total) * 100);
        await env.DB.prepare(
          "INSERT INTO quiz_attempts (quiz_id, user_id, score, total_questions, percentage, answers_json) VALUES (?, ?, ?, ?, ?, ?)"
        )
          .bind(quizId, user.id, score, total, percentage, JSON.stringify(answers))
          .run();

        return json({ success: true, score, total_questions: total, percentage, results });
      }

      if (method === "GET" && path === "/quiz-attempts") {
        const res = await env.DB.prepare(
          `SELECT qa.*, q.title AS quiz_title, q.subject_id
           FROM quiz_attempts qa
           JOIN quizzes q ON qa.quiz_id = q.id
           WHERE qa.user_id = ?
           ORDER BY qa.submitted_at DESC`
        )
          .bind(user.id)
          .all();
        return json({ success: true, attempts: res.results || [] });
      }

      /* ---------- ADMIN: STUDENT ACCOUNTS (ID + fixed password) ---------- */
      if (path.startsWith("/admin/students")) {
        // Server-side check on every call: Owner always; admins only with the "users" permission. Students are rejected here.
        if (!hasPerm(user, "users")) return json({ success: false, error: "Permission denied." }, 403);
        const studentRow = async (id) => {
          const r = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
          return r && r.role === "student" && r.student_id ? r : null; // owner/admins can never be targeted here
        };
        const mkStudent = async (sid, name, email) => {
          const password = genStudentPassword();
          await env.DB.prepare(
            "INSERT INTO users (name, email, password_hash, role, status, must_change_password, student_id) VALUES (?, ?, ?, 'student', 'approved', 0, ?)"
          ).bind(name || sid, email || null, await hashPassword(password), sid).run();
          return password;
        };

        if (method === "GET" && path === "/admin/students") {
          const q = String(url.searchParams.get("q") || "").trim().toLowerCase();
          const st = String(url.searchParams.get("status") || "");
          const res = await env.DB.prepare("SELECT * FROM users WHERE student_id IS NOT NULL AND role = 'student' ORDER BY student_id ASC").all();
          let list = (res.results || []).map(normalizeUserRow);
          if (st === "active") list = list.filter((u) => u.status === "approved");
          if (st === "suspended") list = list.filter((u) => u.status === "suspended");
          if (q) list = list.filter((u) => u.student_id.toLowerCase().includes(q) || (u.name || "").toLowerCase().includes(q));
          return json({ success: true, total: list.length, students: list });
        }

        if (method === "POST" && path === "/admin/students/bulk") {
          const body = await request.json().catch(() => ({}));
          const from = Number(body.from), to = Number(body.to);
          if (!Number.isInteger(from) || !Number.isInteger(to) || from < 1 || to < from || to > 9999) return json({ success: false, error: "Invalid range." }, 400);
          if (to - from + 1 > MAX_BULK_PER_CALL) return json({ success: false, error: `At most ${MAX_BULK_PER_CALL} accounts per request.` }, 400);
          const created = [], skipped = [];
          for (let n = from; n <= to; n++) {
            const sid = "BLOOM" + String(n).padStart(3, "0");
            const existing = await env.DB.prepare("SELECT id, must_change_password FROM users WHERE student_id = ?").bind(sid).first();
            try {
              if (existing && existing.must_change_password === 1) {
                const password = genStudentPassword();
                await env.DB.prepare("UPDATE users SET password_hash = ?, must_change_password = 0, first_login_at = CURRENT_TIMESTAMP, password_changed_at = CURRENT_TIMESTAMP WHERE id = ?")
                  .bind(await hashPassword(password), existing.id).run();
                created.push({ student_id: sid, password: password });
              } else if (existing) skipped.push(sid);
              else created.push({ student_id: sid, password: await mkStudent(sid, "", null) });
            } catch (e) { if (isEmailNotNullError(e)) return emailNotNullResp(); if (missingSchema(e)) return migrationNeeded("0005a_student_ids_additive.sql"); if (/UNIQUE/i.test(String(e.message))) { skipped.push(sid); continue; } throw e; }
          }
          return json({ success: true, created, skipped }, 201); // passwords are shown ONCE here and never stored in plaintext
        }

        if (method === "POST" && path === "/admin/students") {
          const body = await request.json().catch(() => ({}));
          let sid = String(body.student_id || "").trim().toUpperCase();
          const name = String(body.name || "").trim().slice(0, 80);
          const email = String(body.email || "").trim().toLowerCase();
          if (email && (!EMAIL_RE.test(email) || email === OWNER_EMAIL.toLowerCase())) return json({ success: false, error: "Invalid email." }, 400);
          if (!sid) {
            const r = await env.DB.prepare("SELECT MAX(CAST(SUBSTR(student_id, 6) AS INTEGER)) AS m FROM users WHERE student_id GLOB 'BLOOM[0-9]*'").first();
            sid = "BLOOM" + String((r && r.m ? r.m : 0) + 1).padStart(3, "0");
          }
          if (!STUDENT_ID_RE.test(sid)) return json({ success: false, error: "ID must be 3-20 letters/digits (e.g. BLOOM081)." }, 400);
          if (await env.DB.prepare("SELECT id FROM users WHERE student_id = ?").bind(sid).first()) return json({ success: false, error: "That ID already exists." }, 409);
          if (email && (await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ?").bind(email).first())) return json({ success: false, error: "That email is already used." }, 409);
          try {
            const password = await mkStudent(sid, name, email);
            return json({ success: true, created: [{ student_id: sid, password, name: name || null }] }, 201);
          } catch (e) { if (isEmailNotNullError(e)) return emailNotNullResp(); if (missingSchema(e)) return migrationNeeded("0005a_student_ids_additive.sql"); throw e; }
        }

        const stMatch = path.match(/^\/admin\/students\/(\d+)$/);
        if (stMatch && method === "PATCH") {
          const target = await studentRow(Number(stMatch[1]));
          if (!target) return json({ success: false, error: "Student account not found." }, 404);
          const body = await request.json().catch(() => ({}));
          const sets = [], vals = [];
          if (body.name !== undefined) { sets.push("name = ?"); vals.push(String(body.name || "").trim().slice(0, 80) || target.student_id); }
          if (body.email !== undefined) {
            const email = String(body.email || "").trim().toLowerCase();
            if (email) {
              if (!EMAIL_RE.test(email) || email === OWNER_EMAIL.toLowerCase()) return json({ success: false, error: "Invalid email." }, 400);
              if (await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ? AND id <> ?").bind(email, target.id).first()) return json({ success: false, error: "That email is already used." }, 409);
            }
            sets.push("email = ?"); vals.push(email || null);
          }
          if (!sets.length) return json({ success: false, error: "Nothing to update." }, 400);
          try { await env.DB.prepare(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, target.id).run(); }
          catch (e) { if (isEmailNotNullError(e)) return emailNotNullResp(); throw e; }
          return json({ success: true });
        }
        return json({ success: false, error: "Route not found" }, 404);
      }

      /* ---------- ADMIN USER & ROLE MANAGEMENT ---------- */
      if (method === "GET" && path === "/admin/users") {
        if (user.role !== "owner" && !hasPerm(user, "users")) {
          return json({ success: false, error: "Permission denied." }, 403);
        }
        const res = await env.DB.prepare("SELECT * FROM users ORDER BY created_at DESC").all();
        return json({ success: true, users: (res.results || []).map(normalizeUserRow) });
      }

      const userStatusMatch = path.match(/^\/admin\/users\/(\d+)\/status$/);
      if (userStatusMatch && method === "PATCH") {
        if (!hasPerm(user, "users")) return json({ success: false, error: "Permission denied." }, 403);
        const targetId = Number(userStatusMatch[1]);
        const target = normalizeUserRow(await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(targetId).first());
        if (!target || target.role === "owner") {
          return json({ success: false, error: "Cannot modify owner account." }, 403);
        }
        if (target.role === "admin" && user.role !== "owner") {
          return json({ success: false, error: "Only the Owner can change an Admin's status." }, 403);
        }
        const body = await request.json();
        const status = String(body.status || "");
        if (!["approved", "pending_approval", "rejected", "suspended"].includes(status)) {
          return json({ success: false, error: "Invalid status." }, 400);
        }
        const cols = await getUserCols(env.DB);
        if (cols.has("status")) {
          await env.DB.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, targetId).run();
        } else {
          const fallbackRole =
            status === "approved" ? "student" : status === "pending_approval" ? "pending" : status;
          await env.DB.prepare("UPDATE users SET role = ? WHERE id = ?").bind(fallbackRole, targetId).run();
        }
        return json({ success: true });
      }

      if (method === "POST" && path === "/admin/admins") {
        // Owner promotes an existing student (found by ID NUM) to Admin. No email is involved: the admin keeps signing in with ID NUM + password.
        if (user.role !== "owner") return json({ success: false, error: "Owner access required." }, 403);
        const body = await request.json().catch(() => ({}));
        const sid = String(body.student_id || "").trim().toUpperCase();
        if (!sid || sid.includes("@")) return json({ success: false, error: "Enter the student's ID NUM (for example BLOOM005)." }, 400);
        const name = String(body.name || "").replace(/\s+/g, " ").trim();
        if (name && (name.length < 2 || name.length > 60)) return json({ success: false, error: "The student name must be 2-60 characters." }, 400);
        const p = body.permissions || { materials: true, quizzes: true, users: false };
        const permissions = { materials: !!p.materials, quizzes: !!p.quizzes, users: !!p.users };
        let target;
        try { target = await env.DB.prepare("SELECT * FROM users WHERE student_id = ?").bind(sid).first(); }
        catch (e) { if (missingSchema(e)) return migrationNeeded("0005a_student_ids_additive.sql"); throw e; }
        if (!target) return json({ success: false, error: `No student found with ID ${sid}. Create the Student ID first (Student IDs tab).` }, 404);
        const t = normalizeUserRow(target);
        if (t.role === "owner") return json({ success: false, error: "The Owner account cannot be changed here." }, 400);
        if (t.status !== "approved") return json({ success: false, error: `This account is ${t.status.replace("_", " ")}. Activate it before making it an Admin.` }, 409);
        const cols = await getUserCols(env.DB);
        const sets = ["role = 'admin'"], vals = [];
        if (cols.has("permissions_json")) { sets.push("permissions_json = ?"); vals.push(JSON.stringify(permissions)); }
        if (name) { sets.push("name = ?"); vals.push(name); }
        await env.DB.prepare(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, target.id).run();
        return json({ success: true, student_id: sid, name: name || t.name });
      }

      const revokeAdminMatch = path.match(/^\/admin\/admins\/(\d+)$/);
      if (revokeAdminMatch && method === "DELETE") {
        if (user.role !== "owner") return json({ success: false, error: "Owner access required." }, 403);
        const targetId = Number(revokeAdminMatch[1]);
        const cols = await getUserCols(env.DB);
        if (cols.has("permissions_json")) {
          await env.DB.prepare("UPDATE users SET role = 'student', permissions_json = NULL WHERE id = ? AND role = 'admin'")
            .bind(targetId)
            .run();
        } else {
          await env.DB.prepare("UPDATE users SET role = 'student' WHERE id = ? AND role = 'admin'")
            .bind(targetId)
            .run();
        }
        return json({ success: true });
      }

      /* ---------- SEARCH ---------- */
      if (method === "GET" && path === "/search") {
        const q = `%${String(url.searchParams.get("q") || "").trim()}%`;
        const [sems, subs, mats, qzs, anns] = await Promise.all([
          env.DB.prepare("SELECT id, name, semester_number FROM semesters WHERE name LIKE ? LIMIT 20").bind(q).all(),
          env.DB.prepare("SELECT id, semester_id, name, code, arabic_name FROM subjects WHERE name LIKE ? OR code LIKE ? OR arabic_name LIKE ? LIMIT 30").bind(q, q, q).all(),
          env.DB.prepare("SELECT id, subject_id, title, type FROM materials WHERE title LIKE ? OR description LIKE ? LIMIT 40").bind(q, q).all(),
          env.DB.prepare("SELECT id, subject_id, title FROM quizzes WHERE title LIKE ? LIMIT 20").bind(q).all(),
          env.DB.prepare("SELECT id, title, category, created_at FROM announcements WHERE title LIKE ? OR body LIKE ? LIMIT 15").bind(q, q).all(),
        ]);
        return json({
          success: true,
          semesters: sems.results || [],
          subjects: subs.results || [],
          materials: mats.results || [],
          quizzes: qzs.results || [],
          announcements: anns.results || [],
        });
      }

      return json({ success: false, error: "Route not found" }, 404);
    } catch (error) {
      console.error("BLOOM API error:", error);
      return json({ success: false, error: "A server error occurred." }, 500);
    }
  },
};