const OWNER_EMAIL = "mohammadhanadi06@gmail.com";

const CORS_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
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
  const verified = Number(row.email_verified) === 1 || row.role === "owner";
  const status = !verified ? "pending_verification" : (row.status || (row.role === "pending" ? "pending_approval" : row.role === "suspended" ? "suspended" : row.role === "rejected" ? "rejected" : "approved"));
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
    email_verified: verified,
    emailVerified: verified,
    bio: row.bio || "",
    permissions,
    created_at: row.created_at,
  };
}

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
  return user;
}

function normalizeCorrectAnswer(ans) {
  const s = String(ans ?? "").trim().toUpperCase();
  if (["0", "1", "2", "3"].includes(s)) return ["A", "B", "C", "D"][Number(s)];
  if (["A", "B", "C", "D"].includes(s)) return s;
  return "A";
}

const sha = async (s) => toHex(await crypto.subtle.digest("SHA-256", te.encode(s)));
async function issueCode(env, userId, kind, minutes) {
  const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
  await env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ? AND kind = ?").bind(userId, kind).run();
  await env.DB.prepare("INSERT INTO email_tokens (user_id, kind, token_hash, expires_at, attempts) VALUES (?, ?, ?, ?, 0)")
    .bind(userId, kind, await sha(code), Date.now() + minutes * 60000).run();
  return code;
}
async function checkCode(env, userId, kind, code) {
  const t = await env.DB.prepare("SELECT * FROM email_tokens WHERE user_id = ? AND kind = ?").bind(userId, kind).first();
  if (!t || t.expires_at < Date.now() || t.attempts >= 5) return false;
  if (t.token_hash !== (await sha(String(code || "").trim()))) {
    await env.DB.prepare("UPDATE email_tokens SET attempts = attempts + 1 WHERE id = ?").bind(t.id).run();
    return false;
  }
  await env.DB.prepare("DELETE FROM email_tokens WHERE id = ?").bind(t.id).run();
  return true;
}
async function sendMail(env, to, subject, text) {
  if (!env.RESEND_API_KEY) throw new Error("Email provider is not configured. Set RESEND_API_KEY before enabling account verification.");
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: env.MAIL_FROM || "BLOOM <onboarding@resend.dev>", to, subject, text }),
  });
  if (!response.ok) {
    const details = await response.text().catch(() => "");
    console.error("BLOOM email provider rejected message:", response.status, details);
    throw new Error("Email could not be sent. Check the email provider key and verified sender address.");
  }
  return true;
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
        return json({ success: true, api: "online", database: "connected" });
      }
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
        const body = await request.json();
        const name = String(body.name || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!name || !email || password.length < 8) {
          return json({ success: false, error: "Enter full name, valid email, and password (min 8 chars)." }, 400);
        }
        const existing = await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ?").bind(email).first();
        if (existing) {
          return json({ success: false, error: "An account with this email already exists." }, 409);
        }

        const cols = await getUserCols(env.DB);
        // Never silently skip verification when the database migration or mail provider is missing.
        if (!cols.has("email_verified")) {
          return json({ success: false, error: "Account verification is not configured in the database yet. Apply the BLOOM auth schema migration first." }, 503);
        }
        const isOwner = email === OWNER_EMAIL.toLowerCase() && !!env.OWNER_SETUP_KEY && body.setup_key === env.OWNER_SETUP_KEY;
        if (!isOwner && !env.RESEND_API_KEY) {
          return json({ success: false, error: "Email verification is temporarily unavailable. Please try again later." }, 503);
        }
        const pwdHash = await hashPassword(password);

        if (cols.has("status")) {
          const status = isOwner ? "approved" : "pending_verification";
          const role = isOwner ? "owner" : "student";
          await env.DB.prepare("INSERT INTO users (name, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)")
            .bind(name, email, pwdHash, role, status)
            .run();
        } else {
          const role = isOwner ? "owner" : "pending";
          await env.DB.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)")
            .bind(name, email, pwdHash, role)
            .run();
        }
        const nu = await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ?").bind(email).first();
        if (cols.has("batch_id") && Number(body.batch_id) > 0) {
          await env.DB.prepare("UPDATE users SET batch_id = ? WHERE id = ?").bind(Number(body.batch_id), nu.id).run().catch(() => {});
        }
        if (isOwner) {
          await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(nu.id).run();
        } else {
          try {
            const code = await issueCode(env, nu.id, "verify", 30);
            await sendMail(env, email, "Verify your BLOOM email", `Your verification code: ${code}`);
          } catch (mailError) {
            // Do not leave a half-created account that cannot receive its verification code.
            await env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ? AND kind = 'verify'").bind(nu.id).run().catch(() => {});
            await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(nu.id).run();
            throw mailError;
          }
        }
        return json({
          success: true,
          message: isOwner
            ? "Owner account registered."
            : "Email verified registration is required first. After verification, your account will be sent for Batch 18 administration approval.",
        }, 201);
      }

      if (method === "POST" && path === "/auth/login") {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!email || !password) {
          return json({ success: false, error: "Email and password are required." }, 400);
        }
        const row = await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(email).first();
        if (!row || !(await verifyPassword(password, row.password_hash))) {
          return json({ success: false, error: "Invalid email or password." }, 401);
        }

        // Upgrade legacy plaintext passwords automatically on login
        if (!String(row.password_hash || "").startsWith("pbkdf2_sha256$")) {
          const upgraded = await hashPassword(password);
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(upgraded, row.id).run();
        }

        const user = normalizeUserRow(row);
        if (row.email_verified !== 1) {
          return json({ success: false, needs_verification: true, error: "Please verify your email first." }, 403);
        }
        if (user.status === "pending_approval") {
          return json({ success: false, error: "Your account is Pending Approval by Batch 18 administration." }, 403);
        }
        if (user.status === "rejected") {
          return json({ success: false, error: "Your batch membership request was rejected." }, 403);
        }
        if (user.status === "suspended") {
          return json({ success: false, error: "Your account has been suspended. Contact the Owner." }, 403);
        }

        const token = await signJWT({ sub: user.id, email: user.email, role: user.role }, env.JWT_SECRET);
        return json({ success: true, token, user });
      }

      /* ---------- EMAIL VERIFICATION & PASSWORD RESET (public) ---------- */
      if (method === "POST" && ["/auth/verify-email", "/auth/resend-verification", "/auth/forgot-password", "/auth/reset-password"].includes(path)) {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const row = await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(email).first();
        const generic = json({ success: true, message: "If the account exists, an email was sent." });
        if (path === "/auth/verify-email") {
          if (!row || !(await checkCode(env, row.id, "verify", body.code))) return json({ success: false, error: "Invalid or expired code." }, 400);
          const cols = await getUserCols(env.DB);
          if (cols.has("status")) {
            await env.DB.prepare("UPDATE users SET email_verified = 1, status = CASE WHEN status = 'pending_verification' THEN 'pending_approval' ELSE status END WHERE id = ?").bind(row.id).run();
          } else {
            await env.DB.prepare("UPDATE users SET email_verified = 1, role = CASE WHEN role = 'pending' THEN 'student' ELSE role END WHERE id = ?").bind(row.id).run();
          }
          return json({ success: true, message: "Email verified. Your account is now waiting for administration approval." });
        }
        if (path === "/auth/reset-password") {
          const np = String(body.new_password || "");
          if (np.length < 8) return json({ success: false, error: "Password must be at least 8 characters." }, 400);
          if (!row || !(await checkCode(env, row.id, "reset", body.code))) return json({ success: false, error: "Invalid or expired code." }, 400);
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(np), row.id).run();
          return json({ success: true });
        }
        if (row && path === "/auth/forgot-password") {
          await sendMail(env, email, "Reset your BLOOM password", `Your reset code: ${await issueCode(env, row.id, "reset", 15)}`);
        } else if (row && row.email_verified === 0) {
          await sendMail(env, email, "Verify your BLOOM email", `Your verification code: ${await issueCode(env, row.id, "verify", 30)}`);
        }
        return generic;
      }

      /* ---------- AUTHENTICATED ROUTES BELOW ---------- */
      const user = await authenticate(request, env);
      if (!user) {
        return json({ success: false, error: "Unauthorized. Please sign in." }, 401);
      }

      if (method === "GET" && path === "/auth/me") {
        return json({ success: true, user });
      }

      if (method === "POST" && path === "/auth/change-password") {
        const body = await request.json();
        const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        const np = String(body.new_password || "");
        if (!(await verifyPassword(String(body.current_password || ""), row.password_hash))) return json({ success: false, error: "Current password is wrong." }, 403);
        if (np.length < 8) return json({ success: false, error: "Password must be at least 8 characters." }, 400);
        await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(np), user.id).run();
        return json({ success: true });
      }

      if (method === "DELETE" && path === "/auth/account") {
        if (user.role === "owner") return json({ success: false, error: "The owner account cannot be deleted." }, 403);
        const body = await request.json().catch(() => ({}));
        const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        if (!(await verifyPassword(String(body.password || ""), row.password_hash))) return json({ success: false, error: "Wrong password." }, 403);
        await env.DB.prepare("DELETE FROM user_state WHERE user_id = ?").bind(user.id).run().catch(() => {});
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ?").bind(user.id),
          env.DB.prepare("UPDATE announcements SET created_by = NULL WHERE created_by = ?").bind(user.id),
          env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
        ]);
        return json({ success: true });
      }

      if (method === "PATCH" && path === "/auth/profile") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const cols = await getUserCols(env.DB);
        if (cols.has("bio") && body.bio !== undefined) {
          await env.DB.prepare("UPDATE users SET name = COALESCE(NULLIF(?, ''), name), bio = ? WHERE id = ?")
            .bind(name, String(body.bio || ""), user.id)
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
        const body = await request.json();
        const status = String(body.status || "");
        if (!["approved", "pending_verification", "pending_approval", "rejected", "suspended"].includes(status)) {
          return json({ success: false, error: "Invalid status." }, 400);
        }
        if (status === "approved" && target.email_verified !== true) {
          return json({ success: false, error: "This account cannot be approved until its email address has been verified." }, 403);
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
        if (user.role !== "owner") return json({ success: false, error: "Owner access required." }, 403);
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const name = String(body.name || "").trim() || email.split("@")[0];
        const permissions = body.permissions || { materials: true, quizzes: true, users: false };
        if (!email || email === OWNER_EMAIL.toLowerCase()) {
          return json({ success: false, error: "Valid non-owner email required." }, 400);
        }
        const existing = await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(email).first();
        const cols = await getUserCols(env.DB);
        if (existing) {
          if (cols.has("permissions_json") && cols.has("status")) {
            await env.DB.prepare("UPDATE users SET role = 'admin', status = 'approved', permissions_json = ?, email_verified = 1 WHERE id = ?")
              .bind(JSON.stringify(permissions), existing.id)
              .run();
          } else {
            await env.DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(existing.id).run();
          }
        } else {
          const pwdHash = await hashPassword(String(body.password || toHex(crypto.getRandomValues(new Uint8Array(9)))));
          if (cols.has("permissions_json") && cols.has("status")) {
            await env.DB.prepare(
              "INSERT INTO users (name, email, password_hash, role, status, permissions_json, email_verified) VALUES (?, ?, ?, 'admin', 'approved', ?, 1)"
            )
              .bind(name, email, pwdHash, JSON.stringify(permissions))
              .run();
          } else {
            await env.DB.prepare("INSERT INTO users (name, email, password_hash, role, email_verified) VALUES (?, ?, ?, 'admin', 1)")
              .bind(name, email, pwdHash)
              .run();
          }
        }
        return json({ success: true });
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