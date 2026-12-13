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

const isValidCoverUrl = (val) => {
  if (!val) return true;
  if (isValidHttpUrl(val)) return true;
  return (
    typeof val === "string" &&
    val.length <= 750000 &&
    /^data:image\/(jpeg|png|webp|svg\+xml);base64,/i.test(val)
  );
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
function safeParseJson(str, fallback) {
  if (!str) return fallback;
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

async function getTableCols(db, table) {
  const res = await db.prepare(`PRAGMA table_info(${table})`).all();
  return new Set((res.results || []).map((c) => c.name));
}

function normalizeUserRow(row) {
  if (!row) return null;
  const isOwner = String(row.email || "").toLowerCase() === OWNER_EMAIL.toLowerCase() || row.role === "owner";
  const role = isOwner ? "owner" : row.role === "pending" ? "student" : row.role || "student";
  const status =
    row.status ||
    (row.role === "pending"
      ? "pending_approval"
      : row.role === "suspended"
      ? "suspended"
      : row.role === "rejected"
      ? "rejected"
      : "approved");
  let permissions = {};
  if (isOwner) {
    permissions = { materials: true, quizzes: true, users: true };
  } else if (role === "admin") {
    permissions = safeParseJson(row.permissions_json, { materials: true, quizzes: true, users: false });
  }
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    role,
    status,
    email_verified: row.email_verified === 1,
    batch_id: row.batch_id || 1,
    bio: row.bio || "",
    permissions,
    last_active: row.last_active || 0,
    created_at: row.created_at,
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

function correctLetterToIndex(ans) {
  const l = normalizeCorrectAnswer(ans);
  return Math.max(0, ["A", "B", "C", "D"].indexOf(l));
}

/* ==================== EMAIL VERIFICATION & RESET ==================== */
const sha = async (s) => toHex(await crypto.subtle.digest("SHA-256", te.encode(s)));

async function issueCode(env, userId, kind, minutes) {
  const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
  await env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ? AND kind = ?").bind(userId, kind).run();
  await env.DB.prepare(
    "INSERT INTO email_tokens (user_id, kind, token_hash, expires_at, attempts) VALUES (?, ?, ?, ?, 0)"
  )
    .bind(userId, kind, await sha(code), Date.now() + minutes * 60000)
    .run();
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

function isEmailProviderConfigured(env) {
  return !!(env.RESEND_API_KEY || env.BREVO_API_KEY);
}

function parseFromHeader(fromStr) {
  const raw = String(fromStr || "BLOOM <onboarding@resend.dev>").trim();
  const match = raw.match(/^(.*)<([^>]+)>$/);
  if (match) {
    return { name: match[1].trim() || "BLOOM", email: match[2].trim() };
  }
  return { name: "BLOOM", email: raw };
}

function buildEmailHtml(title, code, subtitle) {
  return `<div style="font-family:system-ui,-apple-system,sans-serif;max-width:480px;margin:0 auto;padding:24px;background:#fcf8ef;border:1px solid #e0cdb0;border-radius:16px;color:#2a1612;">
    <h2 style="margin:0 0 8px;color:#1f5f50;">BLOOM · Batch 18</h2>
    <p style="margin:0 0 16px;font-size:15px;">${title}</p>
    <div style="font-size:30px;font-weight:800;letter-spacing:6px;text-align:center;padding:14px;background:#f0e3cc;border-radius:12px;color:#a8321f;margin-bottom:16px;">${code}</div>
    <p style="margin:0;font-size:13px;color:#6b4a3e;">${subtitle}</p>
  </div>`;
}

async function sendMail(env, to, subject, text, html) {
  if (!isEmailProviderConfigured(env)) {
    throw new Error("Email provider is not configured. Set RESEND_API_KEY or BREVO_API_KEY as a Cloudflare Secret.");
  }

  if (env.RESEND_API_KEY) {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: env.MAIL_FROM || "BLOOM <onboarding@resend.dev>",
        to: [to],
        subject,
        text,
        html: html || undefined,
      }),
    });
    if (!response.ok) {
      const details = await response.text().catch(() => "");
      console.error("BLOOM Resend error:", response.status, details);
      throw new Error("Email could not be sent via Resend. Check RESEND_API_KEY and verified MAIL_FROM.");
    }
    return true;
  }

  if (env.BREVO_API_KEY) {
    const sender = parseFromHeader(env.MAIL_FROM || "BLOOM <noreply@bloom-batch18.com>");
    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "api-key": env.BREVO_API_KEY,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        sender,
        to: [{ email: to }],
        subject,
        textContent: text,
        htmlContent: html || `<p>${text}</p>`,
      }),
    });
    if (!response.ok) {
      const details = await response.text().catch(() => "");
      console.error("BLOOM Brevo error:", response.status, details);
      throw new Error("Email could not be sent via Brevo. Check BREVO_API_KEY and verified MAIL_FROM.");
    }
    return true;
  }

  return false;
}

/* ==================== CHAT HELPERS ==================== */
async function ensureChatGroup(db) {
  let g = await db.prepare("SELECT * FROM chat_groups WHERE id = 1").first();
  if (!g) {
    await db.prepare("INSERT OR IGNORE INTO chat_groups (id, name, description, photo) VALUES (1, 'Batch 18 Group Chat', 'Our study space: questions, lecture notes, photos and files.', '')").run();
    g = await db.prepare("SELECT * FROM chat_groups WHERE id = 1").first();
  }
  return {
    id: g.id,
    name: g.name || "Batch 18 Group Chat",
    description: g.description || "",
    photo: g.photo || "",
    removed: safeParseJson(g.removed_json, []),
    banned: safeParseJson(g.banned_json, []),
    restrictions: safeParseJson(g.restrictions_json, {}),
  };
}

function getChatMemberStatus(group, email) {
  const e = String(email || "").toLowerCase();
  if (group.banned.includes(e)) return "banned";
  if (group.removed.includes(e)) return "removed";
  return "member";
}

function formatChatMessageRow(r) {
  return {
    id: r.id,
    author: r.author_name || "Student",
    authorEmail: r.author_email || "",
    role: r.author_role || "student",
    text: r.text || "",
    attachment: safeParseJson(r.attachment_json, null),
    replyTo: r.reply_to || null,
    forwardedFrom: safeParseJson(r.forwarded_from_json, null),
    reactions: safeParseJson(r.reactions_json, {}),
    hiddenFor: safeParseJson(r.hidden_for_json, []),
    pinned: r.pinned === 1,
    edited: r.edited === 1,
    editedAt: r.edited_at || null,
    system: r.is_system === 1,
    createdAt: r.created_at,
  };
}

async function addSystemChatMessage(db, text) {
  const id = "sys_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
  await db.prepare(
    "INSERT INTO chat_messages (id, text, is_system, created_at) VALUES (?, ?, 1, ?)"
  ).bind(id, text, new Date().toISOString()).run();
}

/* ==================== MATERIAL FORMATTER ==================== */
function formatMaterialRow(m, commentsMap) {
  let files = safeParseJson(m.files_json, []);
  if ((!Array.isArray(files) || files.length === 0) && m.file_url) {
    files = [{ id: "f_main_" + m.id, label: m.title + " (File)", url: m.file_url, source: m.file_url.includes("drive.google") ? "Google Drive" : "Cloud" }];
  }
  let videos = safeParseJson(m.videos_json, []);
  if ((!Array.isArray(videos) || videos.length === 0) && m.video_url) {
    let vid = "";
    try { vid = new URL(m.video_url).searchParams.get("v") || ""; } catch {}
    videos = [{ id: "v_main_" + m.id, title: m.title + " (Video)", url: m.video_url, videoId: vid }];
  }
  const checklist = safeParseJson(m.checklist_json, []);
  return {
    id: m.id,
    subject_id: m.subject_id,
    title: m.title,
    type: m.type || "Lecture",
    description: m.description || "",
    file_url: m.file_url || "",
    video_url: m.video_url || "",
    files,
    videos,
    checklist: Array.isArray(checklist) ? checklist : [],
    comments: commentsMap[m.id] || [],
    created_at: m.created_at,
  };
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
        return json({ success: true, message: "BLOOM API is running 🌱", database: "Connected", email_configured: isEmailProviderConfigured(env) });
      }
      if (method === "GET" && path === "/health") {
        await env.DB.prepare("SELECT 1").first();
        return json({ success: true, api: "online", database: "connected", email_configured: isEmailProviderConfigured(env) });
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
        const batchId = Number(body.batch_id) || 1;
        if (!name || !email || password.length < 8) {
          return json({ success: false, error: "Enter full name, valid email, and password (min 8 chars)." }, 400);
        }
        const existing = await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ?").bind(email).first();
        if (existing) {
          return json({ success: false, error: "An account with this email already exists." }, 409);
        }

        const cols = await getTableCols(env.DB, "users");
        if (!cols.has("email_verified")) {
          return json({ success: false, error: "Account verification is not configured in the database yet. Apply schema.sql first." }, 503);
        }
        const isOwner = email === OWNER_EMAIL.toLowerCase() && !!env.OWNER_SETUP_KEY && body.setup_key === env.OWNER_SETUP_KEY;
        if (!isOwner && !isEmailProviderConfigured(env)) {
          return json({ success: false, error: "Email verification is temporarily unavailable. Configure RESEND_API_KEY or BREVO_API_KEY in Cloudflare Secrets." }, 503);
        }
        const pwdHash = await hashPassword(password);

        if (cols.has("status")) {
          const status = isOwner ? "approved" : "pending_approval";
          const role = isOwner ? "owner" : "student";
          if (cols.has("batch_id")) {
            await env.DB.prepare("INSERT INTO users (name, email, password_hash, role, status, batch_id) VALUES (?, ?, ?, ?, ?, ?)")
              .bind(name, email, pwdHash, role, status, batchId)
              .run();
          } else {
            await env.DB.prepare("INSERT INTO users (name, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)")
              .bind(name, email, pwdHash, role, status)
              .run();
          }
        } else {
          const role = isOwner ? "owner" : "pending";
          await env.DB.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)")
            .bind(name, email, pwdHash, role)
            .run();
        }

        const nu = await env.DB.prepare("SELECT id FROM users WHERE LOWER(email) = ?").bind(email).first();
        if (isOwner) {
          await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(nu.id).run();
        } else {
          try {
            const code = await issueCode(env, nu.id, "verify", 30);
            await sendMail(
              env,
              email,
              "Verify your BLOOM email",
              `Your BLOOM Batch 18 verification code is: ${code} (valid for 30 minutes).`,
              buildEmailHtml("Verify your email address to complete your Batch 18 registration.", code, "This code expires in 30 minutes.")
            );
          } catch (mailError) {
            await env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ? AND kind = 'verify'").bind(nu.id).run().catch(() => {});
            await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(nu.id).run();
            return json({ success: false, error: mailError.message || "Could not send verification email." }, 502);
          }
        }
        return json({
          success: true,
          needs_verification: !isOwner,
          message: isOwner
            ? "Owner account registered."
            : "Verification code sent to your email. Please enter it to verify your account.",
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
        if (!email) return json({ success: false, error: "Email is required." }, 400);
        const row = await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(email).first();

        if (path === "/auth/verify-email") {
          if (!row || !(await checkCode(env, row.id, "verify", body.code))) {
            return json({ success: false, error: "Invalid or expired verification code." }, 400);
          }
          await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(row.id).run();
          const u = normalizeUserRow(row);
          return json({
            success: true,
            status: u.status,
            message: u.status === "approved"
              ? "Email verified. You can sign in now."
              : "Email verified! Your account now awaits approval by Batch 18 administration.",
          });
        }

        if (path === "/auth/reset-password") {
          const np = String(body.new_password || "");
          if (np.length < 8) return json({ success: false, error: "Password must be at least 8 characters." }, 400);
          if (!row || !(await checkCode(env, row.id, "reset", body.code))) {
            return json({ success: false, error: "Invalid or expired reset code." }, 400);
          }
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(np), row.id).run();
          return json({ success: true, message: "Password updated. You can sign in now." });
        }

        if (!isEmailProviderConfigured(env)) {
          return json({ success: false, error: "Email provider is not configured on the server." }, 503);
        }

        if (row && path === "/auth/forgot-password") {
          const code = await issueCode(env, row.id, "reset", 15);
          await sendMail(
            env,
            email,
            "Reset your BLOOM password",
            `Your BLOOM password reset code is: ${code} (valid for 15 minutes).`,
            buildEmailHtml("Use this code to reset your BLOOM password.", code, "This code expires in 15 minutes.")
          );
        } else if (row && path === "/auth/resend-verification" && row.email_verified === 0) {
          const code = await issueCode(env, row.id, "verify", 30);
          await sendMail(
            env,
            email,
            "Verify your BLOOM email",
            `Your BLOOM Batch 18 verification code is: ${code} (valid for 30 minutes).`,
            buildEmailHtml("Verify your email address to complete your Batch 18 registration.", code, "This code expires in 30 minutes.")
          );
        }
        return json({ success: true, message: "If the account is eligible, an email with a 6-digit code has been sent." });
      }

      if (method === "POST" && path === "/auth/logout") {
        return json({ success: true, message: "Signed out." });
      }

      /* ---------- AUTHENTICATED ROUTES BELOW ---------- */
      const user = await authenticate(request, env);
      if (!user) {
        return json({ success: false, error: "Unauthorized. Please sign in." }, 401);
      }

      // Touch last_active silently
      env.DB.prepare("UPDATE users SET last_active = ? WHERE id = ?").bind(Date.now(), user.id).run().catch(() => {});

      if (method === "GET" && path === "/auth/me") {
        return json({ success: true, user });
      }

      /* ---------- BOOTSTRAP (single fast load for authenticated workspace) ---------- */
      if (method === "GET" && path === "/bootstrap") {
        const [batchesRes, semsRes, subsRes, matsRes, commentsRes, quizzesRes, qqRes, attemptsRes, favsRes, progRow, calRes] = await Promise.all([
          env.DB.prepare("SELECT * FROM batches ORDER BY id ASC").all(),
          env.DB.prepare("SELECT * FROM semesters ORDER BY semester_number ASC, id ASC").all(),
          env.DB.prepare("SELECT * FROM subjects ORDER BY semester_id ASC, id ASC").all(),
          env.DB.prepare("SELECT * FROM materials ORDER BY subject_id ASC, id ASC").all(),
          env.DB.prepare("SELECT * FROM material_comments ORDER BY id ASC").all(),
          env.DB.prepare("SELECT * FROM quizzes ORDER BY id DESC").all(),
          env.DB.prepare("SELECT * FROM quiz_questions ORDER BY id ASC").all(),
          env.DB.prepare("SELECT quiz_id, percentage, submitted_at FROM quiz_attempts WHERE user_id = ? ORDER BY submitted_at ASC").bind(user.id).all(),
          env.DB.prepare("SELECT item_type, item_id, material_id FROM favorites WHERE user_id = ? ORDER BY created_at DESC").bind(user.id).all(),
          env.DB.prepare("SELECT * FROM user_progress WHERE user_id = ?").bind(user.id).first(),
          env.DB.prepare("SELECT * FROM calendar_events ORDER BY date ASC, id ASC").all(),
        ]);

        const commentsMap = {};
        for (const c of commentsRes.results || []) {
          if (!commentsMap[c.material_id]) commentsMap[c.material_id] = [];
          commentsMap[c.material_id].push({
            id: c.id,
            author: c.author_name,
            role: c.author_role,
            text: c.text,
            created_at: c.created_at,
          });
        }

        const includeAns = hasPerm(user, "quizzes");
        const qqMap = {};
        for (const q of qqRes.results || []) {
          if (!qqMap[q.quiz_id]) qqMap[q.quiz_id] = [];
          qqMap[q.quiz_id].push({
            id: q.id,
            q: q.question,
            opts: [q.option_a, q.option_b, q.option_c, q.option_d],
            ...(includeAns ? { correct: correctLetterToIndex(q.correct_answer) } : {}),
          });
        }

        const quizScores = {};
        for (const a of attemptsRes.results || []) {
          quizScores[String(a.quiz_id)] = a.percentage;
        }

        const favSubject = [];
        const favMaterial = [];
        for (const f of favsRes.results || []) {
          const t = f.item_type || "material";
          const iid = f.item_id || f.material_id;
          if (t === "subject") favSubject.push(iid);
          else favMaterial.push(iid);
        }

        const group = await ensureChatGroup(env.DB);
        const chatStatus = getChatMemberStatus(group, user.email);
        const [chatMsgsRes, chatReadsRes, usersRes] = await Promise.all([
          chatStatus === "member"
            ? env.DB.prepare("SELECT * FROM chat_messages ORDER BY created_at ASC").all()
            : Promise.resolve({ results: [] }),
          env.DB.prepare("SELECT * FROM chat_reads").all(),
          env.DB.prepare("SELECT * FROM users ORDER BY created_at DESC").all(),
        ]);

        const meEmail = user.email.toLowerCase();
        const chatMessages = (chatMsgsRes.results || [])
          .map(formatChatMessageRow)
          .filter((m) => !m.hiddenFor.includes(meEmail));

        const chatReads = {};
        for (const r of chatReadsRes.results || []) {
          chatReads[r.user_email] = r.last_read_at;
        }

        const isStaff = user.role === "owner" || user.role === "admin";
        const allUsers = (usersRes.results || []).map((r) => {
          const nu = normalizeUserRow(r);
          if (!isStaff) {
            return { id: nu.id, name: nu.name, email: nu.email, role: nu.role, status: nu.status, bio: nu.bio, created_at: nu.created_at };
          }
          return nu;
        });

        return json({
          success: true,
          user,
          batches: batchesRes.results || [],
          semesters: semsRes.results || [],
          subjects: subsRes.results || [],
          materials: (matsRes.results || []).map((m) => formatMaterialRow(m, commentsMap)),
          quizzes: (quizzesRes.results || []).map((qz) => ({
            id: qz.id,
            subject_id: qz.subject_id,
            title: qz.title,
            questions: qqMap[qz.id] || [],
          })),
          calendarEvents: calRes.results || [],
          favorites: { subject: favSubject, material: favMaterial },
          userState: {
            completedMaterials: safeParseJson(progRow?.completed_materials_json, []),
            checklistDone: safeParseJson(progRow?.checklist_done_json, {}),
            notes: safeParseJson(progRow?.notes_json, {}),
            prefs: safeParseJson(progRow?.prefs_json, null),
            quizScores,
          },
          chat: {
            group,
            messages: chatMessages,
            reads: chatReads,
          },
          users: allUsers,
        });
      }

      /* ---------- USER PROGRESS & PREFERENCES ---------- */
      if (method === "GET" && path === "/user/state") {
        const row = await env.DB.prepare("SELECT * FROM user_progress WHERE user_id = ?").bind(user.id).first();
        return json({
          success: true,
          completedMaterials: safeParseJson(row?.completed_materials_json, []),
          checklistDone: safeParseJson(row?.checklist_done_json, {}),
          notes: safeParseJson(row?.notes_json, {}),
          prefs: safeParseJson(row?.prefs_json, null),
        });
      }

      if (method === "PUT" && path === "/user/state") {
        const body = await request.json();
        const completed = JSON.stringify(Array.isArray(body.completedMaterials) ? body.completedMaterials : []);
        const checklistDone = JSON.stringify(body.checklistDone && typeof body.checklistDone === "object" ? body.checklistDone : {});
        const notes = JSON.stringify(body.notes && typeof body.notes === "object" ? body.notes : {});
        const prefs = JSON.stringify(body.prefs && typeof body.prefs === "object" ? body.prefs : {});
        await env.DB.prepare(
          `INSERT INTO user_progress (user_id, completed_materials_json, checklist_done_json, notes_json, prefs_json, updated_at)
           VALUES (?, ?, ?, ?, ?, datetime('now'))
           ON CONFLICT(user_id) DO UPDATE SET
             completed_materials_json = excluded.completed_materials_json,
             checklist_done_json = excluded.checklist_done_json,
             notes_json = excluded.notes_json,
             prefs_json = excluded.prefs_json,
             updated_at = datetime('now')`
        )
          .bind(user.id, completed, checklistDone, notes, prefs)
          .run();
        return json({ success: true });
      }

      /* ---------- PASSWORD & PROFILE ---------- */
      if (method === "POST" && path === "/auth/change-password") {
        const body = await request.json();
        const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        const np = String(body.new_password || "");
        if (!(await verifyPassword(String(body.current_password || ""), row.password_hash))) {
          return json({ success: false, error: "Current password is wrong." }, 403);
        }
        if (np.length < 8) return json({ success: false, error: "Password must be at least 8 characters." }, 400);
        await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(np), user.id).run();
        return json({ success: true });
      }

      if (method === "DELETE" && path === "/auth/account") {
        if (user.role === "owner") return json({ success: false, error: "The owner account cannot be deleted." }, 403);
        const body = await request.json().catch(() => ({}));
        const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        if (!(await verifyPassword(String(body.password || ""), row.password_hash))) {
          return json({ success: false, error: "Wrong password." }, 403);
        }
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM user_progress WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM email_tokens WHERE user_id = ?").bind(user.id),
          env.DB.prepare("DELETE FROM material_comments WHERE user_id = ?").bind(user.id),
          env.DB.prepare("UPDATE announcements SET created_by = NULL WHERE created_by = ?").bind(user.id),
          env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
        ]);
        return json({ success: true });
      }

      if (method === "PATCH" && path === "/auth/profile") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const cols = await getTableCols(env.DB, "users");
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
        return json({ success: true, announcements: res.results || [] });
      }

      if (method === "POST" && path === "/announcements") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Admin access required." }, 403);
        }
        const body = await request.json();
        const title = String(body.title || "").trim();
        const content = String(body.body || "").trim();
        const category = String(body.category || "general").trim();
        const isPinned = body.is_pinned ? 1 : 0;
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
      if (annMatch && method === "DELETE") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Admin access required." }, 403);
        }
        await env.DB.prepare("DELETE FROM announcements WHERE id = ?").bind(Number(annMatch[1])).run();
        return json({ success: true });
      }

      /* ---------- CALENDAR EVENTS ---------- */
      if (method === "GET" && path === "/calendar-events") {
        const res = await env.DB.prepare("SELECT * FROM calendar_events ORDER BY date ASC, id ASC").all();
        return json({ success: true, events: res.results || [] });
      }

      if (method === "POST" && path === "/calendar-events") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const title = String(body.title || "").trim();
        const date = String(body.date || "").trim();
        const type = String(body.type || "Exam").trim();
        if (!title || !date) return json({ success: false, error: "Title and date are required." }, 400);
        const ins = await env.DB.prepare("INSERT INTO calendar_events (date, title, type, created_by) VALUES (?, ?, ?, ?)")
          .bind(date, title, type, user.id)
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const calMatch = path.match(/^\/calendar-events\/(\d+)$/);
      if (calMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        await env.DB.prepare("DELETE FROM calendar_events WHERE id = ?").bind(Number(calMatch[1])).run();
        return json({ success: true });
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
        const academicYear = String(body.academic_year || "2025 – 2026").trim();
        const coverUrl = String(body.cover_url || "").trim();
        if (!isValidCoverUrl(coverUrl)) return json({ success: false, error: "Invalid cover_url." }, 400);
        let batchId = body.batch_id ? Number(body.batch_id) : null;
        if (!batchId) {
          const b = await env.DB.prepare("SELECT id FROM batches ORDER BY id ASC LIMIT 1").first();
          batchId = b?.id || 1;
        }
        if (!name) return json({ success: false, error: "Semester name is required." }, 400);
        const ins = await env.DB.prepare("INSERT INTO semesters (batch_id, name, semester_number, academic_year, cover_url) VALUES (?, ?, ?, ?, ?)")
          .bind(batchId, name, semNum, academicYear, coverUrl || null)
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const semMatch = path.match(/^\/semesters\/(\d+)$/);
      if (semMatch && method === "PATCH") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(semMatch[1]);
        const body = await request.json();
        if (body.cover_url !== undefined && !isValidCoverUrl(body.cover_url)) {
          return json({ success: false, error: "Invalid cover_url." }, 400);
        }
        await env.DB.prepare(
          `UPDATE semesters SET
            name = COALESCE(NULLIF(?, ''), name),
            semester_number = COALESCE(?, semester_number),
            academic_year = COALESCE(NULLIF(?, ''), academic_year),
            cover_url = CASE WHEN ? = 1 THEN ? ELSE cover_url END
           WHERE id = ?`
        )
          .bind(
            String(body.name || "").trim(),
            body.semester_number !== undefined && body.semester_number !== "" ? Number(body.semester_number) : null,
            String(body.academic_year || "").trim(),
            body.cover_url !== undefined ? 1 : 0,
            String(body.cover_url || "").trim() || null,
            id
          )
          .run();
        return json({ success: true });
      }
      if (semMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(semMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE item_type = 'material' AND item_id IN (SELECT id FROM materials WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?))").bind(id),
          env.DB.prepare("DELETE FROM favorites WHERE item_type = 'subject' AND item_id IN (SELECT id FROM subjects WHERE semester_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM material_comments WHERE material_id IN (SELECT id FROM materials WHERE subject_id IN (SELECT id FROM subjects WHERE semester_id = ?))").bind(id),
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
        if (!isValidCoverUrl(body.cover_url)) return json({ success: false, error: "Invalid cover_url." }, 400);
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
        if (body.cover_url !== undefined && !isValidCoverUrl(body.cover_url)) {
          return json({ success: false, error: "Invalid cover_url." }, 400);
        }
        await env.DB.prepare(
          `UPDATE subjects SET
            name = COALESCE(NULLIF(?, ''), name),
            code = COALESCE(?, code),
            description = COALESCE(?, description),
            cover_url = CASE WHEN ? = 1 THEN ? ELSE cover_url END,
            arabic_name = COALESCE(?, arabic_name),
            theory_hours = COALESCE(?, theory_hours),
            practical_hours = COALESCE(?, practical_hours),
            credit_hours = COALESCE(?, credit_hours)
           WHERE id = ?`
        )
          .bind(
            String(body.name || "").trim(),
            body.code !== undefined ? String(body.code || "").trim() || null : null,
            body.description !== undefined ? String(body.description || "").trim() || null : null,
            body.cover_url !== undefined ? 1 : 0,
            String(body.cover_url || "").trim() || null,
            body.arabic_name !== undefined ? String(body.arabic_name || "").trim() || null : null,
            body.theory_hours !== undefined ? Number(body.theory_hours) : null,
            body.practical_hours !== undefined ? Number(body.practical_hours) : null,
            body.credit_hours !== undefined ? Number(body.credit_hours) : null,
            id
          )
          .run();
        return json({ success: true });
      }
      if (subMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(subMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE item_type = 'material' AND item_id IN (SELECT id FROM materials WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM favorites WHERE item_type = 'subject' AND item_id = ?").bind(id),
          env.DB.prepare("DELETE FROM material_comments WHERE material_id IN (SELECT id FROM materials WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM materials WHERE subject_id = ?").bind(id),
          env.DB.prepare("DELETE FROM quiz_attempts WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM quiz_questions WHERE quiz_id IN (SELECT id FROM quizzes WHERE subject_id = ?)").bind(id),
          env.DB.prepare("DELETE FROM quizzes WHERE subject_id = ?").bind(id),
          env.DB.prepare("DELETE FROM subjects WHERE id = ?").bind(id),
        ]);
        return json({ success: true });
      }

      /* ---------- MATERIALS & COMMENTS ---------- */
      if (method === "GET" && path === "/materials") {
        const subjectId = url.searchParams.get("subject_id");
        const res = subjectId
          ? await env.DB.prepare("SELECT * FROM materials WHERE subject_id = ? ORDER BY id ASC").bind(Number(subjectId)).all()
          : await env.DB.prepare("SELECT * FROM materials ORDER BY subject_id ASC, id ASC").all();
        const cRes = await env.DB.prepare("SELECT * FROM material_comments ORDER BY id ASC").all();
        const commentsMap = {};
        for (const c of cRes.results || []) {
          if (!commentsMap[c.material_id]) commentsMap[c.material_id] = [];
          commentsMap[c.material_id].push({ id: c.id, author: c.author_name, role: c.author_role, text: c.text, created_at: c.created_at });
        }
        return json({ success: true, materials: (res.results || []).map((m) => formatMaterialRow(m, commentsMap)) });
      }

      if (method === "POST" && path === "/materials") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const body = await request.json();
        const subjectId = Number(body.subject_id);
        const title = String(body.title || "").trim();
        const type = String(body.type || "Lecture").trim();
        const fileUrl = String(body.file_url || "").trim();
        const videoUrl = String(body.video_url || "").trim();
        if (!subjectId || !title) return json({ success: false, error: "subject_id and title are required." }, 400);
        if (!isValidHttpUrl(fileUrl) || !isValidHttpUrl(videoUrl)) {
          return json({ success: false, error: "file_url and video_url must start with http:// or https://." }, 400);
        }
        const files = Array.isArray(body.files) ? body.files : [];
        const videos = Array.isArray(body.videos) ? body.videos : [];
        const checklist = Array.isArray(body.checklist) ? body.checklist : ["Review lecture"];
        const ins = await env.DB.prepare(
          "INSERT INTO materials (subject_id, title, type, description, file_url, video_url, files_json, videos_json, checklist_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
          .bind(
            subjectId,
            title,
            type,
            String(body.description || "").trim() || null,
            fileUrl || null,
            videoUrl || null,
            JSON.stringify(files),
            JSON.stringify(videos),
            JSON.stringify(checklist)
          )
          .run();
        return json({ success: true, id: ins.meta?.last_row_id }, 201);
      }

      const matMatch = path.match(/^\/materials\/(\d+)$/);
      if (matMatch && method === "PATCH") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(matMatch[1]);
        const body = await request.json();
        const fileUrl = body.file_url !== undefined ? String(body.file_url || "").trim() : undefined;
        const videoUrl = body.video_url !== undefined ? String(body.video_url || "").trim() : undefined;
        if ((fileUrl !== undefined && !isValidHttpUrl(fileUrl)) || (videoUrl !== undefined && !isValidHttpUrl(videoUrl))) {
          return json({ success: false, error: "URLs must start with http:// or https://." }, 400);
        }
        const existing = await env.DB.prepare("SELECT * FROM materials WHERE id = ?").bind(id).first();
        if (!existing) return json({ success: false, error: "Material not found." }, 404);
        await env.DB.prepare(
          `UPDATE materials SET
            title = ?,
            type = ?,
            description = ?,
            file_url = ?,
            video_url = ?,
            files_json = ?,
            videos_json = ?,
            checklist_json = ?
           WHERE id = ?`
        )
          .bind(
            String(body.title || existing.title).trim(),
            String(body.type || existing.type).trim(),
            body.description !== undefined ? String(body.description || "").trim() || null : existing.description,
            fileUrl !== undefined ? fileUrl || null : existing.file_url,
            videoUrl !== undefined ? videoUrl || null : existing.video_url,
            Array.isArray(body.files) ? JSON.stringify(body.files) : existing.files_json || "[]",
            Array.isArray(body.videos) ? JSON.stringify(body.videos) : existing.videos_json || "[]",
            Array.isArray(body.checklist) ? JSON.stringify(body.checklist) : existing.checklist_json || "[]",
            id
          )
          .run();
        return json({ success: true });
      }
      if (matMatch && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        const id = Number(matMatch[1]);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM favorites WHERE item_type = 'material' AND (item_id = ? OR material_id = ?)").bind(id, id),
          env.DB.prepare("DELETE FROM material_comments WHERE material_id = ?").bind(id),
          env.DB.prepare("DELETE FROM materials WHERE id = ?").bind(id),
        ]);
        return json({ success: true });
      }

      const matCommentPost = path.match(/^\/materials\/(\d+)\/comments$/);
      if (matCommentPost && method === "POST") {
        const materialId = Number(matCommentPost[1]);
        const body = await request.json();
        const text = String(body.text || "").trim();
        if (!text) return json({ success: false, error: "Comment text is required." }, 400);
        const ins = await env.DB.prepare(
          "INSERT INTO material_comments (material_id, user_id, author_name, author_role, text) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(materialId, user.id, user.name, user.role, text)
          .run();
        return json({
          success: true,
          comment: { id: ins.meta?.last_row_id, author: user.name, role: user.role, text },
        }, 201);
      }

      const matCommentDel = path.match(/^\/materials\/(\d+)\/comments\/(\d+)$/);
      if (matCommentDel && method === "DELETE") {
        if (!hasPerm(user, "materials")) return json({ success: false, error: "Permission denied." }, 403);
        await env.DB.prepare("DELETE FROM material_comments WHERE id = ? AND material_id = ?")
          .bind(Number(matCommentDel[2]), Number(matCommentDel[1]))
          .run();
        return json({ success: true });
      }

      /* ---------- FAVORITES (MATERIALS & SUBJECTS) ---------- */
      if (method === "GET" && path === "/favorites") {
        const res = await env.DB.prepare("SELECT item_type, item_id, material_id FROM favorites WHERE user_id = ? ORDER BY created_at DESC")
          .bind(user.id)
          .all();
        const subjectIds = [];
        const materialIds = [];
        for (const r of res.results || []) {
          if (r.item_type === "subject") subjectIds.push(r.item_id);
          else materialIds.push(r.item_id || r.material_id);
        }
        return json({ success: true, subject_ids: subjectIds, material_ids: materialIds });
      }

      if (method === "POST" && path === "/favorites") {
        const body = await request.json();
        const itemType = body.item_type === "subject" ? "subject" : "material";
        const itemId = Number(body.item_id || body.material_id);
        if (!itemId) return json({ success: false, error: "item_id is required." }, 400);
        await env.DB.prepare(
          "INSERT OR IGNORE INTO favorites (user_id, item_type, item_id, material_id) VALUES (?, ?, ?, ?)"
        )
          .bind(user.id, itemType, itemId, itemType === "material" ? itemId : null)
          .run();
        return json({ success: true }, 201);
      }

      const favTypeMatch = path.match(/^\/favorites\/(subject|material)\/(\d+)$/);
      if (favTypeMatch && method === "DELETE") {
        await env.DB.prepare("DELETE FROM favorites WHERE user_id = ? AND item_type = ? AND item_id = ?")
          .bind(user.id, favTypeMatch[1], Number(favTypeMatch[2]))
          .run();
        return json({ success: true });
      }

      const favMatch = path.match(/^\/favorites\/(\d+)$/);
      if (favMatch && method === "DELETE") {
        await env.DB.prepare("DELETE FROM favorites WHERE user_id = ? AND item_type = 'material' AND (item_id = ? OR material_id = ?)")
          .bind(user.id, Number(favMatch[1]), Number(favMatch[1]))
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
        const stmts = questions.map((q) => {
          const opts = Array.isArray(q.opts) ? q.opts : (Array.isArray(q.options) ? q.options : []);
          return env.DB.prepare(
            "INSERT INTO quiz_questions (quiz_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES (?, ?, ?, ?, ?, ?, ?)"
          ).bind(
            quizId,
            String(q.question || q.q || "").trim(),
            String(q.option_a ?? opts[0] ?? "").trim(),
            String(q.option_b ?? opts[1] ?? "").trim(),
            String(q.option_c ?? opts[2] ?? "").trim(),
            String(q.option_d ?? opts[3] ?? "").trim(),
            normalizeCorrectAnswer(q.correct_answer ?? q.correct ?? q.correct_index)
          );
        });
        if (stmts.length) await env.DB.batch(stmts);
        return json({ success: true, id: quizId }, 201);
      }

      const quizQAddMatch = path.match(/^\/quizzes\/(\d+)\/questions$/);
      if (quizQAddMatch && method === "POST") {
        if (!hasPerm(user, "quizzes")) return json({ success: false, error: "Permission denied." }, 403);
        const quizId = Number(quizQAddMatch[1]);
        const q = await request.json();
        const opts = Array.isArray(q.opts) ? q.opts : (Array.isArray(q.options) ? q.options : []);
        const qText = String(q.question || q.q || "").trim();
        if (!qText) return json({ success: false, error: "Question text required." }, 400);
        const ins = await env.DB.prepare(
          "INSERT INTO quiz_questions (quiz_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
          .bind(
            quizId,
            qText,
            String(q.option_a ?? opts[0] ?? "").trim(),
            String(q.option_b ?? opts[1] ?? "").trim(),
            String(q.option_c ?? opts[2] ?? "").trim(),
            String(q.option_d ?? opts[3] ?? "").trim(),
            normalizeCorrectAnswer(q.correct_answer ?? q.correct ?? q.correct_index)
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
          const selected = rawSelected !== null && rawSelected !== undefined ? normalizeCorrectAnswer(rawSelected) : null;
          const correct = normalizeCorrectAnswer(q.correct_answer);
          const isCorrect = selected === correct;
          if (isCorrect) score++;
          return {
            question_id: q.id,
            question: q.question,
            selected,
            selected_index: selected ? correctLetterToIndex(selected) : null,
            correct,
            correct_index: correctLetterToIndex(correct),
            is_correct: isCorrect,
          };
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

      /* ---------- GROUP CHAT ---------- */
      if (method === "GET" && path === "/chat/state") {
        const group = await ensureChatGroup(env.DB);
        const chatStatus = getChatMemberStatus(group, user.email);
        const meEmail = user.email.toLowerCase();
        const msgsRes =
          chatStatus === "member"
            ? await env.DB.prepare("SELECT * FROM chat_messages ORDER BY created_at ASC").all()
            : { results: [] };
        const readsRes = await env.DB.prepare("SELECT * FROM chat_reads").all();
        const reads = {};
        for (const r of readsRes.results || []) reads[r.user_email] = r.last_read_at;
        return json({
          success: true,
          group,
          messages: (msgsRes.results || []).map(formatChatMessageRow).filter((m) => !m.hiddenFor.includes(meEmail)),
          reads,
        });
      }

      if (method === "PATCH" && path === "/chat/group") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Only admins can edit the group." }, 403);
        }
        const group = await ensureChatGroup(env.DB);
        const body = await request.json();
        if (body.name !== undefined) {
          const n = String(body.name).trim();
          if (n.length < 1 || n.length > 60) return json({ success: false, error: "Group name must be 1–60 characters." }, 400);
          if (n !== group.name) {
            group.name = n;
            await addSystemChatMessage(env.DB, `${user.name} changed the group name to “${n}”`);
          }
        }
        if (body.description !== undefined) {
          const d = String(body.description).trim();
          if (d.length > 300) return json({ success: false, error: "Description is too long (max 300 characters)." }, 400);
          if (d !== group.description) {
            group.description = d;
            await addSystemChatMessage(env.DB, `${user.name} updated the group description`);
          }
        }
        if (body.photo !== undefined) {
          if (body.photo && (!/^data:image\/(jpeg|png|webp);base64,/.test(body.photo) || body.photo.length > 600000)) {
            return json({ success: false, error: "Invalid or too large photo." }, 400);
          }
          group.photo = body.photo || "";
          await addSystemChatMessage(env.DB, `${user.name} ${group.photo ? "changed" : "removed"} the group photo`);
        }
        await env.DB.prepare("UPDATE chat_groups SET name = ?, description = ?, photo = ? WHERE id = 1")
          .bind(group.name, group.description, group.photo)
          .run();
        return json({ success: true, group });
      }

      if (method === "POST" && path === "/chat/messages") {
        const group = await ensureChatGroup(env.DB);
        const meEmail = user.email.toLowerCase();
        const status = getChatMemberStatus(group, meEmail);
        if (status === "banned") return json({ success: false, error: "You are banned from this group." }, 403);
        if (status === "removed") return json({ success: false, error: "You are not a member of this group." }, 403);
        const restr = group.restrictions[meEmail] || {};
        if (restr.send === false) return json({ success: false, error: "An admin restricted you from sending messages." }, 403);
        const body = await request.json();
        if (body.attachment && restr.media === false) {
          return json({ success: false, error: "An admin restricted you from sending media." }, 403);
        }
        const text = String(body.text || "").trim();
        if (!text && !body.attachment) return json({ success: false, error: "Message is empty." }, 400);
        if (text.length > 4000) return json({ success: false, error: "Message is too long (max 4000 characters)." }, 400);

        const id = "gm_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
        const createdAt = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO chat_messages (id, author_id, author_name, author_email, author_role, text, attachment_json, reply_to, forwarded_from_json, reactions_json, hidden_for_json, pinned, edited, is_system, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', '[]', 0, 0, 0, ?)`
        )
          .bind(
            id,
            user.id,
            user.name,
            user.email,
            user.role,
            text,
            body.attachment ? JSON.stringify(body.attachment) : null,
            body.replyTo || null,
            body.forwardedFrom ? JSON.stringify(body.forwardedFrom) : null,
            createdAt
          )
          .run();
        const row = await env.DB.prepare("SELECT * FROM chat_messages WHERE id = ?").bind(id).first();
        return json({ success: true, message: formatChatMessageRow(row) }, 201);
      }

      const chatMsgMatch = path.match(/^\/chat\/messages\/([^/]+)$/);
      if (chatMsgMatch && method === "PATCH") {
        const msgId = chatMsgMatch[1];
        const row = await env.DB.prepare("SELECT * FROM chat_messages WHERE id = ?").bind(msgId).first();
        if (!row) return json({ success: false, error: "Message not found." }, 404);
        if (String(row.author_email || "").toLowerCase() !== user.email.toLowerCase()) {
          return json({ success: false, error: "You can only edit your own messages." }, 403);
        }
        const body = await request.json();
        const text = String(body.text || "").trim();
        if (!text || text.length > 4000) return json({ success: false, error: "Invalid message text." }, 400);
        const editedAt = new Date().toISOString();
        await env.DB.prepare("UPDATE chat_messages SET text = ?, edited = 1, edited_at = ? WHERE id = ?")
          .bind(text, editedAt, msgId)
          .run();
        return json({ success: true });
      }

      if (chatMsgMatch && method === "DELETE") {
        const msgId = chatMsgMatch[1];
        const mode = url.searchParams.get("mode") || "all";
        const row = await env.DB.prepare("SELECT * FROM chat_messages WHERE id = ?").bind(msgId).first();
        if (!row) return json({ success: false, error: "Message not found." }, 404);
        const meEmail = user.email.toLowerCase();
        if (mode === "me") {
          const hiddenFor = safeParseJson(row.hidden_for_json, []);
          if (!hiddenFor.includes(meEmail)) hiddenFor.push(meEmail);
          await env.DB.prepare("UPDATE chat_messages SET hidden_for_json = ? WHERE id = ?")
            .bind(JSON.stringify(hiddenFor), msgId)
            .run();
          return json({ success: true });
        }
        const isAuthor = String(row.author_email || "").toLowerCase() === meEmail;
        const canDel = isAuthor || user.role === "owner" || (user.role === "admin" && row.author_role !== "owner");
        if (!canDel) return json({ success: false, error: "You are not allowed to delete this message." }, 403);
        await env.DB.batch([
          env.DB.prepare("UPDATE chat_messages SET reply_to = NULL WHERE reply_to = ?").bind(msgId),
          env.DB.prepare("DELETE FROM chat_messages WHERE id = ?").bind(msgId),
        ]);
        return json({ success: true });
      }

      const chatReactMatch = path.match(/^\/chat\/messages\/([^/]+)\/react$/);
      if (chatReactMatch && method === "POST") {
        const msgId = chatReactMatch[1];
        const body = await request.json();
        const emoji = String(body.emoji || "").trim();
        if (!emoji) return json({ success: false, error: "Emoji is required." }, 400);
        const row = await env.DB.prepare("SELECT * FROM chat_messages WHERE id = ?").bind(msgId).first();
        if (!row) return json({ success: false, error: "Message not found." }, 404);
        const reactions = safeParseJson(row.reactions_json, {});
        if (!Array.isArray(reactions[emoji])) reactions[emoji] = [];
        const meEmail = user.email.toLowerCase();
        const idx = reactions[emoji].indexOf(meEmail);
        if (idx >= 0) reactions[emoji].splice(idx, 1);
        else reactions[emoji].push(meEmail);
        await env.DB.prepare("UPDATE chat_messages SET reactions_json = ? WHERE id = ?")
          .bind(JSON.stringify(reactions), msgId)
          .run();
        return json({ success: true, reactions });
      }

      const chatPinMatch = path.match(/^\/chat\/messages\/([^/]+)\/pin$/);
      if (chatPinMatch && method === "POST") {
        if (user.role !== "owner" && user.role !== "admin") {
          return json({ success: false, error: "Only admins can pin messages." }, 403);
        }
        const msgId = chatPinMatch[1];
        const row = await env.DB.prepare("SELECT * FROM chat_messages WHERE id = ?").bind(msgId).first();
        if (!row || row.is_system === 1) return json({ success: false, error: "Message not found." }, 404);
        const nextPin = row.pinned === 1 ? 0 : 1;
        await env.DB.batch([
          env.DB.prepare("UPDATE chat_messages SET pinned = 0"),
          env.DB.prepare("UPDATE chat_messages SET pinned = ? WHERE id = ?").bind(nextPin, msgId),
        ]);
        return json({ success: true, pinned: nextPin === 1 });
      }

      if (method === "POST" && path === "/chat/read") {
        const body = await request.json().catch(() => ({}));
        const ts = String(body.last_read_at || new Date().toISOString());
        await env.DB.prepare(
          `INSERT INTO chat_reads (user_email, last_read_at) VALUES (?, ?)
           ON CONFLICT(user_email) DO UPDATE SET last_read_at = MAX(chat_reads.last_read_at, excluded.last_read_at)`
        )
          .bind(user.email.toLowerCase(), ts)
          .run();
        return json({ success: true });
      }

      const chatMemberMatch = path.match(/^\/chat\/members\/(add|remove|ban|unban|restrict)$/);
      if (chatMemberMatch && method === "POST") {
        const action = chatMemberMatch[1];
        const body = await request.json();
        const targetEmail = String(body.email || "").trim().toLowerCase();
        const targetRow = await env.DB.prepare("SELECT * FROM users WHERE LOWER(email) = ?").bind(targetEmail).first();
        const target = normalizeUserRow(targetRow);
        if (!target) return json({ success: false, error: "User not found." }, 404);
        const group = await ensureChatGroup(env.DB);
        const meEmail = user.email.toLowerCase();

        if (action === "add") {
          if (user.role !== "owner" && user.role !== "admin") return json({ success: false, error: "Only admins can add members." }, 403);
          if (group.banned.includes(targetEmail)) return json({ success: false, error: "Unban this member first." }, 400);
          group.removed = group.removed.filter((x) => x !== targetEmail);
          await addSystemChatMessage(env.DB, `${user.name} added ${target.name}`);
        } else {
          const canManage =
            meEmail !== targetEmail &&
            target.role !== "owner" &&
            (user.role === "owner" || (user.role === "admin" && target.role === "student"));
          if (!canManage) return json({ success: false, error: "You are not allowed to manage this member." }, 403);

          if (action === "remove") {
            if (!group.removed.includes(targetEmail)) group.removed.push(targetEmail);
            await addSystemChatMessage(env.DB, `${user.name} removed ${target.name}`);
          } else if (action === "ban") {
            if (!group.banned.includes(targetEmail)) group.banned.push(targetEmail);
            group.removed = group.removed.filter((x) => x !== targetEmail);
            await addSystemChatMessage(env.DB, `${user.name} banned ${target.name}`);
          } else if (action === "unban") {
            group.banned = group.banned.filter((x) => x !== targetEmail);
            if (!group.removed.includes(targetEmail)) group.removed.push(targetEmail);
            await addSystemChatMessage(env.DB, `${user.name} unbanned ${target.name}`);
          } else if (action === "restrict") {
            const r = Object.assign({}, group.restrictions[targetEmail] || {});
            if (typeof body.send === "boolean") r.send = body.send;
            if (typeof body.media === "boolean") r.media = body.media;
            if (r.send === false) r.media = false;
            if (r.send !== false && r.media !== false) delete group.restrictions[targetEmail];
            else group.restrictions[targetEmail] = r;
          }
        }

        await env.DB.prepare(
          "UPDATE chat_groups SET removed_json = ?, banned_json = ?, restrictions_json = ? WHERE id = 1"
        )
          .bind(JSON.stringify(group.removed), JSON.stringify(group.banned), JSON.stringify(group.restrictions))
          .run();
        return json({ success: true, group });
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
        if (!["approved", "pending_approval", "rejected", "suspended"].includes(status)) {
          return json({ success: false, error: "Invalid status." }, 400);
        }
        const cols = await getTableCols(env.DB, "users");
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
        const cols = await getTableCols(env.DB, "users");
        if (existing) {
          if (cols.has("permissions_json") && cols.has("status")) {
            await env.DB.prepare("UPDATE users SET role = 'admin', status = 'approved', email_verified = 1, permissions_json = ? WHERE id = ?")
              .bind(JSON.stringify(permissions), existing.id)
              .run();
          } else {
            await env.DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(existing.id).run();
          }
        } else {
          const pwdHash = await hashPassword(String(body.password || toHex(crypto.getRandomValues(new Uint8Array(9)))));
          if (cols.has("permissions_json") && cols.has("status")) {
            await env.DB.prepare(
              "INSERT INTO users (name, email, password_hash, role, status, email_verified, permissions_json) VALUES (?, ?, ?, 'admin', 'approved', 1, ?)"
            )
              .bind(name, email, pwdHash, JSON.stringify(permissions))
              .run();
          } else {
            await env.DB.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'admin')")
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
        const cols = await getTableCols(env.DB, "users");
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
