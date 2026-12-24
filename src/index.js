
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const PBKDF2_ITERATIONS = 210000;

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function randomHex(bytes = 32) {
  const array = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(array, b => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password, salt = randomHex()) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  const hash = Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt}$${hash}`;
}

async function verifyPassword(password, stored) {
  const [algorithm, iterations, salt, expected] = stored.split("$");

  if (algorithm !== "pbkdf2" ||
      Number(iterations) !== PBKDF2_ITERATIONS ||
      !salt || !expected) return false;

  const actual = await hashPassword(password, salt);
  const actualHash = actual.split("$")[3];

  return actualHash === expected;
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  for (const item of cookies.split(";")) {
    const [key, ...value] = item.trim().split("=");
    if (key === name) return value.join("=");
  }

  return null;
}

function sessionCookie(token, maxAge) {
  return `aurafx_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function createSession(env, userId) {
  const token = randomHex(32);
  const tokenHash = await sha256(token);
  const expiresAt = new Date(Date.now() + SESSION_DURATION).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(crypto.randomUUID(), userId, tokenHash, expiresAt).run();

  return token;
}

async function getUser(request, env) {
  const token = getCookie(request, "aurafx_session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT users.id, users.email, users.role, users.status
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
  `).bind(tokenHash, new Date().toISOString()).first();

  if (!session || session.status !== "active") return null;

  return session;
}

async function readBody(request) {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 10000) throw new Error("Request too large.");

  return await request.json();
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === "/api/health" && method === "GET") {
    try {
      await env.DB.prepare("SELECT 1").first();
      return json({
        success: true,
        application: "AURAFX",
        database: "connected",
        mode: "research_simulation"
      });
    } catch {
      return json({ success: false, database: "unavailable" }, 503);
    }
  }

  if (path === "/api/auth/register" && method === "POST") {
    try {
      const body = await readBody(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
          email.length > 254) {
        return json({ success: false, message: "Enter a valid email address." }, 400);
      }

      if (password.length < 12 || password.length > 128) {
        return json({
          success: false,
          message: "Password must be between 12 and 128 characters."
        }, 400);
      }

      const existing = await env.DB.prepare(
        "SELECT id FROM users WHERE email = ?"
      ).bind(email).first();

      if (existing) {
        return json({ success: false, message: "Unable to create this account." }, 409);
      }

      const userId = crypto.randomUUID();
      const passwordHash = await hashPassword(password);

      await env.DB.prepare(`
        INSERT INTO users (id, email, password_hash, role, status)
        VALUES (?, ?, ?, 'user', 'active')
      `).bind(userId, email, passwordHash).run();

      const token = await createSession(env, userId);

      return json({
        success: true,
        message: "Account created successfully.",
        user: { id: userId, email, role: "user" }
      }, 201, {
        "Set-Cookie": sessionCookie(token, SESSION_DURATION / 1000)
      });
    } catch {
      return json({ success: false, message: "Registration failed." }, 400);
    }
  }

  if (path === "/api/auth/login" && method === "POST") {
    try {
      const body = await readBody(request);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      const user = await env.DB.prepare(`
        SELECT id, email, password_hash, role, status
        FROM users WHERE email = ?
      `).bind(email).first();

      if (!user || !(await verifyPassword(password, user.password_hash))) {
        return json({ success: false, message: "Invalid email or password." }, 401);
      }

      if (user.status !== "active") {
        return json({ success: false, message: "Account is not active." }, 403);
      }

      const token = await createSession(env, user.id);

      return json({
        success: true,
        message: "Login successful.",
        user: { id: user.id, email: user.email, role: user.role }
      }, 200, {
        "Set-Cookie": sessionCookie(token, SESSION_DURATION / 1000)
      });
    } catch {
      return json({ success: false, message: "Login failed." }, 400);
    }
  }

  if (path === "/api/auth/me" && method === "GET") {
    const user = await getUser(request, env);

    if (!user) {
      return json({ success: false, message: "Not authenticated." }, 401);
    }

    return json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        role: user.role
      }
    });
  }

  if (path === "/api/auth/logout" && method === "POST") {
    const token = getCookie(request, "aurafx_session");

    if (token) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(await sha256(token)).run();
    }

    return json({ success: true, message: "Logged out." }, 200, {
      "Set-Cookie": sessionCookie("", 0)
    });
  }

  if (path.startsWith("/api/")) {
    return json({ success: false, message: "API endpoint not found." }, 404);
  }

  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return await handleApi(request, env);
    } catch {
      return json({ success: false, message: "Internal server error." }, 500);
    }
  }
};
