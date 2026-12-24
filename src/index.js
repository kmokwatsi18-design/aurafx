9
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const PBKDF2_ITERATIONS = 210000;
const MAX_BODY_SIZE = 300000;

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function randomHex(bytes = 32) {
  return Array.from(
    crypto.getRandomValues(new Uint8Array(bytes)),
    b => b.toString(16).padStart(2, "0")
  ).join("");
}

async function sha256(value) {
  const result = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(result))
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

  const result = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: new TextEncoder().encode(salt),
    iterations: PBKDF2_ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  const hash = Array.from(new Uint8Array(result))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt}$${hash}`;
}

async function verifyPassword(password, stored) {
  const [algorithm, iterations, salt, expected] = stored.split("$");

  if (
    algorithm !== "pbkdf2" ||
    Number(iterations) !== PBKDF2_ITERATIONS ||
    !salt || !expected
  ) return false;

  const actual = (await hashPassword(password, salt)).split("$")[3];

  if (actual.length !== expected.length) return false;

  let difference = 0;
  for (let i = 0; i < actual.length; i++) {
    difference |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  }

  return difference === 0;
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  for (const item of cookies.split(";")) {
    const [key, ...value] = item.trim().split("=");
    if (key === name) return value.join("=");
  }

  return null;
}

function cookie(token, maxAge) {
  return `aurafx_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function readBody(request) {
  const length = Number(request.headers.get("Content-Length") || 0);

  if (length > MAX_BODY_SIZE) {
    throw new Error("Request too large.");
  }

  const text = await request.text();

  if (text.length > MAX_BODY_SIZE) {
    throw new Error("Request too large.");
  }

  return JSON.parse(text);
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");

  return !origin || origin === new URL(request.url).origin;
}

async function createSession(env, userId) {
  const token = randomHex();
  const tokenHash = await sha256(token);

  const expiresAt = new Date(
    Date.now() + SESSION_DURATION
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions
      (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    userId,
    tokenHash,
    expiresAt
  ).run();

  return token;
}

async function getUser(request, env) {
  const token = getCookie(request, "aurafx_session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  const user = await env.DB.prepare(`
    SELECT users.id, users.email, users.role, users.status
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
  `).bind(
    tokenHash,
    new Date().toISOString()
  ).first();

  if (!user || user.status !== "active") return null;

  return user;
}

/* ==========================================
   TECHNICAL ANALYSIS ENGINE
========================================== */

function emaSeries(values, period) {
  const output = Array(values.length).fill(null);

  if (values.length < period) return output;

  let average = 0;

  for (let i = 0; i < period; i++) {
    average += values[i];
  }

  average /= period;
  output[period - 1] = average;

  const multiplier = 2 / (period + 1);

  for (let i = period; i < values.length; i++) {
    average =
      values[i] * multiplier +
      average * (1 - multiplier);

    output[i] = average;
  }

  return output;
}

function rsiValue(values, period = 14) {
  if (values.length <= period) return null;

  let gains = 0;
  let losses = 0;

  for (let i = 1; i <= period; i++) {
    const change = values[i] - values[i - 1];

    gains += Math.max(change, 0);
    losses += Math.max(-change, 0);
  }

  let averageGain = gains / period;
  let averageLoss = losses / period;

  for (let i = period + 1; i < values.length; i++) {
    const change = values[i] - values[i - 1];

    averageGain =
      (averageGain * (period - 1) + Math.max(change, 0)) / period;

    averageLoss =
      (averageLoss * (period - 1) + Math.max(-change, 0)) / period;
  }

  if (averageLoss === 0) return 100;

  const rs = averageGain / averageLoss;
  return 100 - (100 / (1 + rs));
}

function atrSeries(candles, period = 14) {
  const trueRanges = [];

  for (let i = 0; i < candles.length; i++) {
    const candle = candles[i];
    const previousClose = i > 0 ? candles[i - 1].close : candle.close;

    trueRanges.push(Math.max(
      candle.high - candle.low,
      Math.abs(candle.high - previousClose),
      Math.abs(candle.low - previousClose)
    ));
  }

  const output = Array(candles.length).fill(null);

  if (candles.length < period) return output;

  let average = trueRanges
    .slice(0, period)
    .reduce((sum, value) => sum + value, 0) / period;

  output[period - 1] = average;

  for (let i = period; i < trueRanges.length; i++) {
    average =
      (average * (period - 1) + trueRanges[i]) / period;

    output[i] = average;
  }

  return output;
}

function analyzeCandles(input, symbol, timeframe) {
  if (!Array.isArray(input) || input.length < 60 || input.length > 500) {
    throw new Error("Provide between 60 and 500 candles.");
  }

  const candles = input.map(c => {
    const candle = {
      open: Number(c.open),
      high: Number(c.high),
      low: Number(c.low),
      close: Number(c.close),
      volume: Number(c.volume ?? 0)
    };

    const numbers = Object.values(candle);

    if (!numbers.every(Number.isFinite)) {
      throw new Error("Invalid candle data.");
    }

    if (
      candle.open <= 0 ||
      candle.close <= 0 ||
      candle.low <= 0 ||
      candle.high <= 0 ||
      candle.volume < 0 ||
      candle.high < Math.max(candle.open, candle.close) ||
      candle.low > Math.min(candle.open, candle.close) ||
      candle.high < candle.low
    ) {
      throw new Error("One or more candles contain invalid OHLC values.");
    }

    return candle;
  });

  const closes = candles.map(c => c.close);
  const latest = candles[candles.length - 1];
  const previous = candles[candles.length - 2];

  const ema20Series = emaSeries(closes, 20);
  const ema50Series = emaSeries(closes, 50);

  const ema20 = ema20Series.at(-1);
  const ema50 = ema50Series.at(-1);

  const rsi = rsiValue(closes);
  const atrValues = atrSeries(candles);
  const atr = atrValues.at(-1);

  // MACD: 12 / 26 / 9
  const ema12 = emaSeries(closes, 12);
  const ema26 = emaSeries(closes, 26);

  const macd = closes.map((_, i) =>
    ema12[i] !== null && ema26[i] !== null
      ? ema12[i] - ema26[i]
      : null
  );

  const validMacd = macd.filter(v => v !== null);
  const signalSeries = emaSeries(validMacd, 9);

  const macdLine = validMacd.at(-1);
  const signalLine = signalSeries.at(-1);

  const histogram =
    macdLine !== null && signalLine !== null
      ? macdLine - signalLine
      : null;

  // Recent historical structure
  const recent = candles.slice(-20);

  const recentHigh = Math.max(...recent.map(c => c.high));
  const recentLow = Math.min(...recent.map(c => c.low));

  const priceChange20 =
    ((latest.close - closes[closes.length - 21]) /
      closes[closes.length - 21]) * 100;

  // EMA alignment is an observation, not a trade signal.
  let structure = "mixed alignment";

  if (latest.close > ema20 && ema20 > ema50) {
    structure = "upward alignment";
  } else if (latest.close < ema20 && ema20 < ema50) {
    structure = "downward alignment";
  }

  let momentum = "neutral momentum";

  if (rsi >= 60) {
    momentum = "stronger positive momentum";
  } else if (rsi <= 40) {
    momentum = "weaker momentum";
  }

  let macdState = "near signal line";

  if (histogram > 0) macdState = "above signal line";
  if (histogram < 0) macdState = "below signal line";

  const historicalAtr = atrValues
    .filter(v => v !== null)
    .slice(-20);

  const averageAtr = historicalAtr.reduce(
    (sum, value) => sum + value, 0
  ) / historicalAtr.length;

  const volatilityRatio = averageAtr > 0
    ? atr / averageAtr
    : null;

  let volatility = "typical recent volatility";

  if (volatilityRatio !== null && volatilityRatio > 1.25) {
    volatility = "elevated recent volatility";
  } else if (volatilityRatio !== null && volatilityRatio < 0.8) {
    volatility = "subdued recent volatility";
  }

  const volumeValues = candles
    .slice(-20)
    .map(c => c.volume);

  const averageVolume = volumeValues.reduce(
    (sum, value) => sum + value, 0
  ) / volumeValues.length;

  return {
    engine: "AURAFX Technical Intelligence",
    engine_version: "1.0.0",
    classification: "historical_technical_research",
    symbol,
    timeframe,
    candles_analyzed: candles.length,

    latest_observation: {
      close: latest.close,
      previous_close: previous.close,
      price_change_last_20_bars_percent:
        Number(priceChange20.toFixed(4))
    },

    indicators: {
      ema_20: Number(ema20.toFixed(6)),
      ema_50: Number(ema50.toFixed(6)),
      rsi_14: Number(rsi.toFixed(2)),
      atr_14: Number(atr.toFixed(6)),
      macd_line: Number(macdLine.toFixed(6)),
      macd_signal: Number(signalLine.toFixed(6)),
      macd_histogram: Number(histogram.toFixed(6))
    },

    observations: {
      ema_structure: structure,
      momentum,
      macd_state: macdState,
      volatility,
      recent_high: recentHigh,
      recent_low: recentLow,
      average_volume_20_bars: Number(averageVolume.toFixed(4))
    },

    methodology: {
      ema: "Exponential moving averages",
      rsi: "Wilder relative strength index",
      atr: "Wilder average true range",
      macd: "12, 26, 9"
    },

    limitations: [
      "Uses supplied historical candle data only.",
      "Does not forecast future prices.",
      "Does not generate trade entries or exits.",
      "Does not place orders or connect to a broker.",
      "Technical observations can be incomplete or wrong."
    ]
  };
}

/* ==========================================
   API ROUTES
========================================== */

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === "/api/health" && method === "GET") {
    await env.DB.prepare("SELECT 1").first();

    return json({
      success: true,
      application: "AURAFX",
      database: "connected",
      research_engine: "ready",
      mode: "research_simulation"
    });
  }

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    if (!sameOrigin(request)) {
      return json({
        success: false,
        message: "Request origin rejected."
      }, 403);
    }
  }

  if (path === "/api/auth/register" && method === "POST") {
    const body = await readBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254) {
      return json({ success: false, message: "Enter a valid email." }, 400);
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
      return json({
        success: false,
        message: "Unable to create this account."
      }, 409);
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);

    try {
      await env.DB.prepare(`
        INSERT INTO users
          (id, email, password_hash, role, status)
        VALUES (?, ?, ?, 'user', 'active')
      `).bind(userId, email, passwordHash).run();
    } catch {
      return json({ success: false, message: "Registration failed." }, 409);
    }

    const token = await createSession(env, userId);

    return json({
      success: true,
      message: "Account created.",
      user: { id: userId, email, role: "user" }
    }, 201, {
      "Set-Cookie": cookie(token, SESSION_DURATION / 1000)
    });
  }

  if (path === "/api/auth/login" && method === "POST") {
    const body = await readBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    const user = await env.DB.prepare(`
      SELECT id, email, password_hash, role, status
      FROM users
      WHERE email = ?
    `).bind(email).first();

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return json({
        success: false,
        message: "Invalid email or password."
      }, 401);
    }

    if (user.status !== "active") {
      return json({
        success: false,
        message: "Account is not active."
      }, 403);
    }

    const token = await createSession(env, user.id);

    return json({
      success: true,
      message: "Login successful.",
      user: { id: user.id, email: user.email, role: user.role }
    }, 200, {
      "Set-Cookie": cookie(token, SESSION_DURATION / 1000)
    });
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

    return json({ success: true }, 200, {
      "Set-Cookie": cookie("", 0)
    });
  }

  // Authenticated technical research scan
  if (path === "/api/research/analyze" && method === "POST") {
    const user = await getUser(request, env);

    if (!user) {
      return json({ success: false, message: "Authentication required." }, 401);
    }

    const body = await readBody(request);

    const symbol = String(body.symbol || "").trim().toUpperCase();
    const timeframe = String(body.timeframe || "").trim();

    if (!/^[A-Z0-9._-]{2,20}$/.test(symbol)) {
      return json({ success: false, message: "Invalid symbol." }, 400);
    }

    const supportedTimeframes = [
      "1m", "5m", "15m", "30m", "1h", "4h", "1d", "1w"
    ];

    if (!supportedTimeframes.includes(timeframe)) {
      return json({ success: false, message: "Unsupported timeframe." }, 400);
    }

    let analysis;

    try {
      analysis = analyzeCandles(body.candles, symbol, timeframe);
    } catch (error) {
      return json({
        success: false,
        message: error.message || "Analysis could not be completed."
      }, 400);
    }

    const scanId = crypto.randomUUID();

    await env.DB.prepare(`
      INSERT INTO scans
        (id, user_id, symbol, timeframe, analysis_type, result_json, status)
      VALUES (?, ?, ?, ?, 'technical_snapshot', ?, 'completed')
    `).bind(
      scanId,
      user.id,
      symbol,
      timeframe,
      JSON.stringify(analysis)
    ).run();

    return json({
      success: true,
      scan_id: scanId,
      analysis
    });
  }

  // Recent research history
  if (path === "/api/research/history" && method === "GET") {
    const user = await getUser(request, env);

    if (!user) {
      return json({ success: false, message: "Authentication required." }, 401);
    }

    const rows = await env.DB.prepare(`
      SELECT id, symbol, timeframe, result_json, created_at
      FROM scans
      WHERE user_id = ?
      ORDER BY created_at DESC
      LIMIT 20
    `).bind(user.id).all();

    return json({
      success: true,
      scans: (rows.results || []).map(row => ({
        id: row.id,
        symbol: row.symbol,
        timeframe: row.timeframe,
        created_at: row.created_at,
        analysis: JSON.parse(row.result_json)
      }))
    });
  }

  if (path.startsWith("/api/")) {
    return json({
      success: false,
      message: "API endpoint not found."
    }, 404);
  }

  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return await handleApi(request, env);
    } catch (error) {
      return json({
        success: false,
        message: "Internal server error."
      }, 500);
    }
  }
};

const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000;
const PBKDF2_ITERATIONS = 310000;
const MAX_BODY_BYTES = 300_000;
const SCAN_CREDIT_COST = 1;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function secureResponse(response) {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("X-Frame-Options", "DENY");
  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()"
  );

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function randomHex(byteLength = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));

  return Array.from(bytes, byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

async function hashPassword(password, salt = randomHex(16)) {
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

  const hash = Array.from(new Uint8Array(bits), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");

  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt}$${hash}`;
}

async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== "string") return false;

  const [algorithm, iterationsText, salt, expected] =
    storedHash.split("$");

  const iterations = Number(iterationsText);

  if (
    algorithm !== "pbkdf2" ||
    !Number.isInteger(iterations) ||
    iterations < 100000 ||
    iterations > 1000000 ||
    !salt ||
    !/^[a-f0-9]{64}$/i.test(expected || "")
  ) {
    return false;
  }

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
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const actual = Array.from(new Uint8Array(bits), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");

  if (actual.length !== expected.length) return false;

  let difference = 0;

  for (let index = 0; index < actual.length; index++) {
    difference |=
      actual.charCodeAt(index) ^ expected.charCodeAt(index);
  }

  return difference === 0;
}

/* =========================================================
   SESSION AND REQUEST SECURITY
========================================================= */

const SESSION_COOKIE = "aurafx_session";

function getCookie(request, cookieName) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");

    if (separator < 0) continue;

    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();

    if (name === cookieName) return value;
  }

  return null;
}

function sessionCookie(token, maxAgeSeconds) {
  return (
    `${SESSION_COOKIE}=${token}; ` +
    "HttpOnly; Secure; SameSite=Strict; Path=/; " +
    `Max-Age=${maxAgeSeconds}`
  );
}

function clearSessionCookie() {
  return (
    `${SESSION_COOKIE}=; HttpOnly; Secure; ` +
    "SameSite=Strict; Path=/; Max-Age=0"
  );
}

async function readJson(request) {
  const contentType = request.headers.get("Content-Type") || "";

  if (!contentType.toLowerCase().includes("application/json")) {
    throw new HttpError(415, "Send this request as JSON.");
  }

  const declaredLength = Number(
    request.headers.get("Content-Length") || 0
  );

  if (declaredLength > MAX_BODY_BYTES) {
    throw new HttpError(413, "Request body is too large.");
  }

  const text = await request.text();

  if (
    new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES
  ) {
    throw new HttpError(413, "Request body is too large.");
  }

  try {
    const value = JSON.parse(text);

    if (
      !value ||
      typeof value !== "object" ||
      Array.isArray(value)
    ) {
      throw new Error("Expected a JSON object.");
    }

    return value;
  } catch {
    throw new HttpError(400, "Invalid JSON request body.");
  }
}

function enforceSameOrigin(request) {
  const requestUrl = new URL(request.url);
  const origin = request.headers.get("Origin");
  const fetchSite = request.headers.get("Sec-Fetch-Site");

  if (origin && origin !== requestUrl.origin) {
    throw new HttpError(403, "Request origin rejected.");
  }

  if (fetchSite === "cross-site") {
    throw new HttpError(403, "Cross-site request rejected.");
  }
}

function normaliseEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function validEmail(email) {
  return (
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  );
}

async function createSession(env, userId) {
  const token = randomHex(32);
  const tokenHash = await sha256(token);

  const expiresAt = new Date(
    Date.now() + SESSION_DURATION_MS
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    userId,
    tokenHash,
    expiresAt
  ).run();

  return token;
}

async function getUser(request, env) {
  const token = getCookie(request, SESSION_COOKIE);

  if (!token) return null;

  const tokenHash = await sha256(token);

  const user = await env.DB.prepare(`
    SELECT
      users.id,
      users.email,
      users.role,
      users.status,
      COALESCE(user_credits.balance, 0) AS credits
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    LEFT JOIN user_credits
      ON user_credits.user_id = users.id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    LIMIT 1
  `).bind(
    tokenHash,
    new Date().toISOString()
  ).first();

  if (!user || user.status !== "active") {
    return null;
  }

  return user;
}

async function requireAdmin(request, env) {
  const user = await getUser(request, env);

  if (!user) {
    return {
      user: null,
      response: json({
        success: false,
        message: "Authentication required."
      }, 401)
    };
  }

  if (user.role !== "admin") {
    return {
      user: null,
      response: json({
        success: false,
        message: "Administrator access required."
      }, 403)
    };
  }

  return {
    user,
    response: null
  };
}

/* =========================================================
   HISTORICAL TECHNICAL RESEARCH ENGINE
   Historical analysis only. No future-price forecasts,
   personalised entry instructions, broker connections,
   or live order execution.
========================================================= */

function emaSeries(values, period) {
  const output = Array(values.length).fill(null);

  if (values.length < period) return output;

  let average =
    values.slice(0, period).reduce(
      (sum, value) => sum + value,
      0
    ) / period;

  output[period - 1] = average;

  const multiplier = 2 / (period + 1);

  for (let index = period; index < values.length; index++) {
    average =
      values[index] * multiplier +
      average * (1 - multiplier);

    output[index] = average;
  }

  return output;
}

function rsiValue(values, period = 14) {
  if (values.length <= period) return null;

  let gains = 0;
  let losses = 0;

  for (let index = 1; index <= period; index++) {
    const change = values[index] - values[index - 1];

    gains += Math.max(change, 0);
    losses += Math.max(-change, 0);
  }

  let averageGain = gains / period;
  let averageLoss = losses / period;

  for (
    let index = period + 1;
    index < values.length;
    index++
  ) {
    const change = values[index] - values[index - 1];

    averageGain =
      (averageGain * (period - 1) +
        Math.max(change, 0)) / period;

    averageLoss =
      (averageLoss * (period - 1) +
        Math.max(-change, 0)) / period;
  }

  if (averageLoss === 0) return 100;
  if (averageGain === 0) return 0;

  const relativeStrength = averageGain / averageLoss;

  return 100 - 100 / (1 + relativeStrength);
}

function atrSeries(candles, period = 14) {
  const trueRanges = candles.map((candle, index) => {
    const previousClose =
      index > 0
        ? candles[index - 1].close
        : candle.close;

    return Math.max(
      candle.high - candle.low,
      Math.abs(candle.high - previousClose),
      Math.abs(candle.low - previousClose)
    );
  });

  const output = Array(candles.length).fill(null);

  if (candles.length < period) return output;

  let average =
    trueRanges.slice(0, period).reduce(
      (sum, value) => sum + value,
      0
    ) / period;

  output[period - 1] = average;

  for (
    let index = period;
    index < trueRanges.length;
    index++
  ) {
    average =
      (average * (period - 1) + trueRanges[index]) /
      period;

    output[index] = average;
  }

  return output;
}

function normaliseCandles(input) {
  if (
    !Array.isArray(input) ||
    input.length < 60 ||
    input.length > 500
  ) {
    throw new HttpError(
      400,
      "Provide between 60 and 500 historical candles."
    );
  }

  return input.map((item, index) => {
    if (!item || typeof item !== "object") {
      throw new HttpError(
        400,
        `Invalid candle at row ${index + 1}.`
      );
    }

    const candle = {
      open: Number(item.open),
      high: Number(item.high),
      low: Number(item.low),
      close: Number(item.close),
      volume: Number(item.volume ?? 0)
    };

    if (!Object.values(candle).every(Number.isFinite)) {
      throw new HttpError(
        400,
        `Invalid numeric data at candle ${index + 1}.`
      );
    }

    if (
      candle.open <= 0 ||
      candle.high <= 0 ||
      candle.low <= 0 ||
      candle.close <= 0 ||
      candle.volume < 0 ||
      candle.high < Math.max(candle.open, candle.close) ||
      candle.low > Math.min(candle.open, candle.close) ||
      candle.high < candle.low
    ) {
      throw new HttpError(
        400,
        `Invalid OHLC values at candle ${index + 1}.`
      );
    }

    return candle;
  });
}

function analyzeCandles(input, symbol, timeframe) {
  const candles = normaliseCandles(input);
  const closes = candles.map(candle => candle.close);

  const latest = candles[candles.length - 1];
  const previous = candles[candles.length - 2];

  const ema20 = emaSeries(closes, 20).at(-1);
  const ema50 = emaSeries(closes, 50).at(-1);
  const rsi = rsiValue(closes, 14);

  const atrValues = atrSeries(candles, 14);
  const atr = atrValues.at(-1);

  const ema12Series = emaSeries(closes, 12);
  const ema26Series = emaSeries(closes, 26);

  const macdSeries = closes.map((_, index) => {
    const fast = ema12Series[index];
    const slow = ema26Series[index];

    return fast === null || slow === null
      ? null
      : fast - slow;
  });

  const validMacd = macdSeries.filter(
    value => value !== null
  );

  const signalSeries = emaSeries(validMacd, 9);
  const macdLine = validMacd.at(-1);
  const macdSignal = signalSeries.at(-1);
  const macdHistogram = macdLine - macdSignal;

  const recent = candles.slice(-20);

  const recentHigh = Math.max(
    ...recent.map(candle => candle.high)
  );

  const recentLow = Math.min(
    ...recent.map(candle => candle.low)
  );

  const referenceClose = closes[closes.length - 21];

  const change20 =
    ((latest.close - referenceClose) / referenceClose) * 100;

  let emaStructure = "mixed alignment";

  if (latest.close > ema20 && ema20 > ema50) {
    emaStructure = "upward alignment";
  }

  if (latest.close < ema20 && ema20 < ema50) {
    emaStructure = "downward alignment";
  }

  let momentum = "neutral momentum";

  if (rsi >= 60) {
    momentum = "stronger positive momentum";
  }

  if (rsi <= 40) {
    momentum = "weaker momentum";
  }

  let macdState = "near signal line";

  if (macdHistogram > 0) {
    macdState = "above signal line";
  }

  if (macdHistogram < 0) {
    macdState = "below signal line";
  }

  const recentAtr = atrValues
    .filter(value => value !== null)
    .slice(-20);

  const averageAtr =
    recentAtr.reduce((sum, value) => sum + value, 0) /
    recentAtr.length;

  const volatilityRatio =
    averageAtr > 0 ? atr / averageAtr : null;

  let volatility = "typical recent volatility";

  if (volatilityRatio !== null && volatilityRatio > 1.25) {
    volatility = "elevated recent volatility";
  }

  if (volatilityRatio !== null && volatilityRatio < 0.8) {
    volatility = "subdued recent volatility";
  }

  const volumes = recent.map(candle => candle.volume);

  const averageVolume =
    volumes.reduce((sum, value) => sum + value, 0) /
    volumes.length;

  return {
    engine: "AURAFX Technical Intelligence",
    engine_version: "2.0.0",
    classification: "historical_technical_research",
    symbol,
    timeframe,
    candles_analyzed: candles.length,

    latest_observation: {
      close: latest.close,
      previous_close: previous.close,
      price_change_last_20_bars_percent:
        Number(change20.toFixed(4))
    },

    indicators: {
      ema_20: Number(ema20.toFixed(6)),
      ema_50: Number(ema50.toFixed(6)),
      rsi_14: Number(rsi.toFixed(2)),
      atr_14: Number(atr.toFixed(6)),
      macd_line: Number(macdLine.toFixed(6)),
      macd_signal: Number(macdSignal.toFixed(6)),
      macd_histogram: Number(macdHistogram.toFixed(6))
    },

    observations: {
      ema_structure: emaStructure,
      momentum,
      macd_state: macdState,
      volatility,
      recent_high: recentHigh,
      recent_low: recentLow,
      average_volume_20_bars:
        Number(averageVolume.toFixed(4))
    },

    methodology: {
      ema: "Exponential moving average",
      rsi: "Wilder relative strength index",
      atr: "Wilder average true range",
      macd: "12, 26, 9"
    },

    limitations: [
      "Uses only the historical candles supplied by the user.",
      "Does not forecast future prices or produce trade entries.",
      "Does not provide personalised investment recommendations.",
      "Does not connect to brokers or place live orders.",
      "Historical observations can be incomplete or incorrect."
    ]
  };
}

/* =========================================================
   API ROUTES
========================================================= */

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (!env.DB || !env.ASSETS) {
    throw new Error(
      "Required Worker bindings DB and ASSETS are missing."
    );
  }

  if (method === "OPTIONS") {
    return new Response(null, { status: 204 });
  }

  if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    enforceSameOrigin(request);
  }

  /* -------------------- HEALTH -------------------- */

  if (path === "/api/health" && method === "GET") {
    try {
      const row = await env.DB.prepare(`
        SELECT
          (SELECT COUNT(*) FROM users) AS users_count,
          (SELECT COUNT(*) FROM user_credits) AS wallets_count,
          (SELECT COUNT(*) FROM scans) AS scans_count
      `).first();

      return json({
        success: true,
        application: "AURAFX",
        database: "connected",
        schema: "ready",
        research_engine: "ready",
        mode: "historical_research",
        metrics: {
          accounts: row.users_count,
          credit_wallets: row.wallets_count,
          saved_scans: row.scans_count
        }
      });
    } catch {
      return json({
        success: false,
        application: "AURAFX",
        database: "unavailable_or_schema_missing",
        message:
          "The AURAFX database migration has not been installed or the DB binding is incorrect."
      }, 503);
    }
  }

  /* -------------------- AUTH: REGISTER -------------------- */

  if (path === "/api/auth/register" && method === "POST") {
    const body = await readJson(request);
    const email = normaliseEmail(body.email);
    const password = String(body.password || "");

    if (!validEmail(email)) {
      throw new HttpError(400, "Enter a valid email address.");
    }

    if (password.length < 12 || password.length > 128) {
      throw new HttpError(
        400,
        "Password must be between 12 and 128 characters."
      );
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM users WHERE email = ? LIMIT 1"
    ).bind(email).first();

    if (existing) {
      throw new HttpError(
        409,
        "Unable to create this account. Check the details or sign in."
      );
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);

    const token = randomHex(32);
    const tokenHash = await sha256(token);

    const expiresAt = new Date(
      Date.now() + SESSION_DURATION_MS
    ).toISOString();

    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO users
            (id, email, password_hash, role, status)
          VALUES (?, ?, ?, 'user', 'active')
        `).bind(userId, email, passwordHash),

        env.DB.prepare(`
          INSERT INTO user_credits (user_id, balance)
          VALUES (?, 0)
        `).bind(userId),

        env.DB.prepare(`
          INSERT INTO sessions
            (id, user_id, token_hash, expires_at)
          VALUES (?, ?, ?, ?)
        `).bind(
          crypto.randomUUID(),
          userId,
          tokenHash,
          expiresAt
        )
      ]);
    } catch (error) {
      console.error(
        "AURAFX registration database operation failed",
        error
      );

      throw new HttpError(
        409,
        "Account creation could not be completed. The email may already be registered."
      );
    }

    return json({
      success: true,
      message: "Account created successfully.",
      user: {
        id: userId,
        email,
        role: "user",
        credits: 0
      }
    }, 201, {
      "Set-Cookie": sessionCookie(
        token,
        SESSION_DURATION_MS / 1000
      )
    });
  }

  /* -------------------- AUTH: LOGIN -------------------- */

  if (path === "/api/auth/login" && method === "POST") {
    const body = await readJson(request);
    const email = normaliseEmail(body.email);
    const password = String(body.password || "");

    if (
      !validEmail(email) ||
      password.length < 1 ||
      password.length > 128
    ) {
      throw new HttpError(400, "Enter your email and password.");
    }

    const user = await env.DB.prepare(`
      SELECT id, email, password_hash, role, status
      FROM users
      WHERE email = ?
      LIMIT 1
    `).bind(email).first();

    if (
      !user ||
      !(await verifyPassword(password, user.password_hash))
    ) {
      throw new HttpError(401, "Invalid email or password.");
    }

    if (user.status !== "active") {
      throw new HttpError(
        403,
        "This account is not active. Contact the platform administrator."
      );
    }

    const token = await createSession(env, user.id);

    const credits = await env.DB.prepare(
      "SELECT balance FROM user_credits WHERE user_id = ?"
    ).bind(user.id).first();

    return json({
      success: true,
      message: "Login successful.",
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        credits: credits?.balance ?? 0
      }
    }, 200, {
      "Set-Cookie": sessionCookie(
        token,
        SESSION_DURATION_MS / 1000
      )
    });
  }

  /* -------------------- AUTH: CURRENT USER -------------------- */

  if (path === "/api/auth/me" && method === "GET") {
    const user = await getUser(request, env);

    if (!user) {
      throw new HttpError(401, "Not authenticated.");
    }

    return json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        credits: user.credits
      }
    });
  }

  /* -------------------- AUTH: LOGOUT -------------------- */

  if (path === "/api/auth/logout" && method === "POST") {
    const token = getCookie(request, SESSION_COOKIE);

    if (token) {
      const tokenHash = await sha256(token);

      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(tokenHash).run();
    }

    return json({
      success: true,
      message: "Signed out."
    }, 200, {
      "Set-Cookie": clearSessionCookie()
    });
  }

  /* -------------------- ADMIN CONTROL -------------------- */

  if (path.startsWith("/api/admin/")) {
    const access = await requireAdmin(request, env);

    if (access.response) return access.response;

    const admin = access.user;

    if (
      path === "/api/admin/overview" &&
      method === "GET"
    ) {
      const [
        users,
        active,
        suspended,
        scans,
        admins,
        credits
      ] = await Promise.all([
        env.DB.prepare(
          "SELECT COUNT(*) AS total FROM users"
        ).first(),

        env.DB.prepare(
          "SELECT COUNT(*) AS total FROM users WHERE status = 'active'"
        ).first(),

        env.DB.prepare(
          "SELECT COUNT(*) AS total FROM users WHERE status = 'suspended'"
        ).first(),

        env.DB.prepare(
          "SELECT COUNT(*) AS total FROM scans"
        ).first(),

        env.DB.prepare(
          "SELECT COUNT(*) AS total FROM users WHERE role = 'admin' AND status = 'active'"
        ).first(),

        env.DB.prepare(
          "SELECT COALESCE(SUM(balance), 0) AS total FROM user_credits"
        ).first()
      ]);

      return json({
        success: true,
        metrics: {
          total_users: users?.total || 0,
          active_users: active?.total || 0,
          suspended_users: suspended?.total || 0,
          saved_research_scans: scans?.total || 0,
          active_administrators: admins?.total || 0,
          unspent_research_credits: credits?.total || 0
        }
      });
    }

    if (
      path === "/api/admin/users" &&
      method === "GET"
    ) {
      const rows = await env.DB.prepare(`
        SELECT
          users.id,
          users.email,
          users.role,
          users.status,
          users.created_at,
          COALESCE(user_credits.balance, 0) AS credits,
          (
            SELECT COUNT(*)
            FROM scans
            WHERE scans.user_id = users.id
          ) AS scan_count
        FROM users
        LEFT JOIN user_credits
          ON user_credits.user_id = users.id
        ORDER BY users.created_at DESC
        LIMIT 200
      `).all();

      return json({
        success: true,
        users: rows.results || []
      });
    }

    if (
      path === "/api/admin/scans" &&
      method === "GET"
    ) {
      const rows = await env.DB.prepare(`
        SELECT
          scans.id,
          scans.symbol,
          scans.timeframe,
          scans.status,
          scans.created_at,
          users.email
        FROM scans
        JOIN users ON users.id = scans.user_id
        ORDER BY scans.created_at DESC
        LIMIT 50
      `).all();

      return json({
        success: true,
        scans: rows.results || []
      });
    }

    if (
      path === "/api/admin/audit" &&
      method === "GET"
    ) {
      const rows = await env.DB.prepare(`
        SELECT
          admin_audit.id,
          admin_audit.action,
          admin_audit.details_json,
          admin_audit.created_at,
          actor.email AS actor_email,
          target.email AS target_email
        FROM admin_audit
        JOIN users AS actor
          ON actor.id = admin_audit.actor_user_id
        LEFT JOIN users AS target
          ON target.id = admin_audit.target_user_id
        ORDER BY admin_audit.created_at DESC
        LIMIT 60
      `).all();

      return json({
        success: true,
        events: rows.results || []
      });
    }

    const statusMatch = path.match(
      /^\/api\/admin\/users\/([^/]+)\/status$/
    );

    if (statusMatch && method === "PATCH") {
      const targetId = decodeURIComponent(statusMatch[1]);
      const body = await readJson(request);
      const status = String(body.status || "");

      if (!["active", "suspended"].includes(status)) {
        throw new HttpError(
          400,
          "Status must be active or suspended."
        );
      }

      if (targetId === admin.id && status !== "active") {
        throw new HttpError(
          400,
          "You cannot suspend your own administrator account."
        );
      }

      const target = await env.DB.prepare(
        "SELECT id, email, role FROM users WHERE id = ?"
      ).bind(targetId).first();

      if (!target) {
        throw new HttpError(404, "Account not found.");
      }

      if (target.role === "admin") {
        throw new HttpError(
          403,
          "Administrator accounts are protected from this action."
        );
      }

      await env.DB.batch([
        env.DB.prepare(
          "UPDATE users SET status = ? WHERE id = ?"
        ).bind(status, targetId),

        env.DB.prepare(`
          INSERT INTO admin_audit
            (id, actor_user_id, action, target_user_id, details_json)
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          crypto.randomUUID(),
          admin.id,
          status === "active"
            ? "user_activated"
            : "user_suspended",
          targetId,
          JSON.stringify({
            target_email: target.email
          })
        )
      ]);

      return json({
        success: true,
        message:
          status === "active"
            ? "Account activated."
            : "Account suspended."
      });
    }

    const creditMatch = path.match(
      /^\/api\/admin\/users\/([^/]+)\/credits$/
    );

    if (creditMatch && method === "POST") {
      const targetId = decodeURIComponent(creditMatch[1]);
      const body = await readJson(request);

      const amount = Number(body.amount);
      const reason = String(body.reason || "").trim();

      if (
        !Number.isSafeInteger(amount) ||
        amount < 1 ||
        amount > 1000
      ) {
        throw new HttpError(
          400,
          "Credit grants must be a whole number from 1 to 1,000."
        );
      }

      if (reason.length < 4 || reason.length > 160) {
        throw new HttpError(
          400,
          "Enter a reason between 4 and 160 characters."
        );
      }

      const target = await env.DB.prepare(
        "SELECT id, email FROM users WHERE id = ?"
      ).bind(targetId).first();

      if (!target) {
        throw new HttpError(404, "Account not found.");
      }

      await env.DB.batch([
        env.DB.prepare(`
          INSERT OR IGNORE INTO user_credits
            (user_id, balance)
          VALUES (?, 0)
        `).bind(targetId),

        env.DB.prepare(`
          UPDATE user_credits
          SET
            balance = balance + ?,
            updated_at = CURRENT_TIMESTAMP
          WHERE user_id = ?
        `).bind(amount, targetId),

        env.DB.prepare(`
          INSERT INTO credit_ledger
            (id, user_id, actor_user_id, delta, reason)
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          crypto.randomUUID(),
          targetId,
          admin.id,
          amount,
          reason
        ),

        env.DB.prepare(`
          INSERT INTO admin_audit
            (id, actor_user_id, action, target_user_id, details_json)
          VALUES (?, ?, 'credits_granted', ?, ?)
        `).bind(
          crypto.randomUUID(),
          admin.id,
          targetId,
          JSON.stringify({
            amount,
            reason,
            target_email: target.email
          })
        )
      ]);

      return json({
        success: true,
        message:
          `${amount} research credits granted to ${target.email}.`
      });
    }

    return json({
      success: false,
      message: "Administrator endpoint not found."
    }, 404);
  }

  /* -------------------- RESEARCH ANALYSIS -------------------- */

  if (
    path === "/api/research/analyze" &&
    method === "POST"
  ) {
    const user = await getUser(request, env);

    if (!user) {
      throw new HttpError(401, "Authentication required.");
    }

    const body = await readJson(request);

    const symbol = String(body.symbol || "")
      .trim()
      .toUpperCase();

    const timeframe = String(body.timeframe || "").trim();

    if (!/^[A-Z0-9._-]{2,20}$/.test(symbol)) {
      throw new HttpError(400, "Invalid market symbol.");
    }

    const allowedTimeframes = [
      "1m", "5m", "15m", "30m",
      "1h", "4h", "1d", "1w"
    ];

    if (!allowedTimeframes.includes(timeframe)) {
      throw new HttpError(400, "Unsupported timeframe.");
    }

    const analysis = analyzeCandles(
      body.candles,
      symbol,
      timeframe
    );

    const scanId = crypto.randomUUID();

    /*
      The three statements run in one D1 batch.

      1. Debit only if a credit exists.
      2. Insert the scan only if the debit changed one row.
      3. Insert the ledger record only if the scan was inserted.

      A user cannot spend the same final credit twice through
      two simultaneous analysis requests.
    */

    const results = await env.DB.batch([
      env.DB.prepare(`
        UPDATE user_credits
        SET
          balance = balance - ?,
          updated_at = CURRENT_TIMESTAMP
        WHERE user_id = ?
          AND balance >= ?
      `).bind(
        SCAN_CREDIT_COST,
        user.id,
        SCAN_CREDIT_COST
      ),

      env.DB.prepare(`
        INSERT INTO scans
          (id, user_id, symbol, timeframe,
           analysis_type, result_json, status)
        SELECT
          ?, ?, ?, ?, 'technical_snapshot', ?, 'completed'
        WHERE changes() = 1
      `).bind(
        scanId,
        user.id,
        symbol,
        timeframe,
        JSON.stringify(analysis)
      ),

      env.DB.prepare(`
        INSERT INTO credit_ledger
          (id, user_id, actor_user_id, delta, reason)
        SELECT
          ?, ?, NULL, ?, 'Historical research scan'
        WHERE changes() = 1
      `).bind(
        crypto.randomUUID(),
        user.id,
        -SCAN_CREDIT_COST
      )
    ]);

    if ((results[0]?.meta?.changes || 0) !== 1) {
      throw new HttpError(
        402,
        "You do not have enough research credits. Contact the platform administrator."
      );
    }

    const balance = await env.DB.prepare(
      "SELECT balance FROM user_credits WHERE user_id = ?"
    ).bind(user.id).first();

    return json({
      success: true,
      scan_id: scanId,
      credits_remaining: balance?.balance ?? 0,
      analysis
    });
  }

  /* -------------------- RESEARCH HISTORY -------------------- */

  if (
    path === "/api/research/history" &&
    method === "GET"
  ) {
    const user = await getUser(request, env);

    if (!user) {
      throw new HttpError(401, "Authentication required.");
    }

    const rows = await env.DB.prepare(`
      SELECT id, symbol, timeframe, result_json, created_at
      FROM scans
      WHERE user_id = ?
      ORDER BY created_at DESC
      LIMIT 20
    `).bind(user.id).all();

    const scans = (rows.results || []).map(row => {
      let analysis;

      try {
        analysis = JSON.parse(row.result_json);
      } catch {
        analysis = null;
      }

      return {
        id: row.id,
        symbol: row.symbol,
        timeframe: row.timeframe,
        created_at: row.created_at,
        analysis
      };
    });

    return json({
      success: true,
      scans
    });
  }

  if (path.startsWith("/api/")) {
    return json({
      success: false,
      message: "API endpoint not found."
    }, 404);
  }

  /*
    Only intentional public pages are served.
    This prevents source code and SQL migration files
    from being exposed through the static assets binding.
  */

  const publicPages = new Set([
    "/",
    "/index.html",
    "/scanner.html",
    "/admin.html"
  ]);

  if (!publicPages.has(path)) {
    return json({
      success: false,
      message: "Page not found."
    }, 404);
  }

  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    let response;

    try {
      response = await handleApi(request, env);
    } catch (error) {
      if (error instanceof HttpError) {
        response = json({
          success: false,
          message: error.message
        }, error.status);
      } else {
        const requestId = crypto.randomUUID();

        console.error("AURAFX request failed", {
          requestId,
          message: error?.message || String(error),
          stack: error?.stack || null
        });

        response = json({
          success: false,
          message: "Internal server error. Check Worker logs.",
          request_id: requestId
        }, 500);
      }
    }

    return secureResponse(response);
  }
};
