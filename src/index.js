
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
