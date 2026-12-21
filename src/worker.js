/**
 * Bharath Solar - Standalone Backend API Server (v6)
 * Platform: Cloudflare Workers + Cloudflare D1 + Telegram Bot API + Firebase FCM HTTP v1
 * Features:
 *   - Public Booking API (POST /api/book) with Dual Alerts (Telegram + Android Push)
 *   - Protected Admin APIs (GET, PATCH, DELETE /api/admin/bookings)
 *   - Protected Device Registration (POST /api/admin/register-device)
 * Security:
 *   - Strict CORS Origin Allowlist
 *   - Timing-Safe Bearer Token Auth
 *   - Parameterized SQL (SQLi proof) & XSS Input Sanitization
 *   - Zero-Dependency Web Crypto RS256 JWT Signing for Firebase FCM v1
 */

function getCorsHeaders(request, env) {
  const requestOrigin = request.headers.get("Origin");
  const allowedConfig = (env.ALLOWED_ORIGINS || "*").trim();

  const baseHeaders = {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  };

  if (allowedConfig === "*") {
    return {
      headers: { ...baseHeaders, "Access-Control-Allow-Origin": "*" },
      isAllowed: true
    };
  }

  const allowedList = allowedConfig
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  if (!requestOrigin) {
    return { headers: baseHeaders, isAllowed: true };
  }

  if (allowedList.includes(requestOrigin)) {
    return {
      headers: {
        ...baseHeaders,
        "Access-Control-Allow-Origin": requestOrigin,
        "Vary": "Origin"
      },
      isAllowed: true
    };
  }

  return { headers: baseHeaders, isAllowed: false };
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const encoder = new TextEncoder();
  const aBuf = encoder.encode(a);
  const bBuf = encoder.encode(b);
  if (aBuf.byteLength !== bBuf.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < aBuf.byteLength; i++) {
    diff |= aBuf[i] ^ bBuf[i];
  }
  return diff === 0;
}

function isAdminAuthorized(request, env) {
  const secret = (env.ADMIN_SECRET || "").trim();
  if (!secret) return false;

  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return false;

  const token = authHeader.slice(7).trim();
  return timingSafeEqual(token, secret);
}

function sanitizeInput(value, maxLength) {
  if (typeof value !== "string") return "";
  return value
    .replace(/[<>]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

/* ================= FIREBASE FCM HTTP v1 HELPERS ================= */

function base64UrlEncode(input) {
  let bytes;
  if (typeof input === "string") {
    bytes = new TextEncoder().encode(input);
  } else {
    bytes = new Uint8Array(input);
  }
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem) {
  const normalized = pem.replace(/\\n/g, "\n");
  const base64 = normalized
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function getFirebaseAccessToken(env) {
  const clientEmail = (env.FIREBASE_CLIENT_EMAIL || "").trim();
  const privateKeyPem = (env.FIREBASE_PRIVATE_KEY || "").trim();
  if (!clientEmail || !privateKeyPem) return null;

  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claimSet = base64UrlEncode(
    JSON.stringify({
      iss: clientEmail,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      exp: now + 3600,
      iat: now
    })
  );

  const signingInput = `${header}.${claimSet}`;
  const keyBuffer = pemToArrayBuffer(privateKeyPem);

  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBuffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(signingInput)
  );

  const jwt = `${signingInput}.${base64UrlEncode(signature)}`;

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  });

  if (!tokenRes.ok) return null;
  const tokenData = await tokenRes.json();
  return tokenData.access_token || null;
}

async function sendFcmAlerts(env, booking) {
  const projectId = (env.FIREBASE_PROJECT_ID || "").trim();
  if (!projectId) return;

  try {
    const { results } = await env.DB.prepare("SELECT token FROM admin_devices").all();
    if (!results || results.length === 0) return;

    const accessToken = await getFirebaseAccessToken(env);
    if (!accessToken) return;

    const fcmUrl = `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`;

    await Promise.allSettled(
      results.map(async (row) => {
        const res = await fetch(fcmUrl, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            message: {
              token: row.token,
              notification: {
                title: `☀️ కొత్త సోలార్ బుకింగ్: ${booking.capacity}`,
                body: `${booking.name} (${booking.phone}) - ${booking.address}`
              },
              android: {
                priority: "high",
                notification: {
                  channel_id: "bharath_solar_orders",
                  sound: "default"
                }
              }
            }
          })
        });

        // Remove expired or uninstalled device tokens automatically
        if (res.status === 404 || res.status === 400) {
          await env.DB.prepare("DELETE FROM admin_devices WHERE token = ?")
            .bind(row.token)
            .run();
        }
      })
    );
  } catch {
    // Do not fail customer booking if FCM is unreachable
  }
}

/* ================= TELEGRAM ALERT HELPER ================= */

async function sendTelegramAlert(env, booking) {
  const botToken = (env.TELEGRAM_BOT_TOKEN || "").trim();
  const chatId = (env.TELEGRAM_CHAT_ID || "").trim();
  if (!botToken || !chatId) return;

  const message =
    `☀️ కొత్త సోలార్ బుకింగ్! (Bharath Solar)\n\n` +
    `👤 పేరు: ${booking.name}\n` +
    `📞 ఫోన్: ${booking.phone}\n` +
    `⚡ సామర్థ్యం: ${booking.capacity}\n` +
    `📍 అడ్రస్: ${booking.address}\n\n` +
    `📲 కాల్ చేయడానికి: tel:${booking.phone.replace(/\s+/g, "")}`;

  try {
    await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: message })
    });
  } catch {
    // Do not block booking response if Telegram is unreachable
  }
}

/* ================= ROUTE HANDLERS ================= */

async function handleBookingPost(request, env, ctx, corsHeaders) {
  try {
    const contentLength = Number(request.headers.get("Content-Length") || 0);
    if (contentLength > 5000) {
      return new Response(
        JSON.stringify({ success: false, message: "డేటా పరిమాణం చాలా ఎక్కువగా ఉంది." }),
        { status: 413, headers: corsHeaders }
      );
    }

    let data;
    try {
      data = await request.json();
    } catch {
      return new Response(
        JSON.stringify({ success: false, message: "చెల్లని డేటా ఫార్మాట్." }),
        { status: 400, headers: corsHeaders }
      );
    }

    const name = sanitizeInput(data.name, 100);
    const rawPhone = sanitizeInput(data.phone, 20);
    const digitsOnlyPhone = rawPhone.replace(/\D/g, "");
    const address = sanitizeInput(data.address, 300);
    const capacity = sanitizeInput(data.capacity, 50);

    if (!name || name.length < 2) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి మీ పూర్తి పేరు నమోదు చేయండి." }),
        { status: 400, headers: corsHeaders }
      );
    }

    if (digitsOnlyPhone.length < 10 || digitsOnlyPhone.length > 13) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి సరైన 10 అంకెల ఫోన్ నంబర్ నమోదు చేయండి." }),
        { status: 400, headers: corsHeaders }
      );
    }

    if (!address || address.length < 5) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి మీ పూర్తి ఇంటి అడ్రస్ నమోదు చేయండి." }),
        { status: 400, headers: corsHeaders }
      );
    }

    if (!capacity) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి కావలసిన సోలార్ సామర్థ్యం (3kW - 5kW) ఎంచుకోండి." }),
        { status: 400, headers: corsHeaders }
      );
    }

    await env.DB.prepare(
      "INSERT INTO bookings (name, phone, address, capacity, status) VALUES (?, ?, ?, ?, 'Pending')"
    )
      .bind(name, rawPhone, address, capacity)
      .run();

    const bookingObj = { name, phone: rawPhone, address, capacity };

    // Trigger both Telegram and Android App Push Notification concurrently
    ctx.waitUntil(
      Promise.allSettled([
        sendTelegramAlert(env, bookingObj),
        sendFcmAlerts(env, bookingObj)
      ])
    );

    return new Response(
      JSON.stringify({
        success: true,
        message: "మీ బుకింగ్ విజయవంతంగా నమోదైంది! త్వరలో భారత్ సోలార్ ప్రతినిధి మీకు కాల్ చేస్తారు."
      }),
      { status: 200, headers: corsHeaders }
    );
  } catch {
    return new Response(
      JSON.stringify({
        success: false,
        message: "సర్వర్ లోపం జరిగింది. దయచేసి నేరుగా +91 77021 87093 కి కాల్ చేయండి."
      }),
      { status: 500, headers: corsHeaders }
    );
  }
}

async function handleRegisterDevice(request, env, corsHeaders) {
  try {
    const data = await request.json();
    const token = sanitizeInput(data.token, 500);
    if (!token || token.length < 20) {
      return new Response(
        JSON.stringify({ success: false, message: "Invalid device token." }),
        { status: 400, headers: corsHeaders }
      );
    }

    await env.DB.prepare(
      "INSERT OR REPLACE INTO admin_devices (token, updated_at) VALUES (?, CURRENT_TIMESTAMP)"
    )
      .bind(token)
      .run();

    return new Response(
      JSON.stringify({ success: true, message: "Device registered for push notifications." }),
      { status: 200, headers: corsHeaders }
    );
  } catch {
    return new Response(
      JSON.stringify({ success: false, message: "Device registration failed." }),
      { status: 500, headers: corsHeaders }
    );
  }
}

async function handleAdminGetBookings(env, corsHeaders) {
  try {
    const { results } = await env.DB.prepare(
      "SELECT id, name, phone, address, capacity, COALESCE(status, 'Pending') AS status, created_at FROM bookings ORDER BY id DESC LIMIT 200"
    ).all();

    return new Response(
      JSON.stringify({ success: true, bookings: results || [] }),
      { status: 200, headers: corsHeaders }
    );
  } catch {
    return new Response(
      JSON.stringify({ success: false, message: "డేటాబేస్ నుండి వివరాలు పొందడంలో లోపం." }),
      { status: 500, headers: corsHeaders }
    );
  }
}

async function handleAdminUpdateStatus(request, env, corsHeaders) {
  try {
    const data = await request.json();
    const id = Number(data.id);
    const status = sanitizeInput(data.status, 20);
    const allowedStatuses = ["Pending", "Called", "Completed"];

    if (!Number.isInteger(id) || id <= 0 || !allowedStatuses.includes(status)) {
      return new Response(
        JSON.stringify({ success: false, message: "చెల్లని ID లేదా స్టేటస్." }),
        { status: 400, headers: corsHeaders }
      );
    }

    await env.DB.prepare("UPDATE bookings SET status = ? WHERE id = ?")
      .bind(status, id)
      .run();

    return new Response(
      JSON.stringify({ success: true, message: "స్టేటస్ అప్‌డేట్ అయింది." }),
      { status: 200, headers: corsHeaders }
    );
  } catch {
    return new Response(
      JSON.stringify({ success: false, message: "స్టేటస్ అప్‌డేట్ చేయడంలో లోపం." }),
      { status: 500, headers: corsHeaders }
    );
  }
}

async function handleAdminDeleteBooking(request, env, corsHeaders) {
  try {
    const data = await request.json();
    const id = Number(data.id);

    if (!Number.isInteger(id) || id <= 0) {
      return new Response(
        JSON.stringify({ success: false, message: "చెల్లని బుకింగ్ ID." }),
        { status: 400, headers: corsHeaders }
      );
    }

    await env.DB.prepare("DELETE FROM bookings WHERE id = ?").bind(id).run();

    return new Response(
      JSON.stringify({ success: true, message: "బుకింగ్ డిలీట్ అయింది." }),
      { status: 200, headers: corsHeaders }
    );
  } catch {
    return new Response(
      JSON.stringify({ success: false, message: "డిలీట్ చేయడంలో లోపం." }),
      { status: 500, headers: corsHeaders }
    );
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { headers: corsHeaders, isAllowed } = getCorsHeaders(request, env);

    if (!isAllowed) {
      return new Response(
        JSON.stringify({ success: false, message: "Forbidden: Origin not allowed." }),
        { status: 403, headers: corsHeaders }
      );
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (url.pathname === "/" && request.method === "GET") {
      return new Response(
        JSON.stringify({ status: "online", service: "Bharath Solar API v6" }),
        { status: 200, headers: corsHeaders }
      );
    }

    if (url.pathname === "/api/book" && request.method === "POST") {
      return handleBookingPost(request, env, ctx, corsHeaders);
    }

    // Protected Admin Endpoints
    if (url.pathname === "/api/admin/register-device" && request.method === "POST") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(
          JSON.stringify({ success: false, message: "Unauthorized." }),
          { status: 401, headers: corsHeaders }
        );
      }
      return handleRegisterDevice(request, env, corsHeaders);
    }

    if (url.pathname === "/api/admin/bookings") {
      if (!isAdminAuthorized(request, env)) {
        return new Response(
          JSON.stringify({ success: false, message: "తప్పు పాస్‌వర్డ్! అనుమతి లేదు (Unauthorized)." }),
          { status: 401, headers: corsHeaders }
        );
      }
      if (request.method === "GET") return handleAdminGetBookings(env, corsHeaders);
      if (request.method === "PATCH") return handleAdminUpdateStatus(request, env, corsHeaders);
      if (request.method === "DELETE") return handleAdminDeleteBooking(request, env, corsHeaders);
    }

    return new Response(
      JSON.stringify({ success: false, message: "Endpoint not found." }),
      { status: 404, headers: corsHeaders }
    );
  }
};
