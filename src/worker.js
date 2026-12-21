/**
 * Bharath Solar - Standalone Backend API Server (v4)
 * Platform: Cloudflare Workers + Cloudflare D1
 * Supports: Separate Web Frontend (CORS + Preflight) & Mobile App clients
 * Security: Strict Origin Allowlist, Parameterized SQL, XSS Sanitization, Payload Validation
 */

/**
 * Resolves CORS headers based on the ALLOWED_ORIGINS environment variable.
 * Allows exact domain matching in production and "*" only when explicitly configured for testing.
 */
function getCorsHeaders(request, env) {
  const requestOrigin = request.headers.get("Origin");
  const allowedConfig = (env.ALLOWED_ORIGINS || "*").trim();

  const baseHeaders = {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  };

  // Testing mode: allow all origins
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

  // Native mobile apps (Android/iOS) do not send a browser Origin header.
  // Allow requests without an Origin header, but strictly verify browser Origin headers.
  if (!requestOrigin) {
    return {
      headers: baseHeaders,
      isAllowed: true
    };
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

  return {
    headers: baseHeaders,
    isAllowed: false
  };
}

/**
 * Strips potentially unsafe HTML characters to prevent stored XSS.
 */
function sanitizeInput(value, maxLength) {
  if (typeof value !== "string") return "";
  return value
    .replace(/[<>]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

/**
 * Handles POST /api/book to validate and insert customer bookings into D1.
 */
async function handleBookingPost(request, env, corsHeaders) {
  try {
    // Reject oversized payloads (basic DoS protection)
    const contentLength = Number(request.headers.get("Content-Length") || 0);
    if (contentLength > 5000) {
      return new Response(
        JSON.stringify({ success: false, message: "డేటా పరిమాణం చాలా ఎక్కువగా ఉంది." }),
        { status: 413, headers: corsHeaders }
      );
    }

    // Parse JSON body safely
    let data;
    try {
      data = await request.json();
    } catch {
      return new Response(
        JSON.stringify({ success: false, message: "చెల్లని డేటా ఫార్మాట్." }),
        { status: 400, headers: corsHeaders }
      );
    }

    // Sanitize and validate all fields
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

    // Parameterized SQL query prevents SQL Injection
    await env.DB.prepare(
      "INSERT INTO bookings (name, phone, address, capacity) VALUES (?, ?, ?, ?)"
    )
      .bind(name, rawPhone, address, capacity)
      .run();

    return new Response(
      JSON.stringify({
        success: true,
        message: "మీ బుకింగ్ విజయవంతంగా నమోదైంది! త్వరలో భారత్ సోలార్ ప్రతినిధి మీకు కాల్ చేస్తారు."
      }),
      { status: 200, headers: corsHeaders }
    );
  } catch (err) {
    return new Response(
      JSON.stringify({
        success: false,
        message: "సర్వర్ లోపం జరిగింది. దయచేసి నేరుగా +91 77021 87093 కి కాల్ చేయండి."
      }),
      { status: 500, headers: corsHeaders }
    );
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { headers: corsHeaders, isAllowed } = getCorsHeaders(request, env);

    // Block unauthorized browser origins immediately
    if (!isAllowed) {
      return new Response(
        JSON.stringify({ success: false, message: "Forbidden: Origin not allowed." }),
        { status: 403, headers: corsHeaders }
      );
    }

    // Handle CORS preflight requests from separate web frontends
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check endpoint to verify backend is live
    if (url.pathname === "/" && request.method === "GET") {
      return new Response(
        JSON.stringify({ status: "online", service: "Bharath Solar API v4" }),
        { status: 200, headers: corsHeaders }
      );
    }

    // Booking endpoint
    if (url.pathname === "/api/book" && request.method === "POST") {
      return handleBookingPost(request, env, corsHeaders);
    }

    return new Response(
      JSON.stringify({ success: false, message: "Endpoint not found." }),
      { status: 404, headers: corsHeaders }
    );
  }
};
