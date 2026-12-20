/**
 * Bharath Solar - Cloudflare Worker Entrypoint (v3)
 * Handles POST /api/book with D1 Database & serves static frontend from /public
 * Security: Parameterized SQL, XSS sanitization, CSRF Origin check, Strict Validation
 */

const SECURITY_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin"
};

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
 * Handles booking form submissions and stores them in Cloudflare D1.
 */
async function handleBookingPost(request, env) {
  try {
    // CSRF protection: verify request Origin matches Host when present
    const origin = request.headers.get("Origin");
    const host = request.headers.get("Host");
    if (origin && host) {
      try {
        const originHost = new URL(origin).host;
        if (originHost !== host) {
          return new Response(
            JSON.stringify({ success: false, message: "అనధికారిక అభ్యర్థన (Unauthorized origin)." }),
            { status: 403, headers: SECURITY_HEADERS }
          );
        }
      } catch {
        return new Response(
          JSON.stringify({ success: false, message: "చెల్లని అభ్యర్థన." }),
          { status: 400, headers: SECURITY_HEADERS }
        );
      }
    }

    // Parse JSON payload safely
    let data;
    try {
      data = await request.json();
    } catch {
      return new Response(
        JSON.stringify({ success: false, message: "చెల్లని డేటా ఫార్మాట్." }),
        { status: 400, headers: SECURITY_HEADERS }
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
        { status: 400, headers: SECURITY_HEADERS }
      );
    }

    if (digitsOnlyPhone.length < 10 || digitsOnlyPhone.length > 13) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి సరైన 10 అంకెల ఫోన్ నంబర్ నమోదు చేయండి." }),
        { status: 400, headers: SECURITY_HEADERS }
      );
    }

    if (!address || address.length < 5) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి మీ పూర్తి ఇంటి అడ్రస్ నమోదు చేయండి." }),
        { status: 400, headers: SECURITY_HEADERS }
      );
    }

    if (!capacity) {
      return new Response(
        JSON.stringify({ success: false, message: "దయచేసి కావలసిన సోలార్ సామర్థ్యం (3kW - 5kW) ఎంచుకోండి." }),
        { status: 400, headers: SECURITY_HEADERS }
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
      { status: 200, headers: SECURITY_HEADERS }
    );
  } catch (err) {
    return new Response(
      JSON.stringify({
        success: false,
        message: "సర్వర్ లోపం జరిగింది. దయచేసి నేరుగా +91 77021 87093 కి కాల్ చేయండి."
      }),
      { status: 500, headers: SECURITY_HEADERS }
    );
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Route API booking requests
    if (url.pathname === "/api/book" && request.method === "POST") {
      return handleBookingPost(request, env);
    }

    // Serve static frontend files from ./public
    return env.ASSETS.fetch(request);
  }
};
