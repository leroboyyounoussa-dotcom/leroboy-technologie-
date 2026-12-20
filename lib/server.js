
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const scrypt = promisify(crypto.scrypt);

function env(name) {
  const value = process.env[name];
  if (!value) throw new Error("Variable serveur manquante : " + name);
  return value;
}

function json(res, status, data) {
  res.status(status);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  return res.end(JSON.stringify(data));
}

function method(req, res, expected) {
  if (req.method !== expected) {
    res.setHeader("Allow", expected);
    json(res, 405, { error: "Méthode non autorisée." });
    return false;
  }
  return true;
}

function readBody(req) {
  return req.body && typeof req.body === "object" ? req.body : {};
}

function supabaseHeaders(extra = {}) {
  const key = env("SUPABASE_SERVICE_ROLE_KEY");
  return {
    apikey: key,
    Authorization: "Bearer " + key,
    "Content-Type": "application/json",
    ...extra
  };
}

async function db(path, options = {}) {
  const base = env("SUPABASE_URL").replace(/\/$/, "");

  const response = await fetch(base + "/rest/v1/" + path, {
    ...options,
    headers: supabaseHeaders(options.headers || {})
  });

  const raw = await response.text();
  let data = null;

  try {
    data = raw ? JSON.parse(raw) : null;
  } catch {
    data = raw;
  }

  if (!response.ok) {
    throw new Error("Erreur de base de données.");
  }

  return data;
}

async function hashSecret(value) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(value, salt, 64);

  return salt.toString("hex") + ":" + hash.toString("hex");
}

async function verifySecret(value, stored) {
  if (typeof stored !== "string" || !stored.includes(":")) {
    return false;
  }

  const [saltHex, hashHex] = stored.split(":");
  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(hashHex, "hex");

  if (!salt.length || !expected.length) return false;

  const actual = await scrypt(value, salt, expected.length);

  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

function otpHash(email, code) {
  return crypto.createHmac("sha256", env("OTP_PEPPER"))
    .update(email.toLowerCase() + ":" + code)
    .digest("hex");
}

function createSession(user) {
  const payload = Buffer.from(JSON.stringify({
    sub: user.id,
    email: user.email,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = crypto.createHmac("sha256", env("SESSION_SECRET"))
    .update(payload)
    .digest("base64url");

  return payload + "." + signature;
}

function readSession(req) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)lb_session=([^;]+)/);

  if (!match) return null;

  const parts = decodeURIComponent(match[1]).split(".");
  if (parts.length !== 2) return null;

  const expected = crypto.createHmac("sha256", env("SESSION_SECRET"))
    .update(parts[0])
    .digest();

  const supplied = Buffer.from(parts[1], "base64url");

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) return null;

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], "base64url").toString("utf8")
    );

    if (!payload.sub || !payload.email || payload.exp < Date.now()) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

function setSessionCookie(res, token) {
  res.setHeader(
    "Set-Cookie",
    "lb_session=" + encodeURIComponent(token) +
    "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800"
  );
}

function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    "lb_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  );
}

async function sendVerificationEmail(email, code) {
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env("RESEND_API_KEY"),
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: env("RESEND_FROM"),
      to: [email],
      subject: "Code de vérification - LERO BOY TECHNOLOGIE",
      html:
        "<h2>LERO BOY TECHNOLOGIE</h2>" +
        "<p>Ton code de vérification :</p>" +
        "<h1 style='letter-spacing:8px'>" + code + "</h1>" +
        "<p>Ce code expire dans 10 minutes. Ne le partage avec personne.</p>"
    })
  });

  if (!response.ok) {
    throw new Error("Envoi du courrier impossible.");
  }
}

module.exports = {
  env,
  json,
  method,
  readBody,
  db,
  hashSecret,
  verifySecret,
  otpHash,
  createSession,
  readSession,
  setSessionCookie,
  clearSessionCookie,
  sendVerificationEmail
};
