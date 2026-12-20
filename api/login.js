
const {
  json, method, readBody, db, verifySecret,
  createSession, setSessionCookie
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "POST")) return;

  try {
    const body = readBody(req);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!/^[^\s@]+@gmail\.com$/i.test(email) || !password) {
      return json(res, 400, {
        error: "Adresse Gmail ou mot de passe invalide."
      });
    }

    const rows = await db(
      "users?select=id,email,full_name,phone,city,password_hash,email_verified&email=eq." +
      encodeURIComponent(email)
    );

    const user = rows[0];

    if (!user || !(await verifySecret(password, user.password_hash))) {
      return json(res, 401, {
        error: "Identifiants incorrects."
      });
    }

    if (!user.email_verified) {
      return json(res, 403, {
        error: "Vérifie d'abord ton adresse Gmail."
      });
    }

    setSessionCookie(res, createSession(user));

    return json(res, 200, {
      ok: true,
      user: {
        name: user.full_name,
        email: user.email,
        phone: user.phone,
        city: user.city
      }
    });
  } catch (error) {
    console.error("login:", error.message);
    return json(res, 500, {
      error: "Connexion momentanément indisponible."
    });
  }
};
