
const crypto = require("node:crypto");

const {
  json,
  method,
  readBody,
  db,
  hashSecret,
  otpHash,
  sendVerificationEmail
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "POST")) return;

  try {
    const body = readBody(req);

    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const phone = String(body.phone || "").trim();
    const city = String(body.city || "").trim();
    const password = String(body.password || "");
    const pin = String(body.pin || "");

    if (
      name.length < 2 ||
      name.length > 80 ||
      !/^[^\s@]+@gmail\.com$/i.test(email) ||
      phone.length < 6 ||
      phone.length > 25 ||
      city.length < 2 ||
      city.length > 80 ||
      password.length < 10 ||
      password.length > 128 ||
      !/^\d{4}$/.test(pin)
    ) {
      return json(res, 400, {
        error: "Vérifie les informations. Le mot de passe doit contenir au moins 10 caractères."
      });
    }

    const existing = await db(
      "users?select=id,email_verified&email=eq." +
      encodeURIComponent(email)
    );

    if (existing.length && existing[0].email_verified) {
      return json(res, 409, {
        error: "Cette adresse possède déjà un compte. Connecte-toi."
      });
    }

    const code = String(
      crypto.randomInt(0, 1000000)
    ).padStart(6, "0");

    const passwordHash = await hashSecret(password);
    const pinHash = await hashSecret(pin);

    const record = {
      full_name: name,
      email: email,
      phone: phone,
      city: city,
      password_hash: passwordHash,
      pin_hash: pinHash,
      email_verified: false,
      otp_hash: otpHash(email, code),
      otp_expires_at: new Date(
        Date.now() + 10 * 60 * 1000
      ).toISOString(),
      otp_attempts: 0
    };

    if (existing.length) {
      await db(
        "users?id=eq." + encodeURIComponent(existing[0].id),
        {
          method: "PATCH",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify(record)
        }
      );
    } else {
      await db("users", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify(record)
      });
    }

    await sendVerificationEmail(email, code);

    return json(res, 200, {
      ok: true,
      message: "Code envoyé. Vérifie ta boîte Gmail."
    });

  } catch (error) {
    console.error("Erreur inscription :", error.message);

    return json(res, 500, {
      error: "Inscription indisponible. Vérifie la configuration du serveur."
    });
  }
};
