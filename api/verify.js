
const crypto = require("node:crypto");

const {
  json,
  method,
  readBody,
  db,
  otpHash,
  createSession,
  setSessionCookie
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "POST")) return;

  try {
    const body = readBody(req);

    const email = String(body.email || "")
      .trim()
      .toLowerCase();

    const code = String(body.code || "").trim();

    if (
      !/^[^\s@]+@gmail\.com$/i.test(email) ||
      !/^\d{6}$/.test(code)
    ) {
      return json(res, 400, {
        error: "Adresse Gmail ou code invalide."
      });
    }

    const rows = await db(
      "users?select=id,email,full_name,phone,city,email_verified,otp_hash,otp_expires_at,otp_attempts&email=eq." +
      encodeURIComponent(email)
    );

    const user = rows[0];

    if (!user) {
      return json(res, 404, {
        error: "Aucun compte trouvé. Recommence l'inscription."
      });
    }

    if (user.email_verified) {
      return json(res, 409, {
        error: "Cette adresse est déjà vérifiée. Connecte-toi."
      });
    }

    if (
      !user.otp_expires_at ||
      new Date(user.otp_expires_at).getTime() < Date.now()
    ) {
      return json(res, 410, {
        error: "Code expiré. Recommence l'inscription."
      });
    }

    if ((user.otp_attempts || 0) >= 5) {
      return json(res, 429, {
        error: "Trop de tentatives. Recommence l'inscription."
      });
    }

    const expected = Buffer.from(
      otpHash(email, code),
      "hex"
    );

    const stored = Buffer.from(
      user.otp_hash || "",
      "hex"
    );

    const valid =
      expected.length === stored.length &&
      expected.length > 0 &&
      crypto.timingSafeEqual(expected, stored);

    if (!valid) {
      await db(
        "users?id=eq." + encodeURIComponent(user.id),
        {
          method: "PATCH",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({
            otp_attempts: (user.otp_attempts || 0) + 1
          })
        }
      );

      return json(res, 400, {
        error: "Code incorrect."
      });
    }

    await db(
      "users?id=eq." + encodeURIComponent(user.id),
      {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({
          email_verified: true,
          otp_hash: null,
          otp_expires_at: null,
          otp_attempts: 0
        })
      }
    );

    const token = createSession(user);

    setSessionCookie(res, token);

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
    console.error("Erreur vérification :", error.message);

    return json(res, 500, {
      error: "Vérification indisponible. Réessaie plus tard."
    });
  }
};
