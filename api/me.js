
const {
  json,
  method,
  db,
  readSession,
  clearSessionCookie
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "GET")) return;

  try {
    const session = readSession(req);

    if (!session || !session.sub) {
      clearSessionCookie(res);
      return json(res, 401, {
        error: "Tu dois te connecter."
      });
    }

    const rows = await db(
      "users?select=id,email,full_name,phone,city,email_verified&id=eq." +
      encodeURIComponent(session.sub)
    );

    const user = rows[0];

    if (!user || !user.email_verified) {
      clearSessionCookie(res);
      return json(res, 401, {
        error: "Session invalide. Reconnecte-toi."
      });
    }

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
    console.error("me:", error.message);

    return json(res, 500, {
      error: "Impossible de charger ton profil."
    });
  }
};
