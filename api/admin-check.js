
const {
  json,
  method,
  db,
  readSession,
  env
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "GET")) return;

  try {
    const session = readSession(req);

    if (!session || !session.sub) {
      return json(res, 401, {
        isOwner: false,
        error: "Connexion nécessaire."
      });
    }

    const ownerEmail = env("OWNER_EMAIL").trim().toLowerCase();

    const rows = await db(
      "users?select=id,email,email_verified&id=eq." +
      encodeURIComponent(session.sub)
    );

    const user = rows[0];

    if (
      !user ||
      !user.email_verified ||
      user.email.toLowerCase() !== ownerEmail
    ) {
      return json(res, 403, {
        isOwner: false,
        error: "Accès propriétaire refusé."
      });
    }

    return json(res, 200, {
      isOwner: true
    });

  } catch (error) {
    console.error("admin-check:", error.message);

    return json(res, 500, {
      isOwner: false,
      error: "Vérification indisponible."
    });
  }
};
