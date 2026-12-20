
const {
  json,
  method,
  clearSessionCookie
} = require("../lib/server");

module.exports = async function handler(req, res) {
  if (!method(req, res, "POST")) return;

  clearSessionCookie(res);

  return json(res, 200, {
    ok: true,
    message: "Déconnexion réussie."
  });
};
