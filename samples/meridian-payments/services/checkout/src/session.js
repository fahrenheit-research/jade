// Checkout session tokens (demo)
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

function sign(claims) {
  return jwt.sign(claims, privateKey, { algorithm: "RS256", expiresIn: "30d" });
}

module.exports = { sign };
