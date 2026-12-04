const jwt = require("jsonwebtoken");
const forge = require("node-forge");

function issueToken(user, privateKeyPem) {
  return jwt.sign({ sub: user.id }, privateKeyPem, { algorithm: "RS256", expiresIn: "12h" });
}

function partnerKeypair() {
  return forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });
}

module.exports = { issueToken, partnerKeypair };
