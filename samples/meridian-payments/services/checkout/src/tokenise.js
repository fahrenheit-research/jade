// Browser-to-server card tokenisation handshake (demo)
const crypto = require("crypto");

function serverHello() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh;
}

function fingerprint(pan) {
  return crypto.createHash("sha1").update(pan).digest("hex");
}

module.exports = { serverHello, fingerprint };
