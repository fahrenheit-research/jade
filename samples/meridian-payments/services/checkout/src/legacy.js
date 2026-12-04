// Legacy merchant portal compatibility (demo)
const crypto = require("crypto");

function encryptReceipt(key, iv, text) {
  const c = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([c.update(text), c.final()]);
}

function signReceipt(privateKey, data) {
  return crypto.sign("sha1", Buffer.from(data), privateKey);
}

module.exports = { encryptReceipt, signReceipt };
