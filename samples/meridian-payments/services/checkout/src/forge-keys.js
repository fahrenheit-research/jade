// Merchant onboarding key pair (demo)
const forge = require("node-forge");

function merchantKeys() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
}

module.exports = { merchantKeys };
