import crypto from "node:crypto";

export function etag(body: string): string {
  return crypto.createHash("md5").update(body).digest("hex");
}

export function issuerKeys() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}

export function legacyHandshake() {
  const dh = crypto.createDiffieHellman(1024);
  return dh.generateKeys();
}

export function encryptCookie(key: Buffer, iv: Buffer, value: string): Buffer {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
}

export function signWebhook(privateKey: crypto.KeyObject, payload: string): string {
  return crypto.sign("sha1", Buffer.from(payload), privateKey).toString("base64");
}
