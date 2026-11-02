import { createPrivateKey, createPublicKey, sign } from "node:crypto";

const seed = Buffer.from(Array.from({ length: 32 }, (_, index) => index + 1));
const pkcs8 = Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"),
  seed,
]);
const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
const publicKey = createPublicKey(privateKey)
  .export({ format: "der", type: "spki" })
  .subarray(-32);
const payload = Buffer.from(JSON.stringify({
  v: 2,
  product_id: "xc",
  session_id: "session",
  license_id: "license",
  device_id: "device",
  pid: 1234,
  nonce: "nonce",
  iat: 1000,
  exp: 1600,
}));
const signature = sign(null, payload, privateKey);

process.stdout.write(`${JSON.stringify({
  seed_hex: seed.toString("hex"),
  public_key_base64: publicKey.toString("base64"),
  payload_utf8: payload.toString(),
  payload_base64url: payload.toString("base64url"),
  signature_base64url: signature.toString("base64url"),
}, null, 2)}\n`);
