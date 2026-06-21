// Generates a real P-256 (secp256r1) keypair + ECDSA signature and writes
// vector.json — the input for the on-chain Foundry test. Run: node gen-vector.mjs
//
// You can ALSO replace vector.json with the output of the browser passkey demo
// (../1-browser-passkey) to verify a *real Passkey* signature on-chain.
import crypto from "node:crypto";
import { writeFileSync } from "node:fs";

// Order of the P-256 curve.
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const hex32 = (buf) => "0x" + Buffer.from(buf).toString("hex").padStart(64, "0");
const b64u = (s) => Buffer.from(s, "base64url");

// 1. Generate a P-256 keypair (this is the curve a Passkey / Secure Enclave uses).
const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
  namedCurve: "P-256",
});
const jwk = publicKey.export({ format: "jwk" });
const qx = b64u(jwk.x); // public key X (32 bytes)
const qy = b64u(jwk.y); // public key Y (32 bytes)

// 2. Sign SHA-256(message) — exactly what WebAuthn/ECDSA does under the hood.
const message = "passkey-lab: I really signed this on-chain";
const hash = crypto.createHash("sha256").update(message).digest();
const raw = crypto.sign("sha256", Buffer.from(message), {
  key: privateKey,
  dsaEncoding: "ieee-p1363", // raw r||s (64 bytes), not DER
});
const r = raw.subarray(0, 32);
let s = BigInt("0x" + raw.subarray(32, 64).toString("hex"));

// 3. Normalize to "low-s" — OZ P256 (like most chains) rejects malleable high-s.
if (s > N / 2n) s = N - s;
const sBuf = Buffer.from(s.toString(16).padStart(64, "0"), "hex");

// 4. Sanity-check the (possibly normalized) signature with Node before writing.
const ok = crypto.verify(
  "sha256",
  Buffer.from(message),
  { key: publicKey, dsaEncoding: "ieee-p1363" },
  Buffer.concat([r, sBuf]),
);

const out = {
  message,
  hash: hex32(hash),
  qx: hex32(qx),
  qy: hex32(qy),
  r: hex32(r),
  s: hex32(sBuf),
};
writeFileSync(new URL("./vector.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");

console.log(JSON.stringify(out, null, 2));
console.error(`\nnode local verify (low-s): ${ok ? "OK ✓" : "FAILED ✗"}`);
if (!ok) process.exit(1);
