// Passkey (WebAuthn, P-256/ES256) → sign → verify in-browser → emit an on-chain vector.
// All crypto via WebCrypto; no libraries. Serve over http://localhost (a secure context).

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n; // P-256 order
const $ = (id) => document.getElementById(id);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const h0x = (buf) => "0x" + hex(buf);
const hexToBytes = (h) => new Uint8Array(h.match(/.{2}/g).map((b) => parseInt(b, 16)));
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };

let credentialId = null;
let pubKey = null; // CryptoKey
let qx = null, qy = null;
let vectorObj = null;

// DER ECDSA signature -> { r, s } as 64-hex strings (big-endian, left-padded to 32 bytes).
function derToRS(der) {
  const d = new Uint8Array(der);
  let off = 2; // skip SEQUENCE tag + len
  if (d[off] !== 0x02) throw new Error("bad DER (r)");
  const rlen = d[off + 1]; off += 2;
  const r = d.slice(off, off + rlen); off += rlen;
  if (d[off] !== 0x02) throw new Error("bad DER (s)");
  const slen = d[off + 1]; off += 2;
  const s = d.slice(off, off + slen);
  const norm = (x) => hex(x).replace(/^00+/, "").padStart(64, "0");
  return { r: norm(r), s: norm(s) };
}

function show(el, obj) { $(el).textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2); }

$("create").onclick = async () => {
  try {
    show("createOut", "waiting for biometric / security key…");
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: "passkey-lab", id: location.hostname },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: "lab@local",
          displayName: "Lab User",
        },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 = ECDSA P-256
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
        attestation: "none",
        timeout: 60000,
      },
    });
    credentialId = new Uint8Array(cred.rawId);
    const alg = cred.response.getPublicKeyAlgorithm(); // -7
    const spki = cred.response.getPublicKey(); // SubjectPublicKeyInfo (DER)
    pubKey = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    const sb = new Uint8Array(spki); // ...|| 0x04 || X(32) || Y(32)
    qx = h0x(sb.slice(-64, -32));
    qy = h0x(sb.slice(-32));
    show("createOut", {
      algorithm: alg + " (ES256 / P-256)",
      credentialId: h0x(credentialId).slice(0, 26) + "…",
      "publicKey.x (qx)": qx,
      "publicKey.y (qy)": qy,
      note: "the private key stays in the Secure Enclave / StrongBox — only this public key is exported",
    });
    $("sign").disabled = false;
  } catch (e) {
    show("createOut", "✗ " + e.message);
  }
};

$("sign").onclick = async () => {
  try {
    show("signOut", "waiting for biometric…");
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ id: credentialId, type: "public-key" }],
        userVerification: "preferred",
        timeout: 60000,
      },
    });
    const resp = assertion.response;
    const authData = new Uint8Array(resp.authenticatorData);
    const clientDataJSON = new Uint8Array(resp.clientDataJSON);

    // WebAuthn signs: authenticatorData || SHA-256(clientDataJSON)
    const cdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
    const signedData = concat(authData, cdHash);

    const { r, s } = derToRS(resp.signature);
    const rawSig = hexToBytes(r + s);
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, pubKey, rawSig, signedData,
    );

    // digest the chain actually verifies, + low-s normalization (chains reject high-s)
    const digest = h0x(await crypto.subtle.digest("SHA-256", signedData));
    let sBig = BigInt("0x" + s);
    if (sBig > N / 2n) sBig = N - sBig;
    const sLow = "0x" + sBig.toString(16).padStart(64, "0");

    show("signOut", {
      verifiedInBrowser: verified ? "✅ true (WebCrypto subtle.verify, P-256)" : "❌ false",
      "signature.r": "0x" + r,
      "signature.s": "0x" + s,
      messageHash: digest,
    });

    vectorObj = { message: "real WebAuthn passkey assertion", hash: digest, qx, qy, r: "0x" + r, s: sLow };
    show("vector", vectorObj);
    $("copy").disabled = false;
  } catch (e) {
    show("signOut", "✗ " + e.message);
  }
};

$("copy").onclick = async () => {
  await navigator.clipboard.writeText(JSON.stringify(vectorObj, null, 2) + "\n");
  $("copy").textContent = "Copied ✓";
  setTimeout(() => ($("copy").textContent = "Copy vector.json"), 1500);
};
