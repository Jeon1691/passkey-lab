// Generates a P-256 key INSIDE the Secure Enclave, signs a message, and verifies it.
// The private key is created in the SEP and never leaves it — `dataRepresentation`
// is only an SEP-wrapped blob, not the raw key. (This is exactly what a Passkey is.)
//
// Run on an Apple-silicon Mac:  swift sign.swift
// If the CLI is blocked by entitlements, drop this into an Xcode app target.

import CryptoKit
import Foundation

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

guard SecureEnclave.isAvailable else {
    print("Secure Enclave not available on this machine.")
    exit(1)
}

do {
    // 1. Key is generated inside the Secure Enclave.
    let key = try SecureEnclave.P256.Signing.PrivateKey()

    // 2. Only the public key comes out (what you'd register as a Passkey / AA owner).
    let pub = key.publicKey.rawRepresentation // 64 bytes: X || Y

    // 3. Sign (CryptoKit hashes the message with SHA-256, then signs with the SEP key).
    let message = "passkey-lab: signed inside the Secure Enclave".data(using: .utf8)!
    let sig = try key.signature(for: message)
    let ok = key.publicKey.isValidSignature(sig, for: message)

    print("Secure Enclave available: true")
    print("public key X (qx): 0x\(hex(pub.prefix(32)))")
    print("public key Y (qy): 0x\(hex(pub.suffix(32)))")
    print("signature (r||s):  0x\(hex(sig.rawRepresentation))")
    print("verified locally:  \(ok)")
    print("")
    print("The private key never left the Secure Enclave; `key.dataRepresentation`")
    print("is only an SEP-wrapped blob the chip can reload — not the raw key bytes.")
} catch {
    print("Secure Enclave key operation failed: \(error)")
    print("On macOS this often needs a signed app target with the right entitlement /")
    print("keychain-access-group. Open this file in an Xcode app if the CLI is blocked.")
    exit(1)
}
