# passkey-lab

Hands-on experiments that make the blog post **"휴대폰에 지갑 키를 보관하는 것은 완벽하게
안전할 수 있을까"** real. Everything is local. A single thread runs through all of it:

> A Passkey / Secure Enclave key is a **non-exportable P-256 (secp256r1)** key. The
> private key never leaves the chip — only a *signature* comes out — and a smart
> contract can accept that P-256 signature as its owner via ERC-1271 + a precompile.

| # | Experiment | Post section | Proves |
|---|------------|--------------|--------|
| 1 | [Browser Passkey + P-256](./1-browser-passkey) | §3.5, §7.1 | A passkey is a P-256 key; sign with Touch ID, verify in-browser |
| 2 | [Secure Enclave (Swift)](./2-secure-enclave) | §3.1, §3.5 | The key is generated in and never leaves the SEP |
| 3 | [ERC-1271 P-256 account](./3-onchain-p256) | §7.3, §7.6 | A contract account accepts a P-256/Passkey key as owner |
| 4 | [On-chain P-256 verify + gas](./3-onchain-p256) | §7.5 | The chain verifies secp256r1; Solidity vs precompile cost |

The killer connection: **experiment 1 emits a `vector.json` that experiment 3/4
verifies on-chain** — i.e. your *real* passkey signature, checked by a contract.

> **Setup:** clone with submodules — `git clone --recurse-submodules <url>` (or run
> `git submodule update --init` inside `3-onchain-p256/`, or `forge install`). The
> browser and Secure Enclave experiments need no install.

---

## 1 — Browser Passkey + P-256  (`1-browser-passkey/`)

```bash
cd 1-browser-passkey
node serve.mjs            # → http://localhost:8787  (localhost = secure context)
```

Open it, click **Create passkey** (Touch ID / security key), then **Sign & verify**.
It extracts the P-256 public key via `getPublicKey()`, verifies the signature with
`crypto.subtle.verify` (no libraries), and prints a `vector.json` you can paste into
experiment 3/4. Requires a browser with a platform authenticator (Safari/Chrome on a
Touch-ID Mac, or any passkey-capable device).

## 2 — Secure Enclave  (`2-secure-enclave/`)

```bash
cd 2-secure-enclave
swift sign.swift
```

Verified on this machine:

```
Secure Enclave available: true
public key X (qx): 0x29b440e6…
public key Y (qy): 0x24c3a297…
signature (r||s):  0xde5698ac…
verified locally:  true
```

The key is created with `SecureEnclave.P256.Signing.PrivateKey()` — it lives in the
SEP; `dataRepresentation` is only an SEP-wrapped blob. (If the CLI is blocked by
entitlements on your setup, drop the file into an Xcode app target.)

## 3 & 4 — On-chain P-256 / ERC-1271  (`3-onchain-p256/`)

```bash
cd 3-onchain-p256
node gen-vector.mjs       # generate a real P-256 signature → vector.json
forge test -vv            # verify it on-chain
```

All 5 tests pass. Highlights:

- `test_VerifyRealSignatureOnChain` — the chain verifies a real secp256r1 signature.
- `test_ERC1271AccountAcceptsPasskeyOwner` — `P256Account.isValidSignature` returns the
  ERC-1271 magic value `0x1626ba7e` for the owner's P-256 signature (no secp256k1 EOA).
- `test_GasCostOfVerification` — the §7.5 point, measured:

  ```
  pure-Solidity P-256 verify gas (measured here): 255423
  RIP-7212 precompile fixed cost (spec):          3450      (~74× cheaper)
  ```

To verify your **real passkey** on-chain: run experiment 1, copy its `vector.json`
over `3-onchain-p256/vector.json`, and re-run `forge test -vv`.

---

## What's faithfully *not* here

- **ERC-4337 end-to-end** (bundler, paymaster, `UserOperation` mempool) needs a testnet
  + bundler API + funds. This lab demonstrates the cryptographic core (P-256 owner +
  ERC-1271 verification) locally; wiring a real bundler is the remaining step.
- **RIP-7212 precompile** isn't in stock Foundry, so `P256.verify` uses the Solidity
  fallback here. The 3,450-gas figure is the precompile's spec cost on a chain that has it.

## Toolchain used

node 26 · forge/cast 1.5.1 (OpenZeppelin Contracts v5.6.1) · swift 6.3 (CryptoKit)
