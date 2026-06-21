// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {P256} from "openzeppelin-contracts/utils/cryptography/P256.sol";

/// @title P256Account — an ERC-1271 account owned by a P-256 (secp256r1) key
/// @notice Demonstrates the post's §7.3/§7.6 point: a smart-contract account can
/// treat a Passkey / Secure Enclave P-256 key as its owner, and answer signature
/// validity through the standard ERC-1271 interface — no secp256k1 EOA involved.
contract P256Account {
    /// @dev Owner public key (a Passkey's P-256 key) — never an Ethereum address.
    bytes32 public immutable qx;
    bytes32 public immutable qy;

    /// @dev ERC-1271 magic value returned for a valid signature.
    bytes4 internal constant MAGIC = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;

    constructor(bytes32 _qx, bytes32 _qy) {
        qx = _qx;
        qy = _qy;
    }

    /// @notice ERC-1271. Returns MAGIC iff `signature` is a valid P-256 signature
    /// over `hash` by this account's owner key. `signature = abi.encode(r, s)`.
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        (bytes32 r, bytes32 s) = abi.decode(signature, (bytes32, bytes32));
        return P256.verify(hash, r, s, qx, qy) ? MAGIC : INVALID;
    }
}
