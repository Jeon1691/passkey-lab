// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {P256} from "openzeppelin-contracts/utils/cryptography/P256.sol";
import {P256Account} from "../src/P256Account.sol";

/// Verifies a REAL P-256 signature (from gen-vector.mjs or the browser passkey
/// demo) on-chain. Run: forge test -vv
contract P256Test is Test {
    bytes32 h;
    bytes32 r;
    bytes32 s;
    bytes32 qx;
    bytes32 qy;
    string message;

    function setUp() public {
        string memory json = vm.readFile("vector.json");
        message = vm.parseJsonString(json, ".message");
        h = vm.parseJsonBytes32(json, ".hash");
        r = vm.parseJsonBytes32(json, ".r");
        s = vm.parseJsonBytes32(json, ".s");
        qx = vm.parseJsonBytes32(json, ".qx");
        qy = vm.parseJsonBytes32(json, ".qy");
    }

    /// Experiment 4: the chain verifies the secp256r1 signature.
    function test_VerifyRealSignatureOnChain() public view {
        console2.log("signed message:", message);
        assertTrue(P256.verify(h, r, s, qx, qy), "P-256 sig should verify");
    }

    function test_TamperedHashFails() public view {
        assertFalse(P256.verify(bytes32(uint256(h) ^ 1), r, s, qx, qy), "tampered hash must fail");
    }

    function test_WrongKeyFails() public view {
        assertFalse(P256.verify(h, r, s, bytes32(uint256(qx) ^ 1), qy), "wrong key must fail");
    }

    /// Experiment 3: an ERC-1271 account accepts the Passkey P-256 key as owner.
    function test_ERC1271AccountAcceptsPasskeyOwner() public {
        P256Account acct = new P256Account(qx, qy);
        assertEq(
            acct.isValidSignature(h, abi.encode(r, s)),
            bytes4(0x1626ba7e),
            "ERC-1271 must accept the owner's P-256 signature"
        );
        assertEq(
            acct.isValidSignature(h, abi.encode(bytes32(uint256(r) ^ 1), s)),
            bytes4(0xffffffff),
            "ERC-1271 must reject a bad signature"
        );
    }

    /// The post's §7.5 cost point: pure-Solidity P-256 verification is expensive;
    /// the RIP-7212 / EIP-7951 precompile makes the SAME check cheap.
    function test_GasCostOfVerification() public view {
        uint256 g1 = gasleft();
        bool solOk = P256.verifySolidity(h, r, s, qx, qy);
        uint256 gSolidity = g1 - gasleft();
        assertTrue(solOk, "pure-Solidity P-256 verify");

        console2.log("pure-Solidity P-256 verify gas (measured here):", gSolidity);
        console2.log("RIP-7212 precompile fixed cost (spec):", uint256(3450));
        console2.log("-> this local EVM has no secp256r1 precompile; a chain with");
        console2.log("   RIP-7212/EIP-7951 verifies the same signature for ~3450 gas.");
    }
}
