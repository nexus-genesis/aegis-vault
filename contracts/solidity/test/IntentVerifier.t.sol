// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IntentVerifier tests (PHASE 4)
 * @notice Proves the pluggable-verifier path is behaviour-preserving for the
 *         secp256k1 scheme: EcdsaIntentVerifier accepts exactly the signatures
 *         SmartAccount._recover accepts (same 65-byte layout, v range, and
 *         EIP-2 low-S guard), and fails closed on every malformed input.
 *
 * The GOLDEN_* constants are the same cross-language vectors pinned in
 * SmartAccount.t.sol / chain-eth canonical.test.js.
 */
import { Test } from "forge-std/Test.sol";
import { EcdsaIntentVerifier } from "../src/EcdsaIntentVerifier.sol";

contract IntentVerifierTest is Test {
    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant GOLDEN_ADDR = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    bytes32 internal constant GOLDEN_DIGEST =
        0xeaa9becdbd20783459f6c5731cdeb912d5fc063b7ec75a567cfdfd56f538cf65;
    bytes internal constant GOLDEN_SIG =
        hex"42263e442479292eabeebdfe788be54764ab809a971a1bae3c2c5202cbdeed79006e52ef8c4f0399908e49bdb6f7daaf41fb53930d8f867592050bd7115851301b";

    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    EcdsaIntentVerifier internal verifier;

    function setUp() public {
        verifier = new EcdsaIntentVerifier(GOLDEN_ADDR);
    }

    function _sign(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// Flip a low-S signature to its high-S malleable twin (same signer).
    function _toHighS(bytes memory sig) internal pure returns (bytes memory) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        uint8 flippedV = v == 27 ? 28 : 27;
        return abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), flippedV);
    }

    // ── Happy path / cross-language parity ───────────────────────────────

    function testGoldenVectorMatchesSmartAccount() public view {
        assertEq(vm.addr(FIXED_PRIVKEY), GOLDEN_ADDR, "fixture address");
        assertTrue(verifier.verify(GOLDEN_DIGEST, GOLDEN_SIG), "golden sig must verify");
    }

    function testAcceptsFreshLowSSignature() public {
        bytes32 digest = keccak256("aegis-intent-verifier");
        bytes memory sig = _sign(FIXED_PRIVKEY, digest);
        assertTrue(verifier.verify(digest, sig));
    }

    // ── Fail-closed cases ────────────────────────────────────────────────

    function testRejectsWrongSigner() public {
        EcdsaIntentVerifier other = new EcdsaIntentVerifier(vm.addr(0x2222));
        bytes32 digest = keccak256("aegis-intent-verifier");
        assertFalse(other.verify(digest, _sign(FIXED_PRIVKEY, digest)));
    }

    function testRejectsTamperedDigest() public {
        bytes32 digest = keccak256("aegis-intent-verifier");
        bytes memory sig = _sign(FIXED_PRIVKEY, digest);
        assertFalse(verifier.verify(keccak256("tampered"), sig));
    }

    function testRejectsHighSSignature() public {
        bytes32 digest = keccak256("aegis-intent-verifier");
        bytes memory highS = _toHighS(_sign(FIXED_PRIVKEY, digest));
        assertFalse(verifier.verify(digest, highS), "EIP-2 low-S must be enforced");
    }

    function testRejectsBadSignatureLength() public view {
        assertFalse(verifier.verify(GOLDEN_DIGEST, hex"1234"));
    }

    function testRejectsInvalidV() public {
        bytes32 digest = keccak256("aegis-intent-verifier");
        bytes memory sig = _sign(FIXED_PRIVKEY, digest);
        sig[64] = bytes1(uint8(29)); // v must be 27 or 28
        assertFalse(verifier.verify(digest, sig));
    }

    function testConstructorRejectsZeroSigner() public {
        vm.expectRevert(EcdsaIntentVerifier.InvalidSigner.selector);
        new EcdsaIntentVerifier(address(0));
    }
}
