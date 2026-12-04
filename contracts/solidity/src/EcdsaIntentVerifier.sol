// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IIntentVerifier } from "./IIntentVerifier.sol";

/**
 * @title EcdsaIntentVerifier
 * @notice Reference `IIntentVerifier`: the secp256k1 path used by SmartAccount.
 *
 * This is a behaviour-preserving extraction of SmartAccount._recover into the
 * verifier interface — same 65-byte `(r || s || v)` layout, same v range
 * (27/28), same EIP-2 low-S guard — so a signature accepted by SmartAccount is
 * accepted here and vice versa. The verifier is bound to one signer address at
 * construction; deploy one per agent/session.
 *
 * ML-DSA-44 verification is NOT implemented on-chain in this contract (the
 * lattice verifier is large/expensive and out of scope for this phase); the
 * interface exists so a future verifier can be dropped in without touching the
 * intent schema.
 */
contract EcdsaIntentVerifier is IIntentVerifier {
    /// @notice The only address whose signatures this verifier accepts.
    address public immutable signer;

    /// @dev secp256k1 group order / 2 — the EIP-2 low-S ceiling.
    uint256 private constant LOW_S_MAX =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    error InvalidSigner();

    constructor(address signer_) {
        if (signer_ == address(0)) revert InvalidSigner();
        signer = signer_;
    }

    /**
     * @inheritdoc IIntentVerifier
     * @dev Fail-closed: any malformed input yields `false`.
     */
    function verify(bytes32 digest, bytes calldata signature) external view returns (bool) {
        return _recover(digest, signature) == signer;
    }

    /// @dev Mirrors SmartAccount._recover byte-for-byte.
    function _recover(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (v != 27 && v != 28) return address(0);
        // EIP-2 low-S: reject high-S signatures (malleability guard).
        if (uint256(s) > LOW_S_MAX) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
