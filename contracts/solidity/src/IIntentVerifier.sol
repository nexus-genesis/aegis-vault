// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IIntentVerifier
 * @notice Pluggable signature verifier for Smart Account intents.
 *
 * The Smart Account reduces a canonical intent to a 32-byte EIP-712 digest and
 * authenticates it with a signature. Today that check is hard-wired to
 * secp256k1 `ecrecover`. This interface is the upgrade path: a deployment can
 * point at a different verifier implementation (e.g. a future ML-DSA-44 /
 * FIPS 204 verifier) without changing the intent schema or the policy engine.
 *
 * The verifier is bound to the expected signer (constructed per agent/session),
 * so it can return a plain boolean: `sig` authenticates `digest` for MY key.
 *
 * A verifier MUST fail closed: malformed signatures, unknown key material and
 * any unsupported scheme return `false`, never revert, so the caller's existing
 * `InvalidSignature` path stays deterministic.
 */
interface IIntentVerifier {
    /**
     * @param digest 32-byte intent digest (identical for every scheme — the
     *        scheme only changes how the signature over it is verified)
     * @param signature scheme-specific signature bytes
     * @return valid true iff `signature` authenticates `digest` for this
     *         verifier's bound signer
     */
    function verify(bytes32 digest, bytes calldata signature) external view returns (bool);
}
