// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title v2 target behaviour — regression suite
 * @notice These tests were written RED before v2 landed; each pinned a defect
 *         (H-1, H-2, the fixed-window double spend, and the `type(uint256).max`
 *         sentinel). They are GREEN now and stay in CI so the v2 semantics —
 *         EIP-712 domain separation, `0` = hard stop, and whole-bucket rolling
 *         windows — cannot silently regress.
 *
 *         Pinned defects (now fixed):
 *           - H-1  emergencyReduceLimit(sid, 0, 0) used to turn a bounded
 *                  session unlimited ("0 = unlimited"); v2 treats 0 as a brake.
 *           - H-2  hashIntent() used to have no domain; v2 uses EIP-712.
 *           - W    the daily counter used to be a fixed window, so any 24h span
 *                  could contain up to 2 × maxDaily; v2 counts whole 1h buckets.
 *           - Z    `type(uint256).max` used to be accepted as a limit; v2
 *                  rejects it at registration.
 */
import { Test } from "forge-std/Test.sol";
import { SmartAccount } from "../src/SmartAccount.sol";

contract V2ExpectationsTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);

    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant AGENT = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    bytes32 internal constant SID =
        0xabababababababababababababababababababababababababababababababab;
    uint256 internal constant ISSUED_AT = 1700000000000;
    uint256 internal constant EXPIRES_AT = 1700003600000;

    uint256 internal constant PER_TX = 3000;
    uint256 internal constant PER_DAY = 3000;
    uint256 internal constant BUCKET = 1 hours;
    uint256 internal constant DAY = 24 hours;

    SmartAccount internal acct;

    function setUp() public {
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
        _register(acct, SID, PER_TX, PER_DAY);
    }

    // ── helpers ───────────────────────────────────────────────────────────

    function _register(
        SmartAccount a,
        bytes32 sid,
        uint256 maxPerTx,
        uint256 maxDaily
    ) internal {
        vm.prank(OWNER);
        a.registerSession(
            sid,
            "agent-1",
            AGENT,
            ISSUED_AT,
            EXPIRES_AT,
            maxPerTx,
            maxDaily,
            _arr("ethereum"),
            _arr("USDC"),
            _arr("0x00000000000000000000000000000000000000c0"),
            _arr("transfer"),
            _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function _arr(string memory v) internal pure returns (string[] memory out) {
        out = new string[](1);
        out[0] = v;
    }

    function _intent(bytes32 sid, uint256 amount, uint256 nonce)
        internal
        pure
        returns (SmartAccount.IntentFields memory)
    {
        return SmartAccount.IntentFields({
            sessionId: sid,
            action: "transfer",
            chain: "ethereum",
            asset: "USDC",
            amount: amount,
            recipient: "0x00000000000000000000000000000000000000b0",
            contractAddr: "0x00000000000000000000000000000000000000c0",
            method: "transfer",
            nonce: nonce,
            agentId: "agent-1",
            sessionIssuedAt: ISSUED_AT,
            sessionExpiresAt: EXPIRES_AT
        });
    }

    function _sign(SmartAccount a, SmartAccount.IntentFields memory i)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, a.hashIntent(i));
        return abi.encodePacked(r, s, v);
    }

    // ── H-1: the emergency key must never widen a limit ───────────────────

    /// v2: 0 means "hard stop", never "unlimited", so reducing to (0, 0) IS a
    /// legitimate brake and must stay allowed (INV-006 is brake-only, not
    /// "brake-must-keep-spending"). The invariant that matters is the effect:
    /// after the reduction no spend can go through.
    function test_H1_emergency_zeroing_limits_is_a_brake_not_unlimited() public {
        vm.prank(EMERGENCY);
        acct.emergencyReduceLimit(SID, 0, 0); // allowed: 0 is a stop, not a ceiling lift

        SmartAccount.IntentFields memory i = _intent(SID, 1, 1);
        bytes memory sig = _sign(acct, i);
        vm.expectRevert();
        acct.executeFromAgent(i, sig);
    }

    /// The complement: the emergency key still cannot RAISE a limit.
    function test_H1_emergency_cannot_raise_limits() public {
        vm.prank(EMERGENCY);
        vm.expectRevert();
        acct.emergencyReduceLimit(SID, PER_TX + 1, PER_DAY);
    }

    // ── H-2: the digest must be domain-separated ──────────────────────────

    /// v2: the same intent signed for account A must not be replayable against
    /// account B — the digest has to commit to the verifying contract.
    function test_H2_digest_binds_the_verifying_account() public {
        SmartAccount other = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
        _register(other, SID, PER_TX, PER_DAY);

        assertTrue(
            acct.hashIntent(_intent(SID, 100, 1)) !=
                other.hashIntent(_intent(SID, 100, 1)),
            "digest must differ across accounts"
        );
    }

    /// v2: the same intent on mainnet and on a testnet must not share a digest.
    function test_H2_digest_binds_the_chain() public {
        vm.chainId(8453);
        bytes32 onBase = acct.hashIntent(_intent(SID, 100, 1));
        vm.chainId(84532);
        bytes32 onSepolia = acct.hashIntent(_intent(SID, 100, 1));

        assertTrue(onBase != onSepolia, "digest must differ across chain ids");
    }

    // ── W: any 24h window must stay within maxDaily ───────────────────────

    /// The adversarial schedule: spend the whole daily allowance in the last
    /// second of a bucket, then try again as soon as the fixed window would
    /// reset. Whole-bucket counting keeps the first spend inside the 24h span
    /// for another bucket width, so the second spend must still be rejected.
    function test_W_no_double_spend_across_a_fixed_window_boundary() public {
        uint256 tail = BUCKET - 1; // 3599 — last second of bucket 0
        vm.warp(tail);

        acct.executeFromAgent(_intent(SID, PER_DAY, 1), _sign(acct, _intent(SID, PER_DAY, 1)));

        // Exactly one day later the fixed window resets (start + 86400) and the
        // second full allowance goes through today. v2 must still reject.
        vm.warp(tail + DAY);
        SmartAccount.IntentFields memory second = _intent(SID, PER_DAY, 2);
        bytes memory sig = _sign(acct, second);

        vm.expectRevert();
        acct.executeFromAgent(second, sig);
    }

    /// Counter-test: once the bucket that holds the first spend has completely
    /// left the 24h span, spending again is legitimate.
    function test_W_allows_spend_after_the_bucket_leaves_the_window() public {
        uint256 tail = BUCKET - 1;
        vm.warp(tail);
        acct.executeFromAgent(_intent(SID, PER_DAY, 1), _sign(acct, _intent(SID, PER_DAY, 1)));

        vm.warp(BUCKET + DAY); // bucket 0 ends at BUCKET; window is now clear
        acct.executeFromAgent(_intent(SID, PER_DAY, 2), _sign(acct, _intent(SID, PER_DAY, 2)));
    }

    // ── Z: no unbounded sentinel ──────────────────────────────────────────

    /// v2: `type(uint256).max` must be rejected at registration rather than
    /// accepted and later overflowing `spent + amount`.
    function test_Z_max_uint_is_rejected_as_a_limit() public {
        bytes32 sid2 =
            0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd;
        vm.prank(OWNER);
        vm.expectRevert();
        acct.registerSession(
            sid2,
            "agent-1",
            AGENT,
            ISSUED_AT,
            EXPIRES_AT,
            type(uint256).max,
            type(uint256).max,
            _arr("ethereum"),
            _arr("USDC"),
            _arr("0x00000000000000000000000000000000000000c0"),
            _arr("transfer"),
            _arr("0x00000000000000000000000000000000000000b0")
        );
    }
}
