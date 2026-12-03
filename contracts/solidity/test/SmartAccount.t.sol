// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SmartAccount (Solidity) security test suite — Sprint 2
 * @notice On-chain mirror of the JS smart-account.test.js matrix (INV-002/003/
 *         005/006/007), PLUS the cross-language golden vectors shared with
 *         packages/chain-eth/test/canonical.test.js.
 *
 * GOLDEN fixture (fixed, non-random):
 *   FIXED_PRIVKEY = 0x11..11, GOLDEN_ADDR = its EVM address (cast-verified)
 *   GOLDEN_STRUCT_HASH = EIP-712 struct hash of the golden intent (JS)
 *   GOLDEN_DOMAIN_SEPARATOR / GOLDEN_DIGEST / GOLDEN_SIG = the EIP-712 domain
 *                   separator, full digest and signature for a FIXED domain
 *                   (chainId 8453, verifyingContract 0x1111..1111), computed
 *                   by chain-eth/canonical.js. The fixed domain keeps these
 *                   independent of the address this test deploys to.
 *
 * The golden tests prove the JS side and this contract agree byte-for-byte on
 * the EIP-712 typed-data digest AND on the secp256k1 signature format (plain
 * digest over "\x19\x01"||domain||structHash, low-S).
 */
import { Test } from "forge-std/Test.sol";
import { SmartAccount } from "../src/SmartAccount.sol";
import { DenyList } from "../src/DenyList.sol";

contract SmartAccountTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);

    // Fixed test-only key (32 bytes of 0x11) — matches chain-eth golden fixture.
    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    // EVM address derived from FIXED_PRIVKEY (cast-verified).
    address internal constant GOLDEN_ADDR = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    bytes32 internal constant SESSION_ID =
        0xabababababababababababababababababababababababababababababababab;
    uint256 internal constant ISSUED_AT = 1700000000000;
    uint256 internal constant EXPIRES_AT = 1700003600000;

    // Cross-language golden values (computed by chain-eth/canonical.js for the
    // fixed domain below — EIP-712 v2). The struct hash is domain-independent;
    // the domain separator / digest / signature pin a fixed chain + verifying
    // contract so they do not depend on the address this test deploys to.
    uint256 internal constant GOLDEN_CHAIN_ID = 8453;
    address internal constant GOLDEN_VERIFYING_CONTRACT =
        0x1111111111111111111111111111111111111111;
    bytes32 internal constant GOLDEN_STRUCT_HASH =
        0x2ee88997e31b69ba388ab0b7fd949ae476cb77363e4b4e214b89a1a09cc0733e;
    bytes32 internal constant GOLDEN_DOMAIN_SEPARATOR =
        0x396ed31a9600946316afd59c5db7f6629fef8d7f1392d7949f3be284442b711c;
    bytes32 internal constant GOLDEN_DIGEST =
        0xeaa9becdbd20783459f6c5731cdeb912d5fc063b7ec75a567cfdfd56f538cf65;
    bytes internal constant GOLDEN_SIG =
        hex"42263e442479292eabeebdfe788be54764ab809a971a1bae3c2c5202cbdeed79006e52ef8c4f0399908e49bdb6f7daaf41fb53930d8f867592050bd7115851301b";

    SmartAccount internal acct;
    SmartAccountHarness internal harness;

    // ── Setup ─────────────────────────────────────────────────────────────

    function setUp() public {
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
        harness = new SmartAccountHarness(OWNER, EMERGENCY, 1_000_000);
        _registerGoldenSession(acct, SESSION_ID);
    }

    function _registerGoldenSession(SmartAccount a, bytes32 sid) internal {
        vm.prank(OWNER);
        a.registerSession(
            sid,
            "agent-1",
            GOLDEN_ADDR,
            ISSUED_AT,
            EXPIRES_AT,
            1000, // maxPerTx
            5000, // maxDaily
            _arr("ethereum"),
            _arr("USDC"),
            _arr("0x00000000000000000000000000000000000000c0"),
            _arr("transfer"),
            _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function _registerSession(
        SmartAccount a,
        bytes32 sid,
        uint256 maxPerTx,
        uint256 maxDaily
    ) internal {
        vm.prank(OWNER);
        a.registerSession(
            sid,
            "agent-1",
            GOLDEN_ADDR,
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

    // ── Intent / signature helpers ────────────────────────────────────────

    function _intentFor(
        bytes32 sid,
        uint256 amount,
        uint256 nonce
    ) internal pure returns (SmartAccount.IntentFields memory i) {
        i = SmartAccount.IntentFields({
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

    function _intent(uint256 amount, uint256 nonce)
        internal
        pure
        returns (SmartAccount.IntentFields memory)
    {
        return _intentFor(SESSION_ID, amount, nonce);
    }

    /// Sign the intent's canonical digest with FIXED_PRIVKEY → (r||s||v).
    function _signIntent(SmartAccount a, SmartAccount.IntentFields memory intent)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = a.hashIntent(intent);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, digest);
        return abi.encodePacked(r, s, v);
    }

    // ── Cross-language golden vectors ─────────────────────────────────────

    function test_golden_hashIntent_matches_js_digest() public view {
        // The struct hash (domain-independent half) must match byte-for-byte...
        SmartAccount.IntentFields memory i = _intent(100, 1);
        assertEq(acct.intentStructHash(i), GOLDEN_STRUCT_HASH, "structHash");
        // ...and the domain separator for a fixed chain/account as well.
        assertEq(
            acct.domainSeparatorFor(GOLDEN_CHAIN_ID, GOLDEN_VERIFYING_CONTRACT),
            GOLDEN_DOMAIN_SEPARATOR,
            "domainSeparator"
        );
        // Composing them the EIP-712 way must reproduce the JS full digest.
        assertEq(
            keccak256(
                abi.encodePacked("\x19\x01", GOLDEN_DOMAIN_SEPARATOR, GOLDEN_STRUCT_HASH)
            ),
            GOLDEN_DIGEST,
            "digest"
        );
        // And the deployed account's own digest uses its live domain.
        assertEq(
            acct.hashIntent(i),
            keccak256(
                abi.encodePacked("\x19\x01", acct.domainSeparator(), acct.intentStructHash(i))
            )
        );
    }

    function test_golden_signature_executes() public {
        // A signature produced the same way as the JS signer (plain secp256k1
        // over the EIP-712 digest, low-S) must pass ecrecover + all policies.
        SmartAccount.IntentFields memory i = _intent(100, 1);
        acct.executeFromAgent(i, _signIntent(acct, i));
    }

    function test_golden_sig_recovers_to_golden_addr() public view {
        (uint8 v, bytes32 r, bytes32 s) = _splitSig(GOLDEN_SIG);
        assertEq(ecrecover(GOLDEN_DIGEST, v, r, s), GOLDEN_ADDR);
    }

    function test_tampered_amount_rejected_INV002() public {
        // A signature bound to amount=100 must fail for any other amount.
        bytes memory sig = _signIntent(acct, _intent(100, 1));
        vm.expectRevert(SmartAccount.InvalidSignature.selector);
        acct.executeFromAgent(_intent(101, 1), sig);
    }

    // ── INV-002 amount binding ────────────────────────────────────────────

    function test_amount_is_part_of_digest_INV002() public view {
        assertTrue(acct.hashIntent(_intent(1, 1)) != acct.hashIntent(_intent(2, 1)));
    }

    // ── INV-003 bounded sessions ──────────────────────────────────────────

    function test_unregistered_session_rejected_INV003() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.sessionId = bytes32(uint256(0));
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotRegistered.selector, bytes32(uint256(0))));
        acct.executeFromAgent(i, sig);
    }

    function test_revoked_session_rejected_INV003() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.prank(OWNER);
        acct.revokeSession(SESSION_ID);
        vm.expectRevert(SmartAccount.SessionRevokedError.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_expired_session_rejected_INV003() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.warp(EXPIRES_AT + 1);
        vm.expectRevert(SmartAccount.SessionExpired.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_expired_session_rejected_when_warped_in_seconds_INV003() public {
        // Regression for the ms/seconds boundary: session timestamps are ms
        // epoch values in the canonical schema, while block.timestamp is in
        // seconds. The contract must convert block time to ms before checking
        // expiry, otherwise sessions would live ~1000x too long on-chain.
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.warp((EXPIRES_AT / 1000) + 1);
        vm.expectRevert(SmartAccount.SessionExpired.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_session_bound_fields_mismatch_INV003() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.agentId = "evil-agent";
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(SmartAccount.InvalidSession.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_whitelist_violation_INV003() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.chain = "bitcoin";
        bytes memory sig = _signIntent(acct, i); // hoisted: no external call between expectRevert and target
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.WhitelistViolation.selector, "chain"));
        acct.executeFromAgent(i, sig);
    }

    // ── INV-005 no self-escalation / INV-007 allowance surface ───────────

    function test_self_escalation_action_rejected_INV005() public {
        // A genuine self-escalation action (raises limits) is rejected even
        // with a valid signature (INV-005).
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.action = "increaseLimit";
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.SelfEscalationRejected.selector, "increaseLimit"));
        acct.executeFromAgent(i, sig);
    }

    function test_self_escalation_method_rejected_INV005() public {
        // Self-escalation via the METHOD dimension.
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.method = "addOwner";
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.SelfEscalationRejected.selector, "transfer"));
        acct.executeFromAgent(i, sig);
    }

    function test_allowance_surface_rejected_INV007() public {
        // Allowance-surface actions (out-of-band spend, INV-007) are rejected
        // with the dedicated error even if whitelisted. Covers the Sprint 2
        // HIGH finding: the previous deny list missed these variants.
        string[7] memory actions = [
            "approve", "approve_and_call", "create_allowance", "permit",
            "setApprovalForAll", "transferFrom", "increaseapproval"
        ];
        for (uint256 k = 0; k < actions.length; k++) {
            SmartAccount.IntentFields memory i = _intent(100, k + 1);
            i.action = actions[k];
            bytes memory sig = _signIntent(acct, i);
            vm.expectRevert(abi.encodeWithSelector(SmartAccount.AllowanceSurfaceRejected.selector, actions[k]));
            acct.executeFromAgent(i, sig);
        }
    }

    function test_allowance_surface_method_rejected_INV007() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        i.method = "setApprovalForAll";
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.AllowanceSurfaceRejected.selector, "transfer"));
        acct.executeFromAgent(i, sig);
    }

    function test_owner_only_register_INV005() public {
        bytes32 sid = bytes32(uint256(0xee));
        vm.prank(GOLDEN_ADDR); // a non-owner agent must not self-register
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotOwner.selector, GOLDEN_ADDR));
        acct.registerSession(
            sid, "agent-evil", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 100, 100,
            _arr("ethereum"), _arr("USDC"), _arr("0x00000000000000000000000000000000000000c0"), _arr("transfer"), _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    // ── INV-006 emergency brake-only ──────────────────────────────────────

    function test_pause_emergency_only_INV006() public {
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotEmergency.selector, OWNER));
        acct.pause();
        vm.prank(EMERGENCY);
        acct.pause();
        assertTrue(acct.paused());
        // A valid signature cannot execute while paused.
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(SmartAccount.AccountPaused.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_resume_owner_only_INV006() public {
        vm.prank(EMERGENCY);
        acct.pause();
        vm.prank(EMERGENCY);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotOwner.selector, EMERGENCY));
        acct.resume();
        // v2.1: resume is cooldown-gated (M-4), so the owner must wait 1h.
        vm.warp(block.timestamp + 1 hours);
        vm.prank(OWNER);
        acct.resume();
        assertFalse(acct.paused());
    }

    function test_freeze_emergency_only_INV006() public {
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotEmergency.selector, OWNER));
        acct.freeze();
        vm.prank(EMERGENCY);
        acct.freeze();
        assertTrue(acct.frozen());
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(SmartAccount.AccountFrozen.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_emergency_reduce_only_INV006() public {
        // Emergency may only LOWER ceilings — raising must be rejected.
        vm.prank(EMERGENCY);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.SelfEscalationRejected.selector, "raise-limit"));
        acct.emergencyReduceLimit(SESSION_ID, 5000, 5000);
        vm.prank(EMERGENCY);
        acct.emergencyReduceLimit(SESSION_ID, 100, 100);
        assertEq(acct.sessionMaxLoss(SESSION_ID), 100);
    }

    // ── INV-007 bounded blast radius ──────────────────────────────────────

    function test_per_tx_ceiling_INV007() public {
        SmartAccount.IntentFields memory i = _intent(5000, 1); // > maxPerTx=1000
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.AmountExceedsPerTx.selector, 1000));
        acct.executeFromAgent(i, sig);
    }

    function test_session_cumulative_ceiling_INV007() public {
        bytes32 sid = bytes32(uint256(0xcdcd));
        _registerSession(acct, sid, 1000, 150);
        SmartAccount.IntentFields memory i1 = _intentFor(sid, 100, 1);
        acct.executeFromAgent(i1, _signIntent(acct, i1));
        SmartAccount.IntentFields memory i2 = _intentFor(sid, 100, 2);
        bytes memory sig2 = _signIntent(acct, i2);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.AmountExceedsDaily.selector, 150));
        acct.executeFromAgent(i2, sig2);
    }

    function test_account_cumulative_ceiling_INV007() public {
        // Fresh account with a tight account-wide ceiling (INV-007, mirror of
        // the JS engine's account policy bound).
        SmartAccount tight = new SmartAccount(OWNER, EMERGENCY, 150);
        bytes32 sid = bytes32(uint256(0xefef));
        _registerSession(tight, sid, 1000, 5000);
        SmartAccount.IntentFields memory i1 = _intentFor(sid, 100, 1);
        tight.executeFromAgent(i1, _signIntent(tight, i1));
        SmartAccount.IntentFields memory i2 = _intentFor(sid, 60, 2);
        bytes memory sig2 = _signIntent(tight, i2);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.AmountExceedsDaily.selector, 150));
        tight.executeFromAgent(i2, sig2);
    }

    function test_nonce_replay_rejected_INV007() public {
        SmartAccount.IntentFields memory i = _intent(100, 1);
        bytes memory sig = _signIntent(acct, i);
        acct.executeFromAgent(i, sig);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.BadNonce.selector, 2, 1));
        acct.executeFromAgent(i, sig);
    }

    function test_nonce_must_increase_INV007() public {
        SmartAccount.IntentFields memory i2 = _intent(100, 2);
        acct.executeFromAgent(i2, _signIntent(acct, i2));
        // nonce regresses 2 → 1 → rejected
        SmartAccount.IntentFields memory i1 = _intent(100, 1);
        bytes memory sig1 = _signIntent(acct, i1);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.BadNonce.selector, 3, 1));
        acct.executeFromAgent(i1, sig1);
    }

    function test_register_requires_ceilings_INV007() public {
        bytes32 sid = bytes32(uint256(0xdd));
        vm.prank(OWNER);
        vm.expectRevert(SmartAccount.InvalidSession.selector);
        acct.registerSession(
            sid, "agent-1", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 0, 0,
            _arr("ethereum"), _arr("USDC"), _arr("0x00000000000000000000000000000000000000c0"), _arr("transfer"), _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function test_estimate_max_loss_INV007() public {
        assertEq(acct.estimateMaxLoss(), 1_000_000);
        SmartAccount.IntentFields memory i = _intent(100, 1);
        acct.executeFromAgent(i, _signIntent(acct, i));
        assertEq(acct.estimateMaxLoss(), 1_000_000 - 100);
    }

    function test_session_max_loss_tracks_current_remaining_INV007() public {
        // session maxDaily = 5000 (see _registerGoldenSession). maxPerTx (1000)
        // does NOT cap the cumulative-window loss — like the JS engine, a
        // session may issue many per-tx-sized executions until the daily
        // ceiling binds (mirrors smart-account.js estimateMaxLoss).
        assertEq(acct.sessionMaxLoss(SESSION_ID), 5000);
        SmartAccount.IntentFields memory i = _intent(100, 1);
        acct.executeFromAgent(i, _signIntent(acct, i));
        assertEq(acct.sessionMaxLoss(SESSION_ID), 4900);
    }

    // ── DenyList: fixture parity + normalization matrix (Sprint 2 fix) ───

    function test_deny_list_fixture_all_entries_rejected() public {
        // Every entry the JS engine rejects (scripts/sync-deny-list.mjs →
        // testdata/deny-actions.json) must be rejected on-chain too.
        string memory root = vm.projectRoot();
        string memory json = vm.readFile(string.concat(root, "/testdata/deny-actions.json"));
        string[] memory selfEsc = abi.decode(vm.parseJson(json, ".self_escalation"), (string[]));
        string[] memory allowance = abi.decode(vm.parseJson(json, ".allowance_surface"), (string[]));
        for (uint256 i = 0; i < selfEsc.length; i++) {
            assertTrue(harness.isEscalationForTest(selfEsc[i], "transfer"), string.concat("self-escalation entry not rejected: ", selfEsc[i]));
        }
        for (uint256 i = 0; i < allowance.length; i++) {
            assertTrue(harness.isAllowanceSurfaceForTest(allowance[i], "transfer"), string.concat("allowance-surface entry not rejected: ", allowance[i]));
        }
    }

    function test_deny_list_normalization_variants() public {
        // Casing / separator variants of deny actions must be caught — the
        // on-chain normalizer mirrors JS normalizeAction (INV-005/007).
        assertTrue(harness.isEscalationForTest("INCREASE_LIMIT", "transfer"));
        assertTrue(harness.isEscalationForTest("IncreaseLimit", "transfer"));
        assertTrue(harness.isEscalationForTest("increase limit", "transfer"));
        assertTrue(harness.isEscalationForTest("ADD_OWNER", "transfer"));
        assertTrue(harness.isEscalationForTest("grant-Role", "transfer"));
        assertTrue(harness.isEscalationForTest("set_implementation_code", "transfer"));
        assertTrue(harness.isEscalationForTest("upgrade_and_call", "transfer"));
        assertTrue(harness.isAllowanceSurfaceForTest("APPROVE", "transfer"));
        assertTrue(harness.isAllowanceSurfaceForTest("approve_and_call", "transfer"));
        assertTrue(harness.isAllowanceSurfaceForTest("ApproveAndCall", "transfer"));
        assertTrue(harness.isAllowanceSurfaceForTest("set-approval-for-all", "transfer"));
        assertTrue(harness.isAllowanceSurfaceForTest("create_allowance", "transfer"));
        // method-level variants
        assertTrue(harness.isEscalationForTest("transfer", "addOwner"));
        assertTrue(harness.isEscalationForTest("transfer", "grant-role"));
        assertTrue(harness.isAllowanceSurfaceForTest("transfer", "setApprovalForAll"));
        // benign controls must NOT be flagged
        assertFalse(harness.isEscalationForTest("transfer", "transfer"));
        assertFalse(harness.isAllowanceSurfaceForTest("transfer", "transfer"));
        assertFalse(harness.isEscalationForTest("swap", "transfer"));
    }

    function test_decrease_allowance_not_denied_Q4() public {
        // Q4: decreaseAllowance REDUCES allowance — it is neither a
        // self-escalation nor an allowance-surface grant, so it must not be
        // in the deny list (misclassification would block legitimate
        // hardening ops and invite a future bypass patch).
        assertFalse(harness.isEscalationForTest("decreaseAllowance", "transfer"));
        assertFalse(harness.isAllowanceSurfaceForTest("decreaseAllowance", "transfer"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    function _splitSig(bytes memory sig)
        internal
        pure
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        require(sig.length == 65, "sig must be 65 bytes");
        // bytes memory layout: [32] length, [32..64] r, [64..96] s, [96] v.
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }
    // ── v2.1: registration / amount hardening (L-1, L-2) ─────────────────

    function test_register_rejects_expired_session_L1() public {
        bytes32 sid = 0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd;
        vm.warp(1_800_000_000); // now_ms = 1.8e12 > EXPIRES_AT (1.7000036e12)
        vm.prank(OWNER);
        vm.expectRevert(SmartAccount.InvalidSession.selector);
        acct.registerSession(
            sid, "agent-1", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr("0x00000000000000000000000000000000000000c0"), _arr("transfer"), _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function test_register_rejects_zero_agent_address_L1() public {
        bytes32 sid = 0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee;
        vm.prank(OWNER);
        vm.expectRevert(SmartAccount.InvalidAgent.selector);
        acct.registerSession(
            sid, "agent-1", address(0), ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr("0x00000000000000000000000000000000000000c0"), _arr("transfer"), _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function test_zero_amount_rejected_L2() public {
        SmartAccount.IntentFields memory i = _intent(0, 1);
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(SmartAccount.ZeroAmount.selector);
        acct.executeFromAgent(i, sig);
    }
}

/**
 * Test harness exposing the SmartAccount's internal deny checks so the suite
 * can assert on the normalized reject surface directly (no signature needed).
 */
contract SmartAccountHarness is SmartAccount {
    constructor(address _owner, address _emergency, uint256 _ceiling)
        SmartAccount(_owner, _emergency, _ceiling)
    {}

    function isEscalationForTest(string calldata action, string calldata method) external pure returns (bool) {
        return _isSelfEscalation(action, method);
    }

    function isAllowanceSurfaceForTest(string calldata action, string calldata method) external pure returns (bool) {
        return _touchesAllowanceSurface(action, method);
    }
}
