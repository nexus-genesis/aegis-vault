// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Test } from "forge-std/Test.sol";
import { SmartAccount } from "../src/SmartAccount.sol";
import { MockERC20 } from "./mocks/MockERC20.sol";
import { NoReturnERC20, FalseReturnERC20 } from "./mocks/NonStandardERC20.sol";

/**
 * @title SettlementTest — the USDC `transfer` leg
 * @notice Proves that a session with a bound settlement token actually moves
 *         funds, that policy rejections move nothing, and that a settlement
 *         that cannot complete reverts instead of silently "succeeding".
 */
contract SettlementTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);
    address internal constant RECIPIENT = address(0x1234);

    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant GOLDEN_ADDR = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    bytes32 internal constant SESSION_ID =
        0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd;
    uint256 internal constant ISSUED_AT = 1700000000000;
    uint256 internal constant EXPIRES_AT = 1700003600000;

    SmartAccount internal acct;
    MockERC20 internal token;
    string internal tokenStr;

    function setUp() public {
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
        token = new MockERC20();
        tokenStr = vm.toString(address(token));

        vm.prank(OWNER);
        acct.registerSession(
            SESSION_ID,
            "agent-1",
            GOLDEN_ADDR,
            ISSUED_AT,
            EXPIRES_AT,
            1000, // maxPerTx
            5000, // maxDaily
            _arr("ethereum"),
            _arr("USDC"),
            _arr(tokenStr),
            _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
        token.mint(address(acct), 5000); // account holds 0.005 mUSDC
    }

    // ── helpers ───────────────────────────────────────────────────────────

    function _arr(string memory v) internal pure returns (string[] memory a) {
        a = new string[](1);
        a[0] = v;
    }

    function _intent(string memory recipient, uint256 amount, uint256 nonce)
        internal
        view
        returns (SmartAccount.IntentFields memory)
    {
        return SmartAccount.IntentFields({
            sessionId: SESSION_ID,
            action: "transfer",
            chain: "ethereum",
            asset: "USDC",
            amount: amount,
            recipient: recipient,
            contractAddr: tokenStr,
            method: "transfer",
            nonce: nonce,
            agentId: "agent-1",
            sessionIssuedAt: ISSUED_AT,
            sessionExpiresAt: EXPIRES_AT
        });
    }

    function _sign(SmartAccount.IntentFields memory i) internal view returns (bytes memory) {
        bytes32 digest = acct.hashIntent(i);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, digest);
        return abi.encodePacked(r, s, v);
    }

    /// Register a second session bound to an arbitrary settlement token.
    function _bindSession(bytes32 sid, address tk) internal {
        string memory tkStr = vm.toString(tk);
        vm.startPrank(OWNER);
        acct.registerSession(
            sid, "agent-1", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr(tkStr), _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
        acct.enableSettlement(sid, tk);
        vm.stopPrank();
    }

    // ── tests ─────────────────────────────────────────────────────────────

    /// Settlement disabled (default): validation only, balances untouched.
    function test_no_settlement_token_moves_nothing() public {
        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 100, 1);
        acct.executeFromAgent(i, _sign(i));

        assertEq(token.balanceOf(address(acct)), 5000, "account unchanged");
        assertEq(token.balanceOf(RECIPIENT), 0, "recipient unchanged");
    }

    /// With settlement enabled, funds actually move to the signed recipient.
    function test_settlement_moves_funds() public {
        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 100, 1);
        acct.executeFromAgent(i, _sign(i));

        assertEq(token.balanceOf(RECIPIENT), 100, "recipient received");
        assertEq(token.balanceOf(address(acct)), 4900, "account debited");
    }

    /// A policy rejection must move zero funds.
    function test_policy_reject_moves_nothing() public {
        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        // 2000 > maxPerTx (1000)
        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 2000, 1);
        bytes memory sig = _sign(i);

        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.AmountExceedsPerTx.selector, uint256(1000))
        );
        acct.executeFromAgent(i, sig);

        assertEq(token.balanceOf(RECIPIENT), 0, "no funds moved");
        assertEq(token.balanceOf(address(acct)), 5000, "account untouched");
    }

    /// A tampered amount is rejected by the signature check, not settled.
    function test_tampered_amount_moves_nothing() public {
        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        SmartAccount.IntentFields memory signed = _intent(vm.toString(RECIPIENT), 100, 1);
        bytes memory sig = _sign(signed);
        signed.amount = 900; // within limits, but not what was signed

        vm.expectRevert(SmartAccount.InvalidSignature.selector);
        acct.executeFromAgent(signed, sig);

        assertEq(token.balanceOf(RECIPIENT), 0, "no funds moved");
    }

    /// Settlement that cannot complete reverts the whole call (fail-closed).
    function test_settlement_failure_reverts() public {
        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        // Drain the account so a valid, in-policy payment cannot be settled.
        vm.prank(address(acct));
        token.transfer(address(0xdead), 4950);

        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 100, 1);
        bytes memory sig = _sign(i);

        vm.expectRevert(SmartAccount.TransferFailed.selector);
        acct.executeFromAgent(i, sig);

        assertEq(token.balanceOf(RECIPIENT), 0, "no partial settlement");
    }

    /// A malformed recipient string fails closed instead of sending to 0x0.
    function test_bad_recipient_reverts() public {
        bytes32 badSid = 0xefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef;
        vm.startPrank(OWNER);
        acct.registerSession(
            badSid, "agent-1", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr(tokenStr), _arr("transfer"),
            _arr(vm.toString(RECIPIENT)) // whitelist is address-typed since L-3
        );
        acct.enableSettlement(badSid, address(token));
        vm.stopPrank();

        SmartAccount.IntentFields memory i = _intent("not-an-address", 100, 1);
        i.sessionId = badSid;
        bytes memory sig = _sign(i);

        vm.expectRevert(SmartAccount.InvalidRecipient.selector);
        acct.executeFromAgent(i, sig);
    }

    /// Only the owner can bind a settlement token.
    function test_enable_settlement_owner_only() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.NotOwner.selector, address(0xBEEF))
        );
        acct.enableSettlement(SESSION_ID, address(token));
    }

    /// USDT-style tokens return no value; a bool-returning call site would
    /// revert on the empty return data. Settlement must still complete.
    function test_settlement_accepts_nonreturning_token() public {
        NoReturnERC20 usdtLike = new NoReturnERC20();
        usdtLike.mint(address(acct), 5000);

        bytes32 sid = 0x0101010101010101010101010101010101010101010101010101010101010101;
        _bindSession(sid, address(usdtLike));

        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 100, 1);
        i.sessionId = sid;
        i.contractAddr = vm.toString(address(usdtLike));
        acct.executeFromAgent(i, _sign(i));

        assertEq(usdtLike.balanceOf(RECIPIENT), 100, "recipient received");
        assertEq(usdtLike.balanceOf(address(acct)), 4900, "account debited");
    }

    /// A token that reports failure through `return false` must revert the
    /// whole call — never emit `Executed` for a transfer that did not happen.
    function test_settlement_reverts_when_token_returns_false() public {
        FalseReturnERC20 bad = new FalseReturnERC20();
        bad.mint(address(acct), 5000);

        bytes32 sid = 0x0202020202020202020202020202020202020202020202020202020202020202;
        _bindSession(sid, address(bad));

        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), 100, 1);
        i.sessionId = sid;
        i.contractAddr = vm.toString(address(bad));
        bytes memory sig = _sign(i);

        vm.expectRevert(SmartAccount.TransferFailed.selector);
        acct.executeFromAgent(i, sig);

        assertEq(bad.balanceOf(RECIPIENT), 0, "no funds moved");
    }

    /// Fuzz: for any amount inside the per-tx ceiling, exactly that amount
    /// leaves the account and arrives at the recipient — no rounding, no
    /// fee, no drift.
    function testFuzz_settlement_moves_exactly_signed_amount(uint256 amount) public {
        amount = bound(amount, 1, 1000);
        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), amount, 1);
        bytes memory sig = _sign(i);

        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        uint256 acctBefore = token.balanceOf(address(acct));
        uint256 rcptBefore = token.balanceOf(RECIPIENT);

        acct.executeFromAgent(i, sig);

        assertEq(token.balanceOf(address(acct)), acctBefore - amount, "exact debit");
        assertEq(token.balanceOf(RECIPIENT), rcptBefore + amount, "exact credit");
    }

    /// Fuzz: for any amount above the ceiling, nothing moves at all —
    /// regardless of whether the account could have afforded it.
    function testFuzz_over_limit_never_moves(uint256 amount) public {
        amount = bound(amount, 1001, type(uint256).max);
        SmartAccount.IntentFields memory i = _intent(vm.toString(RECIPIENT), amount, 1);
        bytes memory sig = _sign(i);

        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));

        uint256 acctBefore = token.balanceOf(address(acct));

        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.AmountExceedsPerTx.selector, uint256(1000))
        );
        acct.executeFromAgent(i, sig);

        assertEq(token.balanceOf(address(acct)), acctBefore, "account untouched");
        assertEq(token.balanceOf(RECIPIENT), 0, "recipient untouched");
    }

    // ── v2.1: M-2 / L-5 — bound token must be a contract, and binding is observable ──

    event SettlementEnabled(bytes32 indexed sessionId, address indexed token);

    function test_enable_settlement_rejects_eoa_M2() public {
        bytes32 sid = 0xefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef;
        vm.startPrank(OWNER);
        acct.registerSession(
            sid, "agent-1", GOLDEN_ADDR, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr("0x00000000000000000000000000000000000000a0"), _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
        vm.expectRevert(SmartAccount.SettlementTokenNotContract.selector);
        acct.enableSettlement(sid, address(0xdead));
        vm.stopPrank();
    }

    function test_enable_settlement_emits_event_L5() public {
        vm.expectEmit(true, true, false, true, address(acct));
        emit SettlementEnabled(SESSION_ID, address(token));
        vm.prank(OWNER);
        acct.enableSettlement(SESSION_ID, address(token));
    }
}
