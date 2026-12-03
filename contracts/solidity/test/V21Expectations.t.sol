// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title v2.1 target behaviour — L-3 / M-2 / M-4 / rotation / DenyList
 * @notice Regression suite for the second hardening round. Kept separate from
 *         V2Expectations.t.sol so each audit item maps to a named test.
 */
import { Test } from "forge-std/Test.sol";
import { Vm } from "forge-std/Vm.sol";
import { SmartAccount } from "../src/SmartAccount.sol";
import { DenyList } from "../src/DenyList.sol";
import { MockERC20 } from "./mocks/MockERC20.sol";

contract FeeERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 bal = balanceOf[msg.sender];
        require(bal >= amount, "FeeERC20: insufficient balance");
        uint256 fee = amount / 100;
        balanceOf[msg.sender] = bal - amount;
        balanceOf[to] += amount - fee;
        balanceOf[address(0xdead)] += fee;
        return true;
    }
}

/// A token whose transfer works but whose balanceOf always reverts: the
/// Settled.received value must fall back to the signed amount, measured=false.
contract RevertingBalanceERC20 {
    mapping(address => uint256) internal _balances;

    function mint(address to, uint256 amount) external {
        _balances[to] += amount;
    }

    function balanceOf(address) external pure returns (uint256) {
        revert("no balanceOf");
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(_balances[msg.sender] >= amount, "RevertingBalanceERC20: insufficient balance");
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        return true;
    }
}

contract DenyHarness {
    function normalize(string calldata value, string calldata field)
        external
        pure
        returns (bytes memory)
    {
        return DenyList.normalize(value, field);
    }
}

contract V21ExpectationsTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);
    address internal constant RECIPIENT = address(0xB0);
    address internal constant CONTRACT = address(0xC0);

    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant AGENT = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    bytes32 internal constant SID =
        0x0101010101010101010101010101010101010101010101010101010101010101;
    bytes32 internal constant SID2 =
        0x0202020202020202020202020202020202020202020202020202020202020202;
    bytes32 internal constant SID_FEE =
        0x0303030303030303030303030303030303030303030303030303030303030303;
    bytes32 internal constant SID_REV =
        0x0404040404040404040404040404040404040404040404040404040404040404;

    uint256 internal constant ISSUED_AT = 1700000000000;
    uint256 internal constant EXPIRES_AT = 1700003600000;

    SmartAccount internal acct;
    MockERC20 internal token;
    FeeERC20 internal feeToken;
    RevertingBalanceERC20 internal revToken;
    DenyHarness internal deny;

    event SessionPolicy(bytes32 indexed sessionId, uint256 maxPerTx, uint256 maxDaily);

    bytes32 internal constant VALIDATED_SIG =
        keccak256("Validated(bytes32,bytes32,uint256)");
    bytes32 internal constant SETTLED_SIG =
        keccak256("Settled(bytes32,bytes32,address,address,uint256,uint256,bool)");
    bytes32 internal constant WHITELIST_SIG =
        keccak256("SessionWhitelist(bytes32,string[],string[],address[],string[],address[])");

    function setUp() public {
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
        deny = new DenyHarness();
        token = new MockERC20();
        feeToken = new FeeERC20();
        revToken = new RevertingBalanceERC20();

        _register(SID, CONTRACT, "USDC");
        _register(SID2, address(token), "USDC");
        _register(SID_FEE, address(feeToken), "FEE");
        _register(SID_REV, address(revToken), "REV");

        token.mint(address(acct), 10_000);
        feeToken.mint(address(acct), 10_000);
        revToken.mint(address(acct), 10_000);

        vm.startPrank(OWNER);
        acct.enableSettlement(SID2, address(token));
        acct.enableSettlement(SID_FEE, address(feeToken));
        acct.enableSettlement(SID_REV, address(revToken));
        vm.stopPrank();
    }

    // ── helpers ───────────────────────────────────────────────────────────

    function _register(bytes32 sid, address contractAddr, string memory asset) internal {
        vm.prank(OWNER);
        acct.registerSession(
            sid,
            "agent-1",
            AGENT,
            ISSUED_AT,
            EXPIRES_AT,
            5000,
            10000,
            _arr("ethereum"),
            _arr(asset),
            _arr(vm.toString(contractAddr)),
            _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
    }

    function _arr(string memory v) internal pure returns (string[] memory a) {
        a = new string[](1);
        a[0] = v;
    }

    function _intent(bytes32 sid, string memory contractAddr, string memory recipient, uint256 amount, uint256 nonce)
        internal
        pure
        returns (SmartAccount.IntentFields memory)
    {
        return SmartAccount.IntentFields({
            sessionId: sid,
            action: "transfer",
            chain: "ethereum",
            asset: sid == SID_FEE ? "FEE" : sid == SID_REV ? "REV" : "USDC",
            amount: amount,
            recipient: recipient,
            contractAddr: contractAddr,
            method: "transfer",
            nonce: nonce,
            agentId: "agent-1",
            sessionIssuedAt: ISSUED_AT,
            sessionExpiresAt: EXPIRES_AT
        });
    }

    function _sign(SmartAccount.IntentFields memory i) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, acct.hashIntent(i));
        return abi.encodePacked(r, s, v);
    }

    function _has(Vm.Log[] memory logs, bytes32 topic0) internal pure returns (bool) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == topic0) return true;
        }
        return false;
    }

    function _get(Vm.Log[] memory logs, bytes32 topic0) internal pure returns (Vm.Log memory) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == topic0) return logs[i];
        }
        revert("log not found");
    }

    // ── L-3: address-typed whitelist ──────────────────────────────────────

    function test_register_rejects_malformed_contract_L3() public {
        bytes32 sid = 0x1111111111111111111111111111111111111111111111111111111111111111;
        vm.prank(OWNER);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.InvalidWhitelistAddress.selector, "0xzz")
        );
        acct.registerSession(
            sid, "agent-1", AGENT, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr("0xzz"), _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
    }

    function test_register_rejects_malformed_recipient_L3() public {
        bytes32 sid = 0x2222222222222222222222222222222222222222222222222222222222222222;
        vm.prank(OWNER);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.InvalidWhitelistAddress.selector, "0xrecipient")
        );
        acct.registerSession(
            sid, "agent-1", AGENT, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr(vm.toString(CONTRACT)), _arr("transfer"),
            _arr("0xrecipient")
        );
    }

    function test_session_whitelist_view_returns_parsed_addresses_L3() public view {
        (bytes32[] memory chains, bytes32[] memory assets, address[] memory contracts, bytes32[] memory methods, address[] memory recipients) =
            acct.sessionWhitelist(SID);
        assertEq(chains.length, 1);
        assertEq(chains[0], keccak256(bytes("ethereum")));
        assertEq(assets[0], keccak256(bytes("USDC")));
        assertEq(contracts[0], CONTRACT);
        assertEq(methods[0], keccak256(bytes("transfer")));
        assertEq(recipients[0], RECIPIENT);
    }

    function test_registration_emits_policy_and_whitelist_L5() public {
        bytes32 sid = 0x3333333333333333333333333333333333333333333333333333333333333333;
        vm.recordLogs();
        vm.expectEmit(true, false, false, true, address(acct));
        emit SessionPolicy(sid, 1000, 5000);
        vm.prank(OWNER);
        acct.registerSession(
            sid, "agent-1", AGENT, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), _arr("USDC"), _arr(vm.toString(CONTRACT)), _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
        assertTrue(_has(vm.getRecordedLogs(), WHITELIST_SIG), "SessionWhitelist event");
    }

    function test_malformed_intent_contract_rejected_L3() public {
        SmartAccount.IntentFields memory i =
            _intent(SID, "0xzz", vm.toString(RECIPIENT), 100, 1);
        bytes memory sig = _sign(i);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.InvalidAddress.selector, "contract")
        );
        acct.executeFromAgent(i, sig);
    }

    function test_enable_settlement_requires_single_asset_L3() public {
        bytes32 sid = 0x4444444444444444444444444444444444444444444444444444444444444444;
        string[] memory twoAssets = new string[](2);
        twoAssets[0] = "USDC";
        twoAssets[1] = "USDT";
        vm.prank(OWNER);
        acct.registerSession(
            sid, "agent-1", AGENT, ISSUED_AT, EXPIRES_AT, 1000, 5000,
            _arr("ethereum"), twoAssets, _arr(vm.toString(address(token))), _arr("transfer"),
            _arr(vm.toString(RECIPIENT))
        );
        vm.prank(OWNER);
        vm.expectRevert(SmartAccount.AssetSetNotSingular.selector);
        acct.enableSettlement(sid, address(token));
    }

    function test_enable_settlement_is_one_shot_L3() public {
        vm.prank(OWNER);
        vm.expectRevert(SmartAccount.SettlementAlreadyBound.selector);
        acct.enableSettlement(SID2, address(token));
    }

    // ── M-2: Validated vs Settled ─────────────────────────────────────────

    function test_validate_only_emits_validated_not_settled_M2() public {
        SmartAccount.IntentFields memory i =
            _intent(SID, vm.toString(CONTRACT), vm.toString(RECIPIENT), 100, 1);
        vm.recordLogs();
        acct.executeFromAgent(i, _sign(i));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(_has(logs, VALIDATED_SIG), "Validated emitted");
        assertFalse(_has(logs, SETTLED_SIG), "no Settled for validate-only");
    }

    function test_settled_reports_received_measured_M2() public {
        SmartAccount.IntentFields memory i =
            _intent(SID2, vm.toString(address(token)), vm.toString(RECIPIENT), 1000, 1);
        vm.recordLogs();
        acct.executeFromAgent(i, _sign(i));
        Vm.Log memory l = _get(vm.getRecordedLogs(), SETTLED_SIG);
        (address tok, uint256 amt, uint256 received, bool measured) =
            abi.decode(l.data, (address, uint256, uint256, bool));
        assertEq(tok, address(token));
        assertEq(amt, 1000);
        assertEq(received, 1000);
        assertTrue(measured);
    }

    function test_settled_reports_fee_on_transfer_M2() public {
        SmartAccount.IntentFields memory i =
            _intent(SID_FEE, vm.toString(address(feeToken)), vm.toString(RECIPIENT), 1000, 1);
        vm.recordLogs();
        acct.executeFromAgent(i, _sign(i));
        Vm.Log memory l = _get(vm.getRecordedLogs(), SETTLED_SIG);
        (, , uint256 received, bool measured) =
            abi.decode(l.data, (address, uint256, uint256, bool));
        assertEq(received, 990, "1% fee measured");
        assertTrue(measured);
    }

    function test_settled_measured_false_when_balanceof_unreadable_M2() public {
        SmartAccount.IntentFields memory i =
            _intent(SID_REV, vm.toString(address(revToken)), vm.toString(RECIPIENT), 1000, 1);
        vm.recordLogs();
        acct.executeFromAgent(i, _sign(i));
        Vm.Log memory l = _get(vm.getRecordedLogs(), SETTLED_SIG);
        (, , uint256 received, bool measured) =
            abi.decode(l.data, (address, uint256, uint256, bool));
        assertEq(received, 1000, "falls back to the signed amount");
        assertFalse(measured, "unverified");
    }

    // ── L-4: DenyList rejects non-ASCII / empty ───────────────────────────

    function test_denylist_rejects_non_ascii_L4() public {
        vm.expectRevert(
            abi.encodeWithSelector(DenyList.NonAsciiAction.selector, "action")
        );
        deny.normalize(unicode"approve\u00a0", "action");
    }

    function test_denylist_rejects_empty_L4() public {
        vm.expectRevert(abi.encodeWithSelector(DenyList.EmptyAction.selector, "method"));
        deny.normalize("", "method");
    }

    function test_denylist_rejects_separator_only_L4() public {
        vm.expectRevert(abi.encodeWithSelector(DenyList.EmptyAction.selector, "method"));
        deny.normalize("_- ", "method");
    }

    function test_execute_rejects_empty_action_L4() public {
        SmartAccount.IntentFields memory i =
            _intent(SID, vm.toString(CONTRACT), vm.toString(RECIPIENT), 100, 1);
        i.action = "";
        bytes memory sig = _sign(i);
        vm.expectRevert(abi.encodeWithSelector(DenyList.EmptyAction.selector, "action"));
        acct.executeFromAgent(i, sig);
    }

    // ── M-4: brake cooldown ───────────────────────────────────────────────

    function test_resume_requires_cooldown_M4() public {
        vm.prank(EMERGENCY);
        acct.pause();
        uint256 readyAt = uint256(acct.pausedAt()) + 1 hours;
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.CooldownActive.selector, readyAt));
        acct.resume();
        vm.warp(readyAt - 1);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.CooldownActive.selector, readyAt));
        acct.resume();
        vm.warp(readyAt);
        vm.prank(OWNER);
        acct.resume();
        assertFalse(acct.paused());
    }

    function test_unfreeze_requires_cooldown_M4() public {
        vm.prank(EMERGENCY);
        acct.freeze();
        uint256 readyAt = uint256(acct.frozenAt()) + 1 hours;
        vm.warp(readyAt - 1);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.CooldownActive.selector, readyAt));
        acct.unfreeze();
        vm.warp(readyAt);
        vm.prank(OWNER);
        acct.unfreeze();
        assertFalse(acct.frozen());
    }

    function test_freeze_timestamp_is_set_once_M4() public {
        vm.prank(EMERGENCY);
        acct.freeze();
        uint64 first = acct.frozenAt();
        vm.warp(block.timestamp + 30 minutes);
        vm.prank(EMERGENCY);
        acct.freeze();
        assertEq(acct.frozenAt(), first, "re-freeze must not extend the cooldown");
        vm.warp(uint256(first) + 1 hours);
        vm.prank(OWNER);
        acct.unfreeze();
    }

    function test_pause_is_emergency_only_M4() public {
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotEmergency.selector, OWNER));
        acct.pause();
    }

    // ── Key rotation ──────────────────────────────────────────────────────

    function test_owner_rotation_is_two_step_with_24h_delay() public {
        address newOwner = address(0xACE);
        vm.prank(OWNER);
        acct.transferOwnership(newOwner);
        uint256 readyAt = uint256(acct.ownerChangeAt());
        vm.prank(newOwner);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.CooldownActive.selector, readyAt));
        acct.acceptOwnership();
        vm.warp(readyAt);
        vm.prank(newOwner);
        acct.acceptOwnership();
        assertEq(acct.owner(), newOwner);
        assertEq(acct.pendingOwner(), address(0));
    }

    function test_emergency_can_cancel_ownership_transfer() public {
        vm.prank(OWNER);
        acct.transferOwnership(address(0xACE));
        vm.prank(EMERGENCY);
        acct.cancelOwnershipTransfer();
        assertEq(acct.pendingOwner(), address(0));
        assertEq(acct.ownerChangeAt(), 0);
    }

    function test_emergency_rotation_is_two_step_with_1h_delay() public {
        address newKey = address(0xE9);
        vm.prank(OWNER);
        acct.changeEmergencyKey(newKey);
        uint256 readyAt = uint256(acct.emergencyChangeAt());
        vm.prank(newKey);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.CooldownActive.selector, readyAt));
        acct.acceptEmergencyKey();
        vm.warp(readyAt);
        vm.prank(newKey);
        acct.acceptEmergencyKey();
        assertEq(acct.emergencyKey(), newKey);
        assertEq(acct.pendingEmergencyKey(), address(0));
    }

    function test_rotation_rejects_zero_address() public {
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotOwner.selector, address(0)));
        acct.transferOwnership(address(0));
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotEmergency.selector, address(0)));
        acct.changeEmergencyKey(address(0));
    }

    // ── revokeSession role parity ─────────────────────────────────────────

    function test_emergency_may_revoke_session() public {
        vm.prank(EMERGENCY);
        acct.revokeSession(SID);
        (, , , , , , , bool revoked) = acct.sessions(SID);
        assertTrue(revoked);
    }

    function test_stranger_cannot_revoke_session() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotAuthorized.selector, address(0xBAD)));
        acct.revokeSession(SID);
    }
}
