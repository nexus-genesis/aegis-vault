// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Test } from "forge-std/Test.sol";
import { SmartAccount } from "../src/SmartAccount.sol";

/**
 * P1-3 Solidity 白名单 fail-closed 专项测试：
 *  - 空数组字符串维度（chain/asset/method）拒绝
 *  - 空数组地址维度（contract/recipient）拒绝
 *  - 字符串维度 "*" 显式开放
 *  - 地址维度 "*" 显式开放（哨兵 WILDCARD_ADDRESS）
 */
contract WhitelistFailClosedTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);
    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant AGENT_ADDR = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;

    uint256 internal constant ISSUED_AT = 1700000000000;
    uint256 internal constant EXPIRES_AT = 1700003600000;
    address internal constant CONTRACT_OK = address(0x00000000000000000000000000000000000000C0);
    address internal constant RECIPIENT_OK = address(0x00000000000000000000000000000000000000B0);

    SmartAccount internal acct;

    function setUp() public {
        vm.warp(1700000100);
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
    }

    function _one(string memory v) internal pure returns (string[] memory out) {
        out = new string[](1);
        out[0] = v;
    }

    function _none() internal pure returns (string[] memory out) {
        out = new string[](0);
    }

    function _register(
        bytes32 sid,
        string[] memory chains,
        string[] memory assets,
        string[] memory contracts,
        string[] memory methods,
        string[] memory recipients
    ) internal {
        vm.prank(OWNER);
        acct.registerSession(
            sid,
            "agent-1",
            AGENT_ADDR,
            ISSUED_AT,
            EXPIRES_AT,
            1000,
            5000,
            chains,
            assets,
            contracts,
            methods,
            recipients
        );
    }

    function _intent(bytes32 sid, string memory chain, string memory asset, string memory method)
        internal
        pure
        returns (SmartAccount.IntentFields memory)
    {
        return SmartAccount.IntentFields({
            sessionId: sid,
            action: "transfer",
            chain: chain,
            asset: asset,
            amount: 100,
            recipient: "0x00000000000000000000000000000000000000b0",
            contractAddr: "0x00000000000000000000000000000000000000c0",
            method: method,
            nonce: 1,
            agentId: "agent-1",
            sessionIssuedAt: ISSUED_AT,
            sessionExpiresAt: EXPIRES_AT
        });
    }

    function _sign(SmartAccount.IntentFields memory intent) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, acct.hashIntent(intent));
        return abi.encodePacked(r, s, v);
    }

    function test_empty_string_whitelist_denies_all_P1_3() public {
        bytes32 sid = keccak256("empty-chain");
        _register(
            sid,
            _none(),
            _one("USDC"),
            _one("0x00000000000000000000000000000000000000c0"),
            _one("transfer"),
            _one("0x00000000000000000000000000000000000000b0")
        );
        SmartAccount.IntentFields memory intent = _intent(sid, "ethereum", "USDC", "transfer");
        bytes memory sig = _sign(intent);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.WhitelistViolation.selector, "chain"));
        acct.executeFromAgent(intent, sig);
    }

    function test_empty_address_whitelist_denies_all_P1_3() public {
        bytes32 sid = keccak256("empty-recipient");
        _register(
            sid,
            _one("ethereum"),
            _one("USDC"),
            _one("0x00000000000000000000000000000000000000c0"),
            _one("transfer"),
            _none()
        );
        SmartAccount.IntentFields memory intent = _intent(sid, "ethereum", "USDC", "transfer");
        bytes memory sig = _sign(intent);
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.WhitelistViolation.selector, "recipient"));
        acct.executeFromAgent(intent, sig);
    }

    function test_wildcard_string_and_address_whitelists_open_P1_3() public {
        bytes32 sid = keccak256("wildcard");
        _register(sid, _one("*"), _one("*"), _one("*"), _one("*"), _one("*"));
        SmartAccount.IntentFields memory intent =
            _intent(sid, "any-chain", "ANY_ASSET", "transfer");
        bytes memory sig = _sign(intent);
        bytes32 txId = acct.executeFromAgent(intent, sig);
        assertTrue(txId != bytes32(0), "wildcard whitelist should allow execution");
    }
}
