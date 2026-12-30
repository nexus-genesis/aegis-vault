// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * RootIdentityRegistry — P1-2 方案 B 链上根身份记录测试
 * 覆盖：权限、参数校验、注册/读取、重复拒绝、轮换、撤销、过期/未生效状态、事件。
 */
import { Test } from "forge-std/Test.sol";
import { RootIdentityRegistry } from "../src/RootIdentityRegistry.sol";

contract RootIdentityRegistryTest is Test {
    address internal constant ATTACKER = address(0xBEEF);
    address internal constant ETH_OLD = address(0x1111111111111111111111111111111111111111);
    address internal constant ETH_NEW = address(0x2222222222222222222222222222222222222222);
    bytes32 internal constant ROOT_OLD = bytes32(uint256(0x1111));
    bytes32 internal constant ROOT_NEW = bytes32(uint256(0x2222));
    bytes32 internal constant RECORD_HASH_OLD = bytes32(uint256(0xaaaa));
    bytes32 internal constant RECORD_HASH_NEW = bytes32(uint256(0xbbbb));
    bytes32 internal constant SOL_ADDR = bytes32(uint256(0x5151));

    RootIdentityRegistry internal reg;

    function setUp() public {
        vm.warp(1_700_000_000);
        reg = new RootIdentityRegistry();
    }

    function _registerOld() internal {
        reg.registerRootIdentity(
            ROOT_OLD, RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 1,
            uint64(1_699_999_000), uint64(1_700_100_000)
        );
    }

    function test_registryKeyIsDeployer() public view {
        assertEq(reg.registryKey(), address(this));
        assertEq(reg.count(), 0);
    }

    function test_nonRegistryKeyCannotRegisterRotateRevoke() public {
        vm.startPrank(ATTACKER);
        vm.expectRevert(RootIdentityRegistry.NotRegistryKey.selector);
        reg.registerRootIdentity(ROOT_OLD, RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.NotRegistryKey.selector);
        reg.rotateRootIdentity(ROOT_OLD, ROOT_NEW, RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.NotRegistryKey.selector);
        reg.revokeRootIdentity(ROOT_OLD);
        vm.stopPrank();
    }

    function test_registerAndGetRoot() public {
        _registerOld();
        assertEq(reg.count(), 1);
        assertTrue(reg.isRootActive(ROOT_OLD));
        RootIdentityRegistry.RootRecord memory r = reg.getRoot(ROOT_OLD);
        assertTrue(r.exists);
        assertEq(r.rootId, ROOT_OLD);
        assertEq(r.recordHash, RECORD_HASH_OLD);
        assertEq(r.ethAddress, ETH_OLD);
        assertEq(r.solAddress, SOL_ADDR);
        assertEq(r.derivationVersion, 1);
        assertEq(r.issuedAt, uint64(1_699_999_000));
        assertEq(r.expiresAt, uint64(1_700_100_000));
        assertEq(r.supersedes, bytes32(0));
        assertEq(r.supersededBy, bytes32(0));
        assertEq(r.revokedAt, 0);
        assertEq(r.registrant, address(this));
    }

    function test_duplicateRootIdReverts() public {
        _registerOld();
        vm.expectRevert(RootIdentityRegistry.RootAlreadyExists.selector);
        _registerOld();
    }

    function test_invalidInputsRevert() public {
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.registerRootIdentity(bytes32(0), RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.registerRootIdentity(ROOT_OLD, bytes32(0), ETH_OLD, SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.registerRootIdentity(ROOT_OLD, RECORD_HASH_OLD, address(0), SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.registerRootIdentity(ROOT_OLD, RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 0, 1, 2);
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.registerRootIdentity(ROOT_OLD, RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 1, 10, 10);
    }

    function test_rotateMarksOldSupersededAndNewActive() public {
        _registerOld();
        vm.expectEmit(true, true, true, true);
        emit RootIdentityRegistry.RootRotated(ROOT_OLD, ROOT_NEW, RECORD_HASH_NEW);
        reg.rotateRootIdentity(
            ROOT_OLD, ROOT_NEW, RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 2,
            uint64(1_700_000_000), uint64(1_700_200_000)
        );
        assertEq(reg.count(), 2);
        RootIdentityRegistry.RootRecord memory oldR = reg.getRoot(ROOT_OLD);
        RootIdentityRegistry.RootRecord memory newR = reg.getRoot(ROOT_NEW);
        assertEq(oldR.supersededBy, ROOT_NEW);
        assertFalse(reg.isRootActive(ROOT_OLD));
        assertTrue(reg.isRootActive(ROOT_NEW));
        assertEq(newR.supersedes, ROOT_OLD);
        assertEq(newR.derivationVersion, 2);
        assertEq(newR.ethAddress, ETH_NEW);
    }

    function test_rotateRejectsInactiveMissingOrDuplicate() public {
        _registerOld();
        vm.expectRevert(RootIdentityRegistry.RootNotFound.selector);
        reg.rotateRootIdentity(ROOT_NEW, bytes32(uint256(0x3333)), RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, 1, 2);
        vm.expectRevert(RootIdentityRegistry.InvalidRootRecord.selector);
        reg.rotateRootIdentity(ROOT_OLD, ROOT_OLD, RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, 1, 2);

        reg.rotateRootIdentity(ROOT_OLD, ROOT_NEW, RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, uint64(1_700_000_000), uint64(1_700_100_000));
        // 旧根已轮换，不能再次轮换
        vm.expectRevert(RootIdentityRegistry.RootNotActive.selector);
        reg.rotateRootIdentity(ROOT_OLD, bytes32(uint256(0x3333)), RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, 1, 2);
        // 新根已存在
        vm.expectRevert(RootIdentityRegistry.RootAlreadyExists.selector);
        _registerOld();
    }

    function test_revokeRootIdentityAndRejectInactive() public {
        _registerOld();
        vm.warp(1_700_000_500);
        vm.expectEmit(true, true, true, true);
        emit RootIdentityRegistry.RootRevoked(ROOT_OLD, uint64(1_700_000_500));
        reg.revokeRootIdentity(ROOT_OLD);
        RootIdentityRegistry.RootRecord memory r = reg.getRoot(ROOT_OLD);
        assertEq(r.revokedAt, uint64(1_700_000_500));
        assertFalse(reg.isRootActive(ROOT_OLD));

        vm.expectRevert(RootIdentityRegistry.RootNotActive.selector);
        reg.revokeRootIdentity(ROOT_OLD);
        vm.expectRevert(RootIdentityRegistry.RootNotFound.selector);
        reg.revokeRootIdentity(ROOT_NEW);
    }

    function test_revokedRootCannotBeRotated() public {
        _registerOld();
        reg.revokeRootIdentity(ROOT_OLD);
        vm.expectRevert(RootIdentityRegistry.RootNotActive.selector);
        reg.rotateRootIdentity(ROOT_OLD, ROOT_NEW, RECORD_HASH_NEW, ETH_NEW, SOL_ADDR, 1, 1, 2);
    }

    function test_isRootActiveHonorsIssuedAtAndExpiresAt() public {
        // issuedAt 在未来：尚未生效
        reg.registerRootIdentity(
            ROOT_OLD, RECORD_HASH_OLD, ETH_OLD, SOL_ADDR, 1,
            uint64(1_700_000_100), uint64(1_700_000_200)
        );
        assertFalse(reg.isRootActive(ROOT_OLD));
        vm.warp(1_700_000_150);
        assertTrue(reg.isRootActive(ROOT_OLD));
        vm.warp(1_700_000_201);
        assertFalse(reg.isRootActive(ROOT_OLD));
    }

    function test_unknownRootIsInactive() public view {
        assertFalse(reg.isRootActive(ROOT_OLD));
        RootIdentityRegistry.RootRecord memory r = reg.getRoot(ROOT_OLD);
        assertFalse(r.exists);
    }
}
