// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * SmartAccount 强制根身份绑定 + 根撤销级联测试（任务 19 / P1-2）
 *
 * 覆盖：
 *   - bindRootRegistry：owner 独占、合约地址校验、一次性不可更换；
 *   - 绑定后 legacy registerSession 拒绝（RootBindingRequired）；
 *   - registerRootBoundSession：未绑定/未知根/已撤销/已轮换/过期/未生效/地址不匹配均拒绝；
 *   - 成功绑定：sessionRootId / rootSessions / isSessionRootActive 可查；
 *   - executeFromAgent：根 active 时可执行；根撤销/轮换/过期后立即拒绝执行；
 *   - cascadeRootRevocation（含分页版）：只有根 inactive 时可调用、权限开放、幂等、
 *     物化 sessions[].revoked=true；
 *   - sessionMaxLoss 在根失效后归零；
 *   - 未绑定 registry 的 legacy 部署保持原行为（既有 108 测试外的显式回归）。
 */
import { Test } from "forge-std/Test.sol";
import { SmartAccount } from "../src/SmartAccount.sol";
import { RootIdentityRegistry } from "../src/RootIdentityRegistry.sol";

contract RootBoundSmartAccountTest is Test {
    address internal constant OWNER = address(0x0Aa);
    address internal constant EMERGENCY = address(0x0Bb);
    address internal constant ATTACKER = address(0xBEEF);

    uint256 internal constant FIXED_PRIVKEY =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    address internal constant GOLDEN_ADDR = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;
    address internal constant OTHER_ADDR = address(0x9999);

    bytes32 internal constant ROOT_ID = bytes32(uint256(0x1111));
    bytes32 internal constant ROOT_ID_2 = bytes32(uint256(0x2222));
    bytes32 internal constant RECORD_HASH = bytes32(uint256(0xaaaa));
    bytes32 internal constant RECORD_HASH_2 = bytes32(uint256(0xbbbb));
    bytes32 internal constant SOL_ADDR = bytes32(uint256(0x5151));

    bytes32 internal constant SESSION_ID = bytes32(uint256(0xabcd));
    bytes32 internal constant SESSION_ID_2 = bytes32(uint256(0xabce));
    bytes32 internal constant SESSION_ID_3 = bytes32(uint256(0xabcf));

    uint256 internal constant NOW_SEC = 1_700_000_000;
    uint256 internal constant ISSUED_MS = NOW_SEC * 1000;
    uint256 internal constant EXPIRES_MS = (NOW_SEC + 3600) * 1000;
    uint256 internal constant ROOT_ISSUED = NOW_SEC - 100;
    uint256 internal constant ROOT_EXPIRES = NOW_SEC + 10_000;

    RootIdentityRegistry internal reg;
    SmartAccount internal acct;

    function setUp() public {
        vm.warp(NOW_SEC);
        reg = new RootIdentityRegistry();
        acct = new SmartAccount(OWNER, EMERGENCY, 1_000_000);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    function _registerRoot(
        bytes32 rootId,
        address ethAddress,
        uint64 issuedAt,
        uint64 expiresAt
    ) internal {
        reg.registerRootIdentity(
            rootId,
            RECORD_HASH,
            ethAddress,
            SOL_ADDR,
            1,
            issuedAt,
            expiresAt
        );
    }

    function _registerDefaultRoot() internal {
        _registerRoot(ROOT_ID, GOLDEN_ADDR, uint64(ROOT_ISSUED), uint64(ROOT_EXPIRES));
    }

    function _bind() internal {
        vm.prank(OWNER);
        acct.bindRootRegistry(address(reg));
    }

    function _params(bytes32 sessionId, address agentEvmAddress)
        internal
        pure
        returns (SmartAccount.SessionRegistration memory p)
    {
        p = SmartAccount.SessionRegistration({
            sessionId: sessionId,
            agentId: "agent-1",
            agentEvmAddress: agentEvmAddress,
            issuedAt: ISSUED_MS,
            expiresAt: EXPIRES_MS,
            maxPerTx: 1000,
            maxDaily: 5000,
            allowedChains: _arr("ethereum"),
            allowedAssets: _arr("USDC"),
            allowedContracts: _arr("0x00000000000000000000000000000000000000c0"),
            allowedMethods: _arr("transfer"),
            allowedRecipients: _arr("0x00000000000000000000000000000000000000b0")
        });
    }

    function _arr(string memory v) internal pure returns (string[] memory out) {
        out = new string[](1);
        out[0] = v;
    }

    function _registerBound(bytes32 sessionId, bytes32 rootId) internal {
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(sessionId, GOLDEN_ADDR), rootId);
    }

    function _intentFor(bytes32 sid, uint256 amount, uint256 nonce)
        internal
        pure
        returns (SmartAccount.IntentFields memory i)
    {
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
            sessionIssuedAt: ISSUED_MS,
            sessionExpiresAt: EXPIRES_MS
        });
    }

    function _signIntent(SmartAccount a, SmartAccount.IntentFields memory intent)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = a.hashIntent(intent);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FIXED_PRIVKEY, digest);
        return abi.encodePacked(r, s, v);
    }

    // ── bindRootRegistry ─────────────────────────────────────────────────

    function test_bindRootRegistry_ownerOnly_validatesAndImmutable() public {
        vm.expectRevert(abi.encodeWithSelector(SmartAccount.NotOwner.selector, ATTACKER));
        vm.prank(ATTACKER);
        acct.bindRootRegistry(address(reg));

        vm.expectRevert(SmartAccount.RootRegistryInvalid.selector);
        vm.prank(OWNER);
        acct.bindRootRegistry(address(0));

        vm.expectRevert(SmartAccount.RootRegistryInvalid.selector);
        vm.prank(OWNER);
        acct.bindRootRegistry(address(0x1234)); // EOA, no code

        vm.expectEmit(true, true, true, true);
        emit SmartAccount.RootRegistryBound(address(reg), OWNER);
        vm.prank(OWNER);
        acct.bindRootRegistry(address(reg));
        assertEq(address(acct.rootRegistry()), address(reg));

        // 一经绑定不可更换（即使 owner 想换成恶意 registry 也被拒绝）
        vm.expectRevert(SmartAccount.RootRegistryAlreadyBound.selector);
        vm.prank(OWNER);
        acct.bindRootRegistry(address(reg));
    }

    // ── Legacy disabled once bound ───────────────────────────────────────

    function test_legacyRegisterSessionBlockedWhenBound() public {
        _bind();
        vm.expectRevert(SmartAccount.RootBindingRequired.selector);
        vm.prank(OWNER);
        acct.registerSession(
            SESSION_ID,
            "agent-1",
            GOLDEN_ADDR,
            ISSUED_MS,
            EXPIRES_MS,
            1000,
            5000,
            _arr("ethereum"),
            _arr("USDC"),
            _arr("0x00000000000000000000000000000000000000c0"),
            _arr("transfer"),
            _arr("0x00000000000000000000000000000000000000b0")
        );
    }

    function test_legacyModeWithoutRegistryStillWorks() public {
        assertEq(address(acct.rootRegistry()), address(0));
        vm.prank(OWNER);
        acct.registerSession(
            SESSION_ID,
            "agent-1",
            GOLDEN_ADDR,
            ISSUED_MS,
            EXPIRES_MS,
            1000,
            5000,
            _arr("ethereum"),
            _arr("USDC"),
            _arr("0x00000000000000000000000000000000000000c0"),
            _arr("transfer"),
            _arr("0x00000000000000000000000000000000000000b0")
        );
        SmartAccount.IntentFields memory i = _intentFor(SESSION_ID, 100, 1);
        acct.executeFromAgent(i, _signIntent(acct, i));
        assertEq(acct.sessionLastNonce(SESSION_ID), 1);
        // 未绑定根账户的 legacy session 不算 root-active
        assertFalse(acct.isSessionRootActive(SESSION_ID));
    }

    // ── registerRootBoundSession validation ─────────────────────────────

    function test_registerRootBoundSession_requiresBoundRegistry() public {
        _registerDefaultRoot();
        vm.expectRevert(SmartAccount.RootRegistryNotBound.selector);
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID);
    }

    function test_registerRootBoundSession_rejectsInvalidRoots() public {
        _bind();

        // 零 rootId
        vm.expectRevert(SmartAccount.InvalidRootId.selector);
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), bytes32(0));

        // 未注册根
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootNotActiveForBinding.selector, ROOT_ID)
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID);

        // 地址不匹配：根声明的是 OTHER_ADDR，会话尝试绑定 GOLDEN_ADDR
        _registerRoot(ROOT_ID, OTHER_ADDR, uint64(ROOT_ISSUED), uint64(ROOT_EXPIRES));
        vm.expectRevert(
            abi.encodeWithSelector(
                SmartAccount.RootAddressMismatch.selector,
                ROOT_ID,
                OTHER_ADDR,
                GOLDEN_ADDR
            )
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID);

        // 未生效（issuedAt 在未来）
        _registerRoot(
            ROOT_ID_2,
            GOLDEN_ADDR,
            uint64(NOW_SEC + 100),
            uint64(NOW_SEC + 200)
        );
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootNotActiveForBinding.selector, ROOT_ID_2)
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID_2);
    }

    function test_registerRootBoundSession_rejectsRevokedOrExpiredRoot() public {
        _bind();
        _registerRoot(ROOT_ID, GOLDEN_ADDR, uint64(ROOT_ISSUED), uint64(ROOT_EXPIRES));
        reg.revokeRootIdentity(ROOT_ID);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootNotActiveForBinding.selector, ROOT_ID)
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID);

        _registerRoot(
            ROOT_ID_2,
            GOLDEN_ADDR,
            uint64(NOW_SEC - 10),
            uint64(NOW_SEC - 1)
        );
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootNotActiveForBinding.selector, ROOT_ID_2)
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID_2);
    }

    // ── Successful binding + execution ──────────────────────────────────

    function test_registerRootBoundSession_success_and_views() public {
        _bind();
        _registerDefaultRoot();

        vm.expectEmit(true, true, true, true);
        emit SmartAccount.SessionRootBound(SESSION_ID, ROOT_ID, GOLDEN_ADDR);
        _registerBound(SESSION_ID, ROOT_ID);

        (bytes32 id, string memory agentId, address agentEvmAddress, , , uint256 maxPerTx, uint256 maxDaily, bool revoked) =
            acct.sessions(SESSION_ID);
        assertEq(id, SESSION_ID);
        assertEq(agentId, "agent-1");
        assertEq(agentEvmAddress, GOLDEN_ADDR);
        assertEq(maxPerTx, 1000);
        assertEq(maxDaily, 5000);
        assertFalse(revoked);
        assertEq(acct.sessionRootId(SESSION_ID), ROOT_ID);
        bytes32[] memory ids = acct.rootSessions(ROOT_ID);
        assertEq(ids.length, 1);
        assertEq(ids[0], SESSION_ID);
        assertTrue(acct.isSessionRootActive(SESSION_ID));
        assertGt(acct.sessionMaxLoss(SESSION_ID), 0);

        // 重复 sessionId 拒绝
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.SessionExists.selector, SESSION_ID)
        );
        vm.prank(OWNER);
        acct.registerRootBoundSession(_params(SESSION_ID, GOLDEN_ADDR), ROOT_ID);
    }

    function test_execute_succeedsWhileRootActive() public {
        _bind();
        _registerDefaultRoot();
        _registerBound(SESSION_ID, ROOT_ID);

        SmartAccount.IntentFields memory i = _intentFor(SESSION_ID, 100, 1);
        vm.expectEmit(true, true, true, true);
        emit SmartAccount.Executed(SESSION_ID, keccak256(abi.encodePacked(SESSION_ID, uint256(1))), 100);
        acct.executeFromAgent(i, _signIntent(acct, i));
        assertEq(acct.sessionLastNonce(SESSION_ID), 1);
        assertTrue(acct.isSessionRootActive(SESSION_ID));
    }

    // ── Runtime cascade: revoked / rotated / expired ────────────────────

    function test_execute_revertsImmediatelyWhenRootRevoked() public {
        _bind();
        _registerDefaultRoot();
        _registerBound(SESSION_ID, ROOT_ID);

        SmartAccount.IntentFields memory first = _intentFor(SESSION_ID, 100, 1);
        acct.executeFromAgent(first, _signIntent(acct, first));

        reg.revokeRootIdentity(ROOT_ID);
        assertFalse(acct.isSessionRootActive(SESSION_ID));
        assertEq(acct.sessionMaxLoss(SESSION_ID), 0);

        SmartAccount.IntentFields memory second = _intentFor(SESSION_ID, 50, 2);
        bytes memory secondSig = _signIntent(acct, second);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootBindingInactive.selector, ROOT_ID)
        );
        acct.executeFromAgent(second, secondSig);
    }

    function test_execute_revertsWhenRootExpires() public {
        _bind();
        _registerRoot(ROOT_ID, GOLDEN_ADDR, uint64(NOW_SEC - 10), uint64(NOW_SEC + 100));
        _registerBound(SESSION_ID, ROOT_ID);

        SmartAccount.IntentFields memory i = _intentFor(SESSION_ID, 100, 1);
        bytes memory sig = _signIntent(acct, i);
        assertTrue(acct.isSessionRootActive(SESSION_ID));

        vm.warp(NOW_SEC + 101);
        // session 仍有效（ms expires 未来），但根已过期 → 拒绝执行
        assertFalse(acct.isSessionRootActive(SESSION_ID));
        assertEq(acct.sessionMaxLoss(SESSION_ID), 0);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootBindingInactive.selector, ROOT_ID)
        );
        acct.executeFromAgent(i, sig);
    }

    // ── cascadeRootRevocation ───────────────────────────────────────────

    function test_cascadeRootRevocation_requiresInactive_and_isPermissionlessIdempotent() public {
        _bind();
        _registerDefaultRoot();
        _registerBound(SESSION_ID, ROOT_ID);

        // 根仍 active → 拒绝级联
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootStillActive.selector, ROOT_ID)
        );
        vm.prank(ATTACKER);
        acct.cascadeRootRevocation(ROOT_ID);

        reg.revokeRootIdentity(ROOT_ID);

        vm.expectEmit(true, true, true, true);
        emit SmartAccount.SessionRevoked(SESSION_ID);
        vm.expectEmit(true, true, true, true);
        emit SmartAccount.RootRevocationCascaded(ROOT_ID, 1, 0);
        vm.prank(ATTACKER); // 任何人可物化级联，但不能提前（上面已被 RootStillActive 拦住）
        uint256 count = acct.cascadeRootRevocation(ROOT_ID);
        assertEq(count, 1);

        (, , , , , , , bool revoked) = acct.sessions(SESSION_ID);
        assertTrue(revoked);

        // 幂等：再次调用不再重复标记/计数
        uint256 again = acct.cascadeRootRevocation(ROOT_ID);
        assertEq(again, 0);

        SmartAccount.IntentFields memory i = _intentFor(SESSION_ID, 50, 2);
        bytes memory sig = _signIntent(acct, i);
        vm.expectRevert(SmartAccount.SessionRevokedError.selector);
        acct.executeFromAgent(i, sig);
    }

    function test_cascadeRootRevocationPaged_coversAllSessions() public {
        _bind();
        _registerDefaultRoot();
        _registerBound(SESSION_ID, ROOT_ID);
        _registerBound(SESSION_ID_2, ROOT_ID);
        _registerBound(SESSION_ID_3, ROOT_ID);
        assertEq(acct.rootSessions(ROOT_ID).length, 3);

        reg.revokeRootIdentity(ROOT_ID);

        vm.expectRevert(SmartAccount.InvalidCascadeLimit.selector);
        acct.cascadeRootRevocationPaged(ROOT_ID, 0, 0);

        (uint256 next1, uint256 c1) = acct.cascadeRootRevocationPaged(ROOT_ID, 0, 2);
        assertEq(next1, 2);
        assertEq(c1, 2);
        (uint256 next2, uint256 c2) = acct.cascadeRootRevocationPaged(ROOT_ID, next1, 2);
        assertEq(next2, 0);
        assertEq(c2, 1);

        (, , , , , , , bool r1) = acct.sessions(SESSION_ID);
        (, , , , , , , bool r2) = acct.sessions(SESSION_ID_2);
        (, , , , , , , bool r3) = acct.sessions(SESSION_ID_3);
        assertTrue(r1 && r2 && r3);

        // 越界 offset 幂等空操作
        (uint256 next3, uint256 c3) = acct.cascadeRootRevocationPaged(ROOT_ID, 99, 1);
        assertEq(next3, 0);
        assertEq(c3, 0);
    }

    function test_cascadeRootRevocation_requiresBoundRegistry() public {
        // 未绑定 registry 的 legacy 账户不能调用级联
        vm.expectRevert(SmartAccount.RootRegistryNotBound.selector);
        acct.cascadeRootRevocation(ROOT_ID);
    }

    // ── Rotation ─────────────────────────────────────────────────────────

    function test_rotateRoot_invalidatesOldSessionsAndNewRootWorks() public {
        _bind();
        _registerDefaultRoot();
        _registerBound(SESSION_ID, ROOT_ID);

        reg.rotateRootIdentity(
            ROOT_ID,
            ROOT_ID_2,
            RECORD_HASH_2,
            GOLDEN_ADDR,
            SOL_ADDR,
            1,
            uint64(NOW_SEC),
            uint64(ROOT_EXPIRES + 1000)
        );
        assertFalse(reg.isRootActive(ROOT_ID));
        assertTrue(reg.isRootActive(ROOT_ID_2));

        // 旧根会话立即拒绝执行
        SmartAccount.IntentFields memory oldIntent = _intentFor(SESSION_ID, 100, 1);
        bytes memory oldSig = _signIntent(acct, oldIntent);
        vm.expectRevert(
            abi.encodeWithSelector(SmartAccount.RootBindingInactive.selector, ROOT_ID)
        );
        acct.executeFromAgent(oldIntent, oldSig);

        // 级联物化旧根会话 revoked；新根可注册新会话并执行
        uint256 cascaded = acct.cascadeRootRevocation(ROOT_ID);
        assertEq(cascaded, 1);

        _registerBound(SESSION_ID_2, ROOT_ID_2);
        assertTrue(acct.isSessionRootActive(SESSION_ID_2));
        SmartAccount.IntentFields memory newIntent = _intentFor(SESSION_ID_2, 100, 1);
        acct.executeFromAgent(newIntent, _signIntent(acct, newIntent));
        assertEq(acct.sessionLastNonce(SESSION_ID_2), 1);
    }
}
