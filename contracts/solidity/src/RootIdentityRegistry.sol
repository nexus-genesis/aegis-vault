// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title RootIdentityRegistry — 独立 PQC 根身份记录清单（P1-2 方案 B）
 *
 * 目的：为“PQC 根身份 → 链地址”提供可审计的链上注册、轮换、全局撤销记录，
 * 不修改 SmartAccount 的存储布局、ABI 或 secp256k1 验签逻辑（旧会话继续兼容）。
 *
 * 诚实信任边界（不得过度宣称）：
 *   - 合约是 registryKey 管理的权威清单，只校验记录字段一致性与状态机，
 *     不在链上验证 ML-DSA 签名（纯 Solidity ML-DSA 验签 gas 过高，暂不部署）；
 *     根签名由链下 SDK 校验后才允许提交。
 *   - recordHash 是链下规范化 RootIdentityRecord 的哈希承诺（含 PQC 公钥、
 *     scheme/derivationVersion、签发/过期时间、EVM/Solana 地址）；完整记录
 *     留在链下/IPFS/审计日志中。
 *   - 合约不证明 ethAddress 由 PQC 公钥确定派生（当前 ETH 派生依赖 PQC 私钥
 *     哈希）；它记录的是“持有 PQC 根私钥者签名的地址声明”，由链下签名验证。
 *   - 任务 19 起 SmartAccount 可通过 bindRootRegistry(registry) 绑定本注册表：
 *     绑定后 legacy registerSession 被禁用，仅 registerRootBoundSession 可注册，
 *     且要求根记录 active 且 record.ethAddress == session.agentEvmAddress；
 *     executeFromAgent 每次实时校验根 active（撤销/轮换/过期即时失效），
 *     cascadeRootRevocation 可权限开放地物化撤销该根下全部会话。
 *     未调用 bindRootRegistry 的旧部署仍为 legacy/unbound，需迁移重部署。
 */
contract RootIdentityRegistry {
    struct RootRecord {
        bytes32 rootId;
        bytes32 recordHash;
        address ethAddress;
        bytes32 solAddress;
        uint32 derivationVersion;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes32 supersedes;
        bytes32 supersededBy;
        uint64 revokedAt;
        address registrant;
        bool exists;
    }

    /// @notice 唯一允许写入注册表的地址（部署者/受控 registry authority）
    address public immutable registryKey;

    mapping(bytes32 => RootRecord) private _records;
    uint256 public count;

    event RootRegistered(
        bytes32 indexed rootId,
        bytes32 recordHash,
        address ethAddress,
        bytes32 solAddress,
        uint32 derivationVersion,
        uint64 issuedAt,
        uint64 expiresAt,
        bytes32 supersedes
    );
    event RootRotated(bytes32 indexed oldRootId, bytes32 indexed newRootId, bytes32 recordHash);
    event RootRevoked(bytes32 indexed rootId, uint64 revokedAt);

    error NotRegistryKey();
    error InvalidRootRecord();
    error RootAlreadyExists();
    error RootNotFound();
    error RootNotActive();

    constructor() {
        registryKey = msg.sender;
    }

    function _validateInputs(
        bytes32 rootId,
        bytes32 recordHash,
        address ethAddress,
        uint32 derivationVersion,
        uint64 issuedAt,
        uint64 expiresAt
    ) internal pure {
        if (
            rootId == bytes32(0) ||
            recordHash == bytes32(0) ||
            ethAddress == address(0) ||
            derivationVersion == 0 ||
            issuedAt == 0 ||
            expiresAt <= issuedAt
        ) revert InvalidRootRecord();
    }

    /**
     * @notice 注册一条新的根身份记录（不允许覆盖已有 rootId，不允许自带 supersedes，
     *         轮换必须走 rotateRootIdentity 以原子更新旧记录状态）。
     */
    function registerRootIdentity(
        bytes32 rootId,
        bytes32 recordHash,
        address ethAddress,
        bytes32 solAddress,
        uint32 derivationVersion,
        uint64 issuedAt,
        uint64 expiresAt
    ) external {
        if (msg.sender != registryKey) revert NotRegistryKey();
        _validateInputs(rootId, recordHash, ethAddress, derivationVersion, issuedAt, expiresAt);
        if (_records[rootId].exists) revert RootAlreadyExists();
        _records[rootId] = RootRecord({
            rootId: rootId,
            recordHash: recordHash,
            ethAddress: ethAddress,
            solAddress: solAddress,
            derivationVersion: derivationVersion,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            supersedes: bytes32(0),
            supersededBy: bytes32(0),
            revokedAt: 0,
            registrant: msg.sender,
            exists: true
        });
        unchecked { count += 1; }
        emit RootRegistered(
            rootId, recordHash, ethAddress, solAddress,
            derivationVersion, issuedAt, expiresAt, bytes32(0)
        );
    }

    /**
     * @notice 轮换根身份：要求旧 rootId 存在且未撤销/未轮换，新 rootId 唯一；
     *         原子把旧记录标记为 supersededBy=new，并写入新记录 supersedes=old。
     */
    function rotateRootIdentity(
        bytes32 oldRootId,
        bytes32 newRootId,
        bytes32 recordHash,
        address ethAddress,
        bytes32 solAddress,
        uint32 derivationVersion,
        uint64 issuedAt,
        uint64 expiresAt
    ) external {
        if (msg.sender != registryKey) revert NotRegistryKey();
        if (oldRootId == newRootId) revert InvalidRootRecord();
        RootRecord storage oldRec = _records[oldRootId];
        if (!oldRec.exists) revert RootNotFound();
        if (oldRec.revokedAt != 0 || oldRec.supersededBy != bytes32(0)) revert RootNotActive();
        _validateInputs(newRootId, recordHash, ethAddress, derivationVersion, issuedAt, expiresAt);
        if (_records[newRootId].exists) revert RootAlreadyExists();

        oldRec.supersededBy = newRootId;
        _records[newRootId] = RootRecord({
            rootId: newRootId,
            recordHash: recordHash,
            ethAddress: ethAddress,
            solAddress: solAddress,
            derivationVersion: derivationVersion,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            supersedes: oldRootId,
            supersededBy: bytes32(0),
            revokedAt: 0,
            registrant: msg.sender,
            exists: true
        });
        unchecked { count += 1; }
        emit RootRotated(oldRootId, newRootId, recordHash);
        emit RootRegistered(
            newRootId, recordHash, ethAddress, solAddress,
            derivationVersion, issuedAt, expiresAt, oldRootId
        );
    }

    /**
     * @notice 全局撤销一条根身份（仅当存在、未撤销且未被轮换时允许）。
     *         撤销后 isRootActive=false；旧派生地址的会话仍需另行 revokeSession。
     */
    function revokeRootIdentity(bytes32 rootId) external {
        if (msg.sender != registryKey) revert NotRegistryKey();
        RootRecord storage rec = _records[rootId];
        if (!rec.exists) revert RootNotFound();
        if (rec.revokedAt != 0 || rec.supersededBy != bytes32(0)) revert RootNotActive();
        uint64 at = uint64(block.timestamp);
        rec.revokedAt = at;
        emit RootRevoked(rootId, at);
    }

    /**
     * @notice 记录当前是否有效：存在、未撤销、未被轮换、未过期、已到签发时间。
     *         expiresAt 用秒级 Unix 时间，与链上 block.timestamp 一致。
     */
    function isRootActive(bytes32 rootId) external view returns (bool) {
        RootRecord storage rec = _records[rootId];
        if (!rec.exists) return false;
        if (rec.revokedAt != 0 || rec.supersededBy != bytes32(0)) return false;
        if (rec.expiresAt <= rec.issuedAt) return false;
        if (block.timestamp < rec.issuedAt || block.timestamp > rec.expiresAt) return false;
        return true;
    }

    function getRoot(bytes32 rootId) external view returns (RootRecord memory) {
        return _records[rootId];
    }
}
