// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { DenyList } from "./DenyList.sol";
import { RootIdentityRegistry } from "./RootIdentityRegistry.sol";

/**
 * @title Aegis Vault SmartAccount (Solidity port)
 * @notice On-chain hard-policy layer for agent asset execution — 1:1 port of
 *         packages/chain-eth/src/smart-account.js with the signature check
 *         replaced by EVM `ecrecover` (secp256k1). The agent's on-chain
 *         identity is the EVM address deterministically derived from its PQC
 *         root key (see chain-eth deriveEthWalletFromPQC), so the on-chain
 *         account and the PQC-based SDK identity stay bound to the same root.
 *
 * @dev Signature model — EIP-712 typed data (must match the JS side exactly —
 *      see packages/chain-eth/src/canonical.js hashIntentDigest):
 *
 *     domain = { name: "AegisVault", version: "2",
 *                chainId: block.chainid, verifyingContract: address(this) }
 *     digest = keccak256("\x19\x01" || domainSeparator || structHash)
 *
 *     structHash = keccak256(abi.encode(
 *         INTENT_TYPEHASH,
 *         keccak256(bytes(action)), keccak256(bytes(chain)),
 *         keccak256(bytes(asset)), amount, keccak256(bytes(recipient)),
 *         keccak256(bytes(contractAddr)), keccak256(bytes(method)), nonce,
 *         keccak256(bytes(agentId)), sessionIssuedAt, sessionExpiresAt,
 *         sessionId
 *     ))
 *
 *     The domain binds the digest to this chain AND this account, closing the
 *     cross-chain / cross-account replay gap (H-2). Dynamic types are hashed
 *     exactly as EIP-712 prescribes, so the digest can be rebuilt identically
 *     in JS with noble/hashes (and by any EIP-712 wallet).
 *     Signature is a plain secp256k1 (r,s,v) over `digest` (no extra EIP-191
 *     prefix — the "\x19\x01" above is the EIP-712 one). Low-S is enforced
 *     (EIP-2) to close signature malleability.
 *
 * INVARIANTS enforced here (see SECURITY_INVARIANTS.md):
 *   INV-002 amount binding: `amount` is part of the signed digest AND the
 *           explicit policy input — a signer cannot claim a different amount
 *           than what was signed.
 *   INV-003 bounded sessions: session expiry + whitelists re-checked on-chain;
 *           expired/revoked sessions cannot execute.
 *   INV-005 no self-escalation: escalation actions rejected even if signed.
 *   INV-006 emergency brake-only: emergency key cannot move assets or escalate.
 *   INV-007 bounded blast radius: per-tx ceiling, rolling window cumulative,
 *           nonce anti-replay, and estimateMaxLoss().
 */
contract SmartAccount {
    uint256 internal constant MILLIS_PER_SECOND = 1000;
    // P1-3: empty whitelist arrays are FAIL-CLOSED (deny-all). An explicit
    // open policy is written as the string "*" at registration; for address
    // dimensions it is stored as this reserved sentinel (address(1)) and
    // matches every address. Do not use address(1) as a real recipient.
    address internal constant WILDCARD_ADDRESS = address(uint160(1));
    // ── Types ─────────────────────────────────────────────────────────────
    struct Session {
        bytes32 id;
        string agentId;
        address agentEvmAddress;   // ecrecover target (PQC-derived EVM address)
        uint256 issuedAt;          // ms epoch (matches session tokens / canonical schema)
        uint256 expiresAt;         // ms epoch (matches session tokens / canonical schema)
        uint256 maxPerTx;          // 0 = hard stop (no amount may exceed 0)
        uint256 maxDaily;          // 0 = hard stop; never "unlimited"
        bool revoked;
    }

    struct Whitelist {
        bytes32[] chains;
        bytes32[] assets;
        address[] contracts;   // parsed addresses (L-3): no raw-string semantics
        bytes32[] methods;
        address[] recipients;  // parsed addresses (L-3)
    }

    /**
     * The signed intent + session context. This is exactly the field set the
     * canonical digest is built from (see _hashIntent); packing it into a
     * struct also keeps the ABI flat enough to avoid stack-too-deep.
     */
    /** 任务 19：根绑定会话注册参数（calldata struct 规避 13 个参数的 stack-too-deep）。 */
    struct SessionRegistration {
        bytes32 sessionId;
        string agentId;
        address agentEvmAddress;
        uint256 issuedAt;
        uint256 expiresAt;
        uint256 maxPerTx;
        uint256 maxDaily;
        string[] allowedChains;
        string[] allowedAssets;
        string[] allowedContracts;
        string[] allowedMethods;
        string[] allowedRecipients;
    }

    struct IntentFields {
        bytes32 sessionId;
        string action;
        string chain;
        string asset;
        uint256 amount;
        string recipient;
        string contractAddr;
        string method;
        uint256 nonce;
        string agentId;
        uint256 sessionIssuedAt;
        uint256 sessionExpiresAt;
    }

    // ── State ─────────────────────────────────────────────────────────────
    address public owner;
    address public emergencyKey;
    bool public paused;
    uint64 public pausedAt;   // set-once: when the current pause started
    bool public frozen;
    uint64 public frozenAt;   // set-once: when the current freeze started
    uint256 public immutable accountMaxDaily; // account-wide cumulative ceiling (INV-007)
    address public pendingOwner;
    uint64 public ownerChangeAt;
    address public pendingEmergencyKey;
    uint64 public emergencyChangeAt;

    // ── Rolling spend accounting: whole-bucket counting (v2) ─────────────
    // The daily ceiling is enforced over a ring of 1h buckets. A bucket that
    // overlaps the last 24h is counted IN FULL, so the sum is >= any true
    // 24h interval and "any 24h <= maxDaily" becomes a hard on-chain bound.
    // Cost: a steady spender can use 24/25 (96%) of the nominal quota.
    uint256 public constant BUCKET_SIZE = 1 hours;
    uint256 public constant BUCKET_COUNT = 25; // 24h of history + current bucket
    // Brake-lift delay: a pause/freeze cannot be undone in the same block.
    uint256 public constant RECOVERY_COOLDOWN = 1 hours;
    // Two-step key rotation delays (accept must wait, so a stolen key cannot
    // silently swap the account's authority in one transaction).
    uint256 public constant OWNER_ROTATION_DELAY = 24 hours;
    uint256 public constant EMERGENCY_ROTATION_DELAY = 1 hours;

    struct BucketRing {
        uint256[BUCKET_COUNT] spent;
        uint256[BUCKET_COUNT] epoch; // tag: bucket index = timestamp / BUCKET_SIZE
    }

    BucketRing internal _accountRing;

    mapping(bytes32 => Session) public sessions;
    // Settlement: when set for a session, executeFromAgent actually moves
    // `amount` of this ERC-20 from this account to the intent's recipient.
    // Unset (address(0)) = validate-only, the original behaviour.
    mapping(bytes32 => address) public settlementToken;
    uint256 private _reentrancyLock = 1;
    // Not public: a struct with dynamic arrays cannot be a public mapping value.
    mapping(bytes32 => Whitelist) internal whitelists;
    mapping(bytes32 => uint256) public sessionLastNonce;
    mapping(bytes32 => BucketRing) internal _sessionRings;

    // ── P1-2 强制根身份绑定（任务 19，追加存储槽，不改变既有槽位） ─────────
    // rootRegistry 一经 bindRootRegistry 设置即不可更换；非零后：
    //   - 旧 registerSession() 拒绝（RootBindingRequired），只能走
    //     registerRootBoundSession()；
    //   - executeFromAgent() 每次校验绑定根仍 active 且 ethAddress 与 session
    //     agentEvmAddress 一致（根撤销/轮换/过期即时级联失效）；
    //   - cascadeRootRevocation() 可物化批量标记 sessions[].revoked = true。
    // 未调用 bindRootRegistry 的旧部署保持 legacy 行为（仅在迁移期兼容）。
    RootIdentityRegistry public rootRegistry;
    mapping(bytes32 => bytes32) public sessionRootId;
    mapping(bytes32 => bytes32[]) internal _rootSessions;

    // ── EIP-712 domain / type hashes (must match canonical.js) ────────────
    string public constant DOMAIN_NAME = "AegisVault";
    string public constant DOMAIN_VERSION = "2";
    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant INTENT_TYPEHASH = keccak256(
        "Intent(string action,string chain,string asset,uint256 amount,string recipient,string contractAddr,string method,uint256 nonce,string agentId,uint256 sessionIssuedAt,uint256 sessionExpiresAt,bytes32 sessionId)"
    );

    // ── Events ────────────────────────────────────────────────────────────
    event SessionRegistered(bytes32 indexed sessionId, string agentId, address agentEvmAddress);
    event SessionRevoked(bytes32 indexed sessionId);
    event Executed(bytes32 indexed sessionId, bytes32 indexed txId, uint256 amount);
    event Paused(address by);
    event Resumed(address by);
    event Frozen(address by);
    event Unfrozen(address by);
    event LimitReduced(bytes32 indexed sessionId, uint256 newMaxPerTx, uint256 newMaxDaily);
    event SettlementEnabled(bytes32 indexed sessionId, address indexed token);
    event OwnershipTransferStarted(
        address indexed currentOwner, address indexed pendingOwner, uint256 readyAt
    );
    event OwnershipTransferred(address indexed newOwner);
    event OwnershipTransferCancelled(address by);
    event EmergencyKeyChangeStarted(
        address indexed currentKey, address indexed pendingKey, uint256 readyAt
    );
    event EmergencyKeyChanged(address indexed newKey);
    event EmergencyKeyChangeCancelled(address by);
    event SessionPolicy(bytes32 indexed sessionId, uint256 maxPerTx, uint256 maxDaily);
    event SessionWhitelist(
        bytes32 indexed sessionId,
        string[] chains,
        string[] assets,
        address[] contracts,
        string[] methods,
        address[] recipients
    );
    event Validated(bytes32 indexed sessionId, bytes32 indexed txId, uint256 amount);
    event Settled(
        bytes32 indexed sessionId,
        bytes32 indexed txId,
        address indexed recipient,
        address token,
        uint256 amount,
        uint256 received,
        bool measured
    );
    event RootRegistryBound(address indexed registry, address indexed by);
    event SessionRootBound(bytes32 indexed sessionId, bytes32 indexed rootId, address ethAddress);
    event RootRevocationCascaded(bytes32 indexed rootId, uint256 revokedCount, uint256 nextOffset);

    // ── Errors ────────────────────────────────────────────────────────────
    error NotOwner(address caller);
    error NotEmergency(address caller);
    error AccountPaused();
    error AccountFrozen();
    error NotRegistered(bytes32 sessionId);
    error SessionRevokedError();
    error SessionExpired();
    error InvalidSignature();
    error BadNonce(uint256 expected, uint256 got);
    error AmountExceedsPerTx(uint256 max);
    error AmountExceedsDaily(uint256 max);
    error WhitelistViolation(string dim);
    error SelfEscalationRejected(string action);
    error AllowanceSurfaceRejected(string action);
    error SessionExists(bytes32 sessionId);
    error InvalidSession();
    error NoAccountCeiling();
    error InvalidRecipient();
    error TransferFailed();
    error Reentrant();
    error SettlementTokenZero();
    error SettlementTokenNotContract();
    error TokenMismatch();
    error InvalidAgent();
    error ZeroAmount();
    error NotAuthorized(address caller);
    error InvalidAddress(string field);
    error InvalidWhitelistAddress(string entry);
    error SettlementAlreadyBound();
    error AssetSetNotSingular();
    error CooldownActive(uint256 readyAt);
    error NotPaused();
    error NotFrozen();
    error RootRegistryNotBound();
    error RootRegistryAlreadyBound();
    error RootRegistryInvalid();
    error RootBindingRequired();
    error RootBindingInactive(bytes32 rootId);
    error RootNotActiveForBinding(bytes32 rootId);
    error RootAddressMismatch(bytes32 rootId, address rootEthAddress, address sessionEthAddress);
    error RootStillActive(bytes32 rootId);
    error InvalidRootId();
    error InvalidCascadeLimit();

    // ── Constructor ───────────────────────────────────────────────────────
    constructor(address _owner, address _emergencyKey, uint256 _accountMaxDaily) {
        if (_owner == address(0)) revert NotOwner(address(0));
        if (_emergencyKey == address(0)) revert NotEmergency(address(0));
        if (_accountMaxDaily == 0 || _accountMaxDaily == type(uint256).max) revert NoAccountCeiling(); // fail-closed: no unbounded account (INV-007)
        owner = _owner;
        emergencyKey = _emergencyKey;
        accountMaxDaily = _accountMaxDaily;
    }

    // ── Modifiers ─────────────────────────────────────────────────────────
    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        _;
    }
    modifier onlyEmergency() {
        if (msg.sender != emergencyKey) revert NotEmergency(msg.sender);
        _;
    }
    /// Revoking a session is a brake, so the emergency key may do it too
    /// (INV-006); registering or resuming stays owner-only.
    modifier onlyOwnerOrEmergency() {
        if (msg.sender != owner && msg.sender != emergencyKey) revert NotAuthorized(msg.sender);
        _;
    }
    modifier notPaused() {
        if (paused) revert AccountPaused();
        _;
    }
    modifier notFrozen() {
        if (frozen) revert AccountFrozen();
        _;
    }
    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert Reentrant();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    // ── ADMIN / SESSION MANAGEMENT ────────────────────────────────────────

    /**
     * Register an agent session (owner only). Hard ceilings are mandatory:
     * a session without explicit maxPerTx/maxDaily limits cannot be created
     * (INV-003/007 — no unbounded session).
     *
     * v2 zero semantics: 0 is a HARD STOP, never "unlimited". A single zero
     * dimension is allowed (it disables spending on that axis), but (0, 0) is
     * rejected as a likely integration bug — use pause()/freeze() to close an
     * account, and emergencyReduceLimit() to brake a live session.
     * `type(uint256).max` is rejected: it is not an "infinite" sentinel and
     * would overflow the cumulative counter.
     */
    function registerSession(
        bytes32 sessionId,
        string calldata agentId,
        address agentEvmAddress,
        uint256 issuedAt,
        uint256 expiresAt,
        uint256 maxPerTx,
        uint256 maxDaily,
        string[] calldata allowedChains,
        string[] calldata allowedAssets,
        string[] calldata allowedContracts,
        string[] calldata allowedMethods,
        string[] calldata allowedRecipients
    ) external onlyOwner notFrozen {
        if (address(rootRegistry) != address(0)) revert RootBindingRequired();
        if (expiresAt <= issuedAt) revert InvalidSession();
        if (expiresAt <= _blockTimestampMs()) revert InvalidSession(); // no already-expired sessions
        if (agentEvmAddress == address(0)) revert InvalidAgent(); // no ghost sessions
        if (maxPerTx == 0 && maxDaily == 0) revert InvalidSession();
        if (maxPerTx == type(uint256).max || maxDaily == type(uint256).max) revert InvalidSession();
        if (sessions[sessionId].agentEvmAddress != address(0)) revert SessionExists(sessionId);

        sessions[sessionId] = Session({
            id: sessionId,
            agentId: agentId,
            agentEvmAddress: agentEvmAddress,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            maxPerTx: maxPerTx,
            maxDaily: maxDaily,
            revoked: false
        });
        address[] memory contractAddrs = _toAddressList(allowedContracts);
        address[] memory recipientAddrs = _toAddressList(allowedRecipients);
        Whitelist storage w = whitelists[sessionId];
        w.chains = _toHashed(allowedChains);
        w.assets = _toHashed(allowedAssets);
        w.contracts = contractAddrs;
        w.methods = _toHashed(allowedMethods);
        w.recipients = recipientAddrs;
        emit SessionRegistered(sessionId, agentId, agentEvmAddress);
        emit SessionPolicy(sessionId, maxPerTx, maxDaily);
        emit SessionWhitelist(
            sessionId, allowedChains, allowedAssets, contractAddrs, allowedMethods, recipientAddrs
        );
    }

    /**
     * P1-2 任务 19：注册时必须绑定一条 RootIdentityRegistry 有效根记录：
     *   - 根记录必须 active（存在、未撤销、未轮换、在时间窗内）；
     *   - root.ethAddress 必须等于本会话的 agentEvmAddress（拒绝任意 ECDSA 地址
     *     冒充根派生声明）；
     *   - 绑定关系写入 sessionRootId / _rootSessions，供根撤销级联与执行校验。
     * 仅在已调用 bindRootRegistry 后可用；绑定后 legacy registerSession 被禁用。
     */
    function registerRootBoundSession(SessionRegistration calldata p, bytes32 rootId)
        external
        onlyOwner
        notFrozen
    {
        if (address(rootRegistry) == address(0)) revert RootRegistryNotBound();
        if (rootId == bytes32(0)) revert InvalidRootId();
        if (!rootRegistry.isRootActive(rootId)) revert RootNotActiveForBinding(rootId);
        RootIdentityRegistry.RootRecord memory rec = rootRegistry.getRoot(rootId);
        if (rec.ethAddress != p.agentEvmAddress) {
            revert RootAddressMismatch(rootId, rec.ethAddress, p.agentEvmAddress);
        }
        if (p.expiresAt <= p.issuedAt) revert InvalidSession();
        if (p.expiresAt <= _blockTimestampMs()) revert InvalidSession();
        if (p.agentEvmAddress == address(0)) revert InvalidAgent();
        if (p.maxPerTx == 0 && p.maxDaily == 0) revert InvalidSession();
        if (p.maxPerTx == type(uint256).max || p.maxDaily == type(uint256).max) revert InvalidSession();
        if (sessions[p.sessionId].agentEvmAddress != address(0)) revert SessionExists(p.sessionId);

        sessions[p.sessionId] = Session({
            id: p.sessionId,
            agentId: p.agentId,
            agentEvmAddress: p.agentEvmAddress,
            issuedAt: p.issuedAt,
            expiresAt: p.expiresAt,
            maxPerTx: p.maxPerTx,
            maxDaily: p.maxDaily,
            revoked: false
        });
        address[] memory contractAddrs = _toAddressList(p.allowedContracts);
        address[] memory recipientAddrs = _toAddressList(p.allowedRecipients);
        Whitelist storage w = whitelists[p.sessionId];
        w.chains = _toHashed(p.allowedChains);
        w.assets = _toHashed(p.allowedAssets);
        w.contracts = contractAddrs;
        w.methods = _toHashed(p.allowedMethods);
        w.recipients = recipientAddrs;
        emit SessionRegistered(p.sessionId, p.agentId, p.agentEvmAddress);
        emit SessionPolicy(p.sessionId, p.maxPerTx, p.maxDaily);
        emit SessionWhitelist(
            p.sessionId, p.allowedChains, p.allowedAssets, contractAddrs, p.allowedMethods, recipientAddrs
        );
        sessionRootId[p.sessionId] = rootId;
        _rootSessions[rootId].push(p.sessionId);
        emit SessionRootBound(p.sessionId, rootId, p.agentEvmAddress);
    }

    // ── P1-2 ROOT IDENTITY BINDING / CASCADE (任务 19) ───────────────────

    /**
     * 绑定唯一的根身份注册表。owner 独占；registry 必须是已部署合约；一经设置不可更换
     * （避免 owner/攻击者事后替换为恶意 registry 绕过绑定）。绑定后 legacy 会话注册
     * 被禁用；已存在的 legacy sessions 在执行时也会被 RootBindingRequired 拒绝（fail-closed）。
     */
    function bindRootRegistry(address registry) external onlyOwner {
        if (address(rootRegistry) != address(0)) revert RootRegistryAlreadyBound();
        if (registry == address(0) || registry.code.length == 0) revert RootRegistryInvalid();
        rootRegistry = RootIdentityRegistry(registry);
        emit RootRegistryBound(registry, msg.sender);
    }

    /**
     * 根撤销/轮换/过期级联：一旦 registry 判定 rootId 不再 active，任何人都可调用本函数
     * 把该根下所有会话物化标记为 revoked（幂等）。执行路径同时做实时 isRootActive 校验，
     * 因此即使无人调用本函数，根失效后旧会话也无法执行。
     */
    function cascadeRootRevocation(bytes32 rootId) external returns (uint256 revokedCount) {
        _requireRootInactiveForCascade(rootId);
        bytes32[] storage ids = _rootSessions[rootId];
        for (uint256 i = 0; i < ids.length; i++) {
            bytes32 sid = ids[i];
            Session storage s = sessions[sid];
            if (!s.revoked) {
                s.revoked = true;
                revokedCount++;
                emit SessionRevoked(sid);
            }
        }
        emit RootRevocationCascaded(rootId, revokedCount, 0);
    }

    /**
     * 分页版级联（每个根会话数很大时避免单笔交易超 block gas limit）。
     * 返回 nextOffset=0 表示已处理完；否则下次从 nextOffset 继续。
     */
    function cascadeRootRevocationPaged(bytes32 rootId, uint256 offset, uint256 limit)
        external
        returns (uint256 nextOffset, uint256 revokedCount)
    {
        _requireRootInactiveForCascade(rootId);
        if (limit == 0) revert InvalidCascadeLimit();
        bytes32[] storage ids = _rootSessions[rootId];
        if (offset >= ids.length) {
            emit RootRevocationCascaded(rootId, 0, 0);
            return (0, 0);
        }
        uint256 end = offset + limit;
        if (end < offset || end > ids.length) end = ids.length;
        for (uint256 i = offset; i < end; i++) {
            bytes32 sid = ids[i];
            Session storage s = sessions[sid];
            if (!s.revoked) {
                s.revoked = true;
                revokedCount++;
                emit SessionRevoked(sid);
            }
        }
        nextOffset = end >= ids.length ? 0 : end;
        emit RootRevocationCascaded(rootId, revokedCount, nextOffset);
    }

    function _requireRootInactiveForCascade(bytes32 rootId) internal view {
        if (address(rootRegistry) == address(0)) revert RootRegistryNotBound();
        if (rootId == bytes32(0)) revert InvalidRootId();
        if (rootRegistry.isRootActive(rootId)) revert RootStillActive(rootId);
    }

    /** 返回绑定到某根的全部 sessionId（审计/分页级联游标用）。 */
    function rootSessions(bytes32 rootId) external view returns (bytes32[] memory) {
        return _rootSessions[rootId];
    }

    /** 会话当前是否同时满足：已绑定、未撤销、根记录 active、地址一致。 */
    function isSessionRootActive(bytes32 sessionId) external view returns (bool) {
        if (address(rootRegistry) == address(0)) return false;
        Session storage s = sessions[sessionId];
        if (s.agentEvmAddress == address(0) || s.revoked) return false;
        bytes32 rootId = sessionRootId[sessionId];
        if (rootId == bytes32(0)) return false;
        if (!rootRegistry.isRootActive(rootId)) return false;
        return rootRegistry.getRoot(rootId).ethAddress == s.agentEvmAddress;
    }

    function revokeSession(bytes32 sessionId) external onlyOwnerOrEmergency {
        sessions[sessionId].revoked = true;
        emit SessionRevoked(sessionId);
    }

    /**
     * Bind a settlement token to a session (owner only, one-shot). Once bound,
     * every successful executeFromAgent for that session moves `amount` of this
     * ERC-20 from this account to the intent's recipient. Sessions without a
     * bound token keep the original validate-only behaviour.
     *
     * One-shot + single-asset: re-binding would let the token change while the
     * session's asset label stayed the same (M-3), and a multi-asset whitelist
     * cannot pin `intent.asset` to the token. To change either, revoke and
     * register a new session.
     */
    function enableSettlement(bytes32 sessionId, address token) external onlyOwner notFrozen {
        if (sessions[sessionId].agentEvmAddress == address(0)) revert NotRegistered(sessionId);
        if (settlementToken[sessionId] != address(0)) revert SettlementAlreadyBound();
        if (whitelists[sessionId].assets.length != 1) revert AssetSetNotSingular();
        if (token == address(0)) revert SettlementTokenZero();
        if (token.code.length == 0) revert SettlementTokenNotContract();
        settlementToken[sessionId] = token;
        emit SettlementEnabled(sessionId, token);
    }

    // ── EMERGENCY (brake-only, INV-006) ──────────────────────────────────

    /**
     * Brake entry points. Timestamps are set-once per brake episode: calling
     * freeze() again while frozen does NOT extend the cooldown, so a leaked
     * emergency key cannot keep the owner locked out forever.
     */
    function pause() external onlyEmergency {
        if (!paused) {
            paused = true;
            pausedAt = uint64(block.timestamp);
            emit Paused(msg.sender);
        }
    }

    function freeze() external onlyEmergency {
        if (!frozen) {
            frozen = true;
            frozenAt = uint64(block.timestamp);
            emit Frozen(msg.sender);
        }
    }

    /** Resume execution. OWNER ONLY, after RECOVERY_COOLDOWN (INV-006). */
    function resume() external onlyOwner {
        if (!paused) revert NotPaused();
        uint256 readyAt = uint256(pausedAt) + RECOVERY_COOLDOWN;
        if (block.timestamp < readyAt) revert CooldownActive(readyAt);
        paused = false;
        pausedAt = 0;
        emit Resumed(msg.sender);
    }

    /** Unfreeze. OWNER ONLY, after RECOVERY_COOLDOWN (INV-006). */
    function unfreeze() external onlyOwner {
        if (!frozen) revert NotFrozen();
        uint256 readyAt = uint256(frozenAt) + RECOVERY_COOLDOWN;
        if (block.timestamp < readyAt) revert CooldownActive(readyAt);
        frozen = false;
        frozenAt = 0;
        emit Unfrozen(msg.sender);
    }

    // ── KEY ROTATION (two-step + delay) ──────────────────────────────────
    // A single transaction can never swap authority: the new key must accept
    // after the delay, and the emergency key may cancel a pending ownership
    // transfer (brake against a stolen owner key). NOTE: this enables planned
    // rotation and blocks one-shot takeover; it cannot recover an account
    // whose owner key is already fully controlled by an attacker.

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert NotOwner(address(0));
        uint64 readyAt = uint64(block.timestamp + OWNER_ROTATION_DELAY);
        pendingOwner = newOwner;
        ownerChangeAt = readyAt;
        emit OwnershipTransferStarted(owner, newOwner, readyAt);
    }

    function cancelOwnershipTransfer() external onlyOwnerOrEmergency {
        pendingOwner = address(0);
        ownerChangeAt = 0;
        emit OwnershipTransferCancelled(msg.sender);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotAuthorized(msg.sender);
        if (block.timestamp < ownerChangeAt) revert CooldownActive(ownerChangeAt);
        owner = pendingOwner;
        pendingOwner = address(0);
        ownerChangeAt = 0;
        emit OwnershipTransferred(owner);
    }

    function changeEmergencyKey(address newKey) external onlyOwner {
        if (newKey == address(0)) revert NotEmergency(address(0));
        uint64 readyAt = uint64(block.timestamp + EMERGENCY_ROTATION_DELAY);
        pendingEmergencyKey = newKey;
        emergencyChangeAt = readyAt;
        emit EmergencyKeyChangeStarted(emergencyKey, newKey, readyAt);
    }

    function cancelEmergencyKeyChange() external onlyOwner {
        pendingEmergencyKey = address(0);
        emergencyChangeAt = 0;
        emit EmergencyKeyChangeCancelled(msg.sender);
    }

    function acceptEmergencyKey() external {
        if (msg.sender != pendingEmergencyKey) revert NotEmergency(msg.sender);
        if (block.timestamp < emergencyChangeAt) revert CooldownActive(emergencyChangeAt);
        emergencyKey = pendingEmergencyKey;
        pendingEmergencyKey = address(0);
        emergencyChangeAt = 0;
        emit EmergencyKeyChanged(emergencyKey);
    }

    /**
     * Emergency may only REDUCE limits — never raise (INV-006). Reducing to 0
     * is allowed and means "hard stop": with v2 zero semantics it brakes the
     * session instead of (as v1 did) making it unlimited.
     */
    function emergencyReduceLimit(bytes32 sessionId, uint256 newMaxPerTx, uint256 newMaxDaily)
        external onlyEmergency
    {
        Session storage s = sessions[sessionId];
        if (s.agentEvmAddress == address(0)) revert NotRegistered(sessionId);
        if (newMaxPerTx > s.maxPerTx || newMaxDaily > s.maxDaily) revert SelfEscalationRejected("raise-limit");
        s.maxPerTx = newMaxPerTx;
        s.maxDaily = newMaxDaily;
        emit LimitReduced(sessionId, newMaxPerTx, newMaxDaily);
    }

    // ── EXECUTION (the ONLY fund-movement path, INV-005/007) ─────────────

    /**
     * Execute an agent intent. All policy checks run here against the fields
     * that were signed into `digest`; the recovered signer must equal the
     * session's registered EVM address. This is the single path that can
     * move value, and it is fully bounded.
     */
    function executeFromAgent(
        IntentFields calldata intent,
        bytes calldata signature // 65 bytes: r(32) || s(32) || v(1)
    ) external notPaused notFrozen nonReentrant returns (bytes32 txId) {
        // 1. Session lookup + validity (INV-003)
        Session storage s = sessions[intent.sessionId];
        if (s.agentEvmAddress == address(0)) revert NotRegistered(intent.sessionId);
        if (s.revoked) revert SessionRevokedError();
        if (_blockTimestampMs() > s.expiresAt) revert SessionExpired();
        // P1-2 任务 19：绑定 registry 后，每次执行实时校验根记录仍 active 且
        // 地址与 session 一致；根撤销/轮换/过期立即在该调用点级联拒绝（即使
        // 尚未有人调用 cascadeRootRevocation 物化 revoked 标记）。
        if (address(rootRegistry) != address(0)) {
            bytes32 boundRootId = sessionRootId[intent.sessionId];
            if (boundRootId == bytes32(0)) revert RootBindingRequired();
            if (!rootRegistry.isRootActive(boundRootId)) revert RootBindingInactive(boundRootId);
            RootIdentityRegistry.RootRecord memory rootRec = rootRegistry.getRoot(boundRootId);
            if (rootRec.ethAddress != s.agentEvmAddress) {
                revert RootAddressMismatch(boundRootId, rootRec.ethAddress, s.agentEvmAddress);
            }
        }
        // Session-bound fields must match what was registered.
        if (
            keccak256(bytes(intent.agentId)) != keccak256(bytes(s.agentId)) ||
            intent.sessionIssuedAt != s.issuedAt ||
            intent.sessionExpiresAt != s.expiresAt
        ) revert InvalidSession();

        // 2. Signature recovery (INV-002: amount + all fields are signed)
        bytes32 digest = _hashIntent(intent);
        address signer = _recover(digest, signature);
        if (signer != s.agentEvmAddress) revert InvalidSignature();

        // 3. Nonce anti-replay (INV-007) — strictly increasing
        if (intent.nonce <= sessionLastNonce[intent.sessionId]) revert BadNonce(sessionLastNonce[intent.sessionId] + 1, intent.nonce);
        sessionLastNonce[intent.sessionId] = intent.nonce;

        // 4. Self-escalation guard (INV-005) + allowance surface (INV-007) —
        //    enforced even with a valid signature and even if the owner's
        //    whitelist names them. Both the action and the method are checked;
        //    the deny list is normalized (case/separator-insensitive) and
        //    generated from the JS engine's canonical sets (DenyList.sol), so
        //    JS-rejected variants are rejected here too.
        if (_isSelfEscalation(intent.action, intent.method)) revert SelfEscalationRejected(intent.action);
        if (_touchesAllowanceSurface(intent.action, intent.method)) revert AllowanceSurfaceRejected(intent.action);

        // 5. Whitelists (INV-003). The address dimensions are compared as
        //    parsed addresses (L-3): a malformed value is a hard failure, so
        //    "0xToken"-style labels cannot slip past a raw-string list.
        //    String dimensions keep their hashed form.
        address contractAddr = _parseAddress(intent.contractAddr);
        if (contractAddr == address(0)) revert InvalidAddress("contract");
        address recipient = _parseAddress(intent.recipient);
        if (recipient == address(0)) revert InvalidRecipient();

        Whitelist storage w = whitelists[intent.sessionId];
        if (!_inList(w.chains, intent.chain)) revert WhitelistViolation("chain");
        if (!_inList(w.assets, intent.asset)) revert WhitelistViolation("asset");
        if (!_inAddressList(w.contracts, contractAddr)) revert WhitelistViolation("contract");
        if (!_inList(w.methods, intent.method)) revert WhitelistViolation("method");
        if (!_inAddressList(w.recipients, recipient)) revert WhitelistViolation("recipient");

        // 5b. Settlement-token binding (spec §7: contractAddr is the settlement
        //     token address and must equal the bound token). Both sides are
        //     parsed addresses now, so casing/EIP-55 can no longer diverge.
        address token = settlementToken[intent.sessionId];
        if (token != address(0) && contractAddr != token) revert TokenMismatch();

        // 6. Per-tx ceiling (INV-007). 0 is a hard stop: no amount > 0 passes.
        uint256 amount = intent.amount;
        if (amount == 0) revert ZeroAmount();
        if (amount > s.maxPerTx) revert AmountExceedsPerTx(s.maxPerTx);

        // 6b. Account-level cumulative ceiling (INV-007). Whole 1h buckets that
        //     overlap the last 24h are counted in full, so this is a hard
        //     "any 24h <= accountMaxDaily" bound (24/25 capacity).
        uint256 epoch = _currentEpoch();
        uint256 acctSpent = _windowSpent(_accountRing, epoch);
        if (acctSpent > accountMaxDaily || amount > accountMaxDaily - acctSpent) {
            revert AmountExceedsDaily(accountMaxDaily);
        }
        _addToBucket(_accountRing, epoch, amount);

        // 6c. Session-level cumulative ceiling (INV-007) — same whole-bucket
        //     window, 0 = hard stop.
        BucketRing storage sessionRing = _sessionRings[intent.sessionId];
        uint256 spent = _windowSpent(sessionRing, epoch);
        if (spent > s.maxDaily || amount > s.maxDaily - spent) {
            revert AmountExceedsDaily(s.maxDaily);
        }
        _addToBucket(sessionRing, epoch, amount);

        // 7. Settlement — the only place value actually leaves the account.
        //    If a settlement token is bound to this session, move `amount` to
        //    the recipient now. Every check above has already passed against
        //    the fields that were signed, so the amount here is the signed one.
        txId = keccak256(abi.encodePacked(intent.sessionId, intent.nonce));
        if (token != address(0)) {
            // A bound token must be a contract; an EOA would make `call`
            // succeed with empty returndata and fake a settlement (M-2).
            if (token.code.length == 0) revert SettlementTokenNotContract();
            (bool okBefore, uint256 before) = _tryBalanceOf(token, recipient);
            _safeTransfer(token, recipient, amount);
            (bool okAfter, uint256 afterBal) = _tryBalanceOf(token, recipient);
            // balanceOf is the token's own claim: only a consistent read is
            // "measured". Revert / garbage / a shrinking balance falls back to
            // the signed amount and is explicitly marked unverified.
            bool measured = okBefore && okAfter && afterBal >= before;
            uint256 received = measured ? afterBal - before : amount;
            emit Settled(intent.sessionId, txId, recipient, token, amount, received, measured);
        } else {
            // Validate-only: policy passed, but no value moved.
            emit Validated(intent.sessionId, txId, amount);
        }
        emit Executed(intent.sessionId, txId, amount);
    }

    // ── VIEWS ─────────────────────────────────────────────────────────────

    /**
     * Quantifiable maximum loss across the account in the current window
     * (INV-007). Account-wide cumulative ceiling minus what has already been
     * spent this window is the on-chain worst-case exposure bound. Per-session
     * ceilings may be tighter — query sessionMaxLoss(sessionId).
     */
    function estimateMaxLoss() external view returns (uint256) {
        uint256 spent = _windowSpent(_accountRing, _currentEpoch());
        return accountMaxDaily > spent ? accountMaxDaily - spent : 0;
    }

    function sessionMaxLoss(bytes32 sessionId) external view returns (uint256) {
        Session storage s = sessions[sessionId];
        if (s.agentEvmAddress == address(0) || s.revoked || _blockTimestampMs() > s.expiresAt) {
            return 0;
        }
        // P1-2 任务 19：根身份失效（撤销/轮换/过期）或未绑定时，暴露上限为 0。
        if (address(rootRegistry) != address(0)) {
            bytes32 boundRootId = sessionRootId[sessionId];
            if (boundRootId == bytes32(0) || !rootRegistry.isRootActive(boundRootId)) return 0;
        }
        uint256 remaining = _currentAccountRemaining();
        // maxDaily == 0 is a hard stop, so the session contributes 0.
        uint256 spent = _windowSpent(_sessionRings[sessionId], _currentEpoch());
        uint256 sessionRemaining = s.maxDaily > spent ? s.maxDaily - spent : 0;
        if (sessionRemaining < remaining) remaining = sessionRemaining;
        // NOTE: maxPerTx deliberately does NOT cap this value. Like the JS
        // engine, maxPerTx bounds a single transfer; a session can issue many
        // per-tx-sized executions within the window, so the cumulative
        // exposure ceiling is the DAILY/account ceilings only. Mixing maxPerTx
        // in here would UNDERSTATE the real maximum loss (mirrors
        // smart-account.js estimateMaxLoss).
        return remaining;
    }

    /** Whole-bucket account spend counted against the last 24h (v2 window). */
    function accountSpentThisWindow() external view returns (uint256) {
        return _windowSpent(_accountRing, _currentEpoch());
    }

    /** Whole-bucket session spend counted against the last 24h (v2 window). */
    function sessionSpentThisWindow(bytes32 sessionId) external view returns (uint256) {
        return _windowSpent(_sessionRings[sessionId], _currentEpoch());
    }

    /**
     * Registered whitelist. String dimensions are the stored hashes (membership
     * can be checked by hashing a candidate); the address dimensions are
     * returned as parsed addresses (L-3). For the original strings, index the
     * SessionWhitelist event emitted at registration.
     */
    function sessionWhitelist(bytes32 sessionId)
        external
        view
        returns (
            bytes32[] memory chains,
            bytes32[] memory assets,
            address[] memory contracts,
            bytes32[] memory methods,
            address[] memory recipients
        )
    {
        Whitelist storage w = whitelists[sessionId];
        return (w.chains, w.assets, w.contracts, w.methods, w.recipients);
    }

    /** EIP-712 domain separator for THIS chain + THIS account. */
    function domainSeparator() public view returns (bytes32) {
        return domainSeparatorFor(block.chainid, address(this));
    }

    /** Domain separator for an explicit chain + verifying contract (testable). */
    function domainSeparatorFor(uint256 chainId, address verifyingContract) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes(DOMAIN_NAME)),
                keccak256(bytes(DOMAIN_VERSION)),
                chainId,
                verifyingContract
            )
        );
    }

    /** EIP-712 struct hash of the intent (domain-independent half of the digest). */
    function intentStructHash(IntentFields calldata intent) external pure returns (bytes32) {
        return _intentStructHash(intent);
    }

    /**
     * Public wrapper over the internal digest computation — the authoritative
     * definition shared with the JS side (hashIntentDigest). Exposed so the
     * Foundry suite and the JS golden-vector tests can pin the exact digest.
     */
    function hashIntent(IntentFields calldata intent) external view returns (bytes32) {
        return _hashIntent(intent);
    }

    // ── INTERNAL ──────────────────────────────────────────────────────────

    function _hashIntent(IntentFields memory intent) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), _intentStructHash(intent)));
    }

    function _intentStructHash(IntentFields memory intent) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                INTENT_TYPEHASH,
                keccak256(bytes(intent.action)),
                keccak256(bytes(intent.chain)),
                keccak256(bytes(intent.asset)),
                intent.amount,
                keccak256(bytes(intent.recipient)),
                keccak256(bytes(intent.contractAddr)),
                keccak256(bytes(intent.method)),
                intent.nonce,
                keccak256(bytes(intent.agentId)),
                intent.sessionIssuedAt,
                intent.sessionExpiresAt,
                intent.sessionId
            )
        );
    }

    function _recover(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        // EIP-2 low-S: reject high-S signatures (malleability guard).
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _isSelfEscalation(string calldata action, string calldata method) internal pure returns (bool) {
        return DenyList.isSelfEscalation(keccak256(DenyList.normalize(action, "action")))
            || DenyList.isSelfEscalation(keccak256(DenyList.normalize(method, "method")));
    }

    function _touchesAllowanceSurface(string calldata action, string calldata method) internal pure returns (bool) {
        return DenyList.isAllowanceSurface(keccak256(DenyList.normalize(action, "action")))
            || DenyList.isAllowanceSurface(keccak256(DenyList.normalize(method, "method")));
    }

    /**
     * ERC-20 transfer that tolerates both standard (returns bool) and
     * non-standard (returns nothing / reverts) tokens. Reverts on failure so a
     * settlement that cannot complete never looks like a successful execution.
     */
    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) =
            token.call(abi.encodeWithSelector(0xa9059cbb, to, amount)); // transfer(address,uint256)
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    /**
     * Parse a "0x"-prefixed 40-hex-digit address string. Returns address(0) on
     * anything malformed, which the caller treats as an invalid recipient
     * (fail-closed) rather than silently transferring to the zero address.
     */
    function _parseAddress(string memory s) internal pure returns (address) {
        bytes memory b = bytes(s);
        if (b.length != 42) return address(0);
        if (b[0] != 0x30 || (b[1] != 0x78 && b[1] != 0x58)) return address(0); // "0x" / "0X"
        uint160 out;
        for (uint256 i = 2; i < 42; i++) {
            uint8 v = _hexVal(uint8(b[i]));
            if (v == 0xff) return address(0);
            out = out * 16 + v;
        }
        return address(out);
    }

    function _hexVal(uint8 c) internal pure returns (uint8) {
        if (c >= 0x30 && c <= 0x39) return c - 0x30; // 0-9
        if (c >= 0x61 && c <= 0x66) return c - 0x57; // a-f
        if (c >= 0x41 && c <= 0x46) return c - 0x37; // A-F
        return 0xff; // invalid
    }

    function _toHashed(string[] calldata arr) internal pure returns (bytes32[] memory) {
        bytes32[] memory out = new bytes32[](arr.length);
        for (uint256 i = 0; i < arr.length; i++) out[i] = keccak256(bytes(arr[i]));
        return out;
    }

    /// Parse the address dimensions at registration (L-3). A malformed entry is
    /// rejected outright instead of being stored as a raw-string hash, so the
    /// on-chain list and the execution-time comparison share one semantic.
    function _toAddressList(string[] calldata arr) internal pure returns (address[] memory out) {
        out = new address[](arr.length);
        for (uint256 i = 0; i < arr.length; i++) {
            if (keccak256(bytes(arr[i])) == keccak256(bytes("*"))) {
                out[i] = WILDCARD_ADDRESS; // explicit open
                continue;
            }
            address a = _parseAddress(arr[i]);
            if (a == address(0)) revert InvalidWhitelistAddress(arr[i]);
            out[i] = a;
        }
    }

    function _inAddressList(address[] storage list, address value) internal view returns (bool) {
        if (list.length == 0) return false; // P1-3: empty whitelist = deny-all (fail-closed)
        for (uint256 i = 0; i < list.length; i++) {
            if (list[i] == WILDCARD_ADDRESS || list[i] == value) return true;
        }
        return false;
    }

    /**
     * best-effort balanceOf: a token may revert, return garbage, or be an EOA.
     * Only a well-formed 32-byte return counts as "measured"; the caller must
     * treat `ok == false` as unverified rather than failing the settlement.
     */
    function _tryBalanceOf(address token, address who) internal view returns (bool ok, uint256 bal) {
        (bool success, bytes memory ret) =
            token.staticcall(abi.encodeWithSelector(0x70a08231, who)); // balanceOf(address)
        if (!success || ret.length < 32) return (false, 0);
        bal = abi.decode(ret, (uint256));
        return (true, bal);
    }

    function _inList(bytes32[] storage list, string calldata value) internal view returns (bool) {
        if (list.length == 0) return false; // P1-3: empty whitelist = deny-all (fail-closed)
        bytes32 h = keccak256(bytes(value));
        bytes32 wildcard = keccak256(bytes("*"));
        for (uint256 i = 0; i < list.length; i++) {
            if (list[i] == wildcard || list[i] == h) return true;
        }
        return false;
    }

    function _currentEpoch() internal view returns (uint256) {
        return block.timestamp / BUCKET_SIZE;
    }

    /**
     * Sum the buckets that overlap the last 24h, counting each in FULL.
     * At epoch `e` the overlapping buckets are e-24 .. e (25 of them), which
     * covers at least the true interval (now - 24h, now], so the returned sum
     * is an upper bound on any real 24h spend — the hard-bound guarantee.
     * Slots carry an epoch tag, so a ring slot reused after 25 epochs reads
     * as empty instead of leaking an old value.
     */
    function _windowSpent(BucketRing storage ring, uint256 e) internal view returns (uint256 sum) {
        uint256 start = e >= 24 ? e - 24 : 0;
        for (uint256 k = start; k <= e; k++) {
            uint256 idx = k % BUCKET_COUNT;
            if (ring.epoch[idx] == k) sum += ring.spent[idx];
        }
    }

    function _addToBucket(BucketRing storage ring, uint256 e, uint256 amount) internal {
        uint256 idx = e % BUCKET_COUNT;
        if (ring.epoch[idx] != e) {
            ring.epoch[idx] = e;
            ring.spent[idx] = 0;
        }
        ring.spent[idx] += amount;
    }

    function _blockTimestampMs() internal view returns (uint256) {
        return block.timestamp * MILLIS_PER_SECOND;
    }

    function _currentAccountRemaining() internal view returns (uint256) {
        uint256 spent = _windowSpent(_accountRing, _currentEpoch());
        return accountMaxDaily > spent ? accountMaxDaily - spent : 0;
    }
}
