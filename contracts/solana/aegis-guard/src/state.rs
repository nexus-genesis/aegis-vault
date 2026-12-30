//! Aegis Guard (Solana) — 账户状态、指令与错误码
//!
//! 所有密钥字段使用 `[u8; 32]`（公钥字节），使状态机逻辑可以完全脱离 Solana
//! runtime 做纯 Rust 单元测试；`lib.rs` 负责 Pubkey ↔ 字节数组转换与 CPI。
//!
//! 安全边界（诚实声明）：
//!   - 本 Program 在链上强制 session 的 per-tx/daily 限额、白名单、过期、
//!     撤销/冻结、nonce 单调与 SPL Token 转账 CPI；
//!   - 与 EVM SmartAccount 一致，Program 不做 PQC（ML-DSA）验签，只验证
//!     session agent 的 ed25519 交易签名；根身份记录仍为链下/独立注册表；
//!   - 代码通过了纯逻辑单元测试与编译检查，但未在 Solana runtime /
//!     validator 上做端到端执行测试，也未部署，因此 `CHAIN_SECURITY_MODEL`
//!     仍不得标记为 on-chain-hard。

use borsh::{BorshDeserialize, BorshSerialize};

/// 单个会话白名单上限，防止账户膨胀与指令过大。
pub const MAX_WHITELIST: usize = 8;

/// 账户状态版本。
pub const SESSION_VERSION: u8 = 1;

/// 日窗口：UTC 自然日（86400 秒），与链下 guardrail 的 UTC 日桶一致。
pub const SECONDS_PER_DAY: i64 = 86_400;

/// PDA 种子。
pub const SESSION_SEED: &[u8] = b"session";
pub const VAULT_SEED: &[u8] = b"vault";

/// Session PDA 账户分配空间（Borsh 序列化当前约 478 字节，留余量）。
pub const SESSION_ACCOUNT_SPACE: usize = 512;

/// SPL Token Account 长度（classic SPL Token）。
pub const TOKEN_ACCOUNT_LEN: usize = 165;

/// Program 错误码（对应 `ProgramError::Custom(code)`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    /// 仅 session owner 可执行管理操作。
    UnauthorizedOwner,
    /// 仅 session agent 可执行转账。
    UnauthorizedAgent,
    /// 初始化参数非法（零地址/零限额/过期时间不合法/白名单超限等）。
    InvalidConfig,
    /// 会话已撤销。
    SessionRevoked,
    /// 会话已冻结。
    SessionFrozen,
    /// 会话尚未生效。
    NotYetValid,
    /// 会话已过期。
    SessionExpired,
    /// 金额必须大于 0。
    ZeroAmount,
    /// 超过单笔上限。
    ExceedsPerTx,
    /// 超过日累计上限。
    ExceedsDaily,
    /// nonce 未严格递增（重放/乱序）。
    NonceReplay,
    /// 收款人不在白名单内（空白名单默认拒绝）。
    RecipientNotAllowed,
    /// PDA 地址不匹配。
    InvalidPda,
    /// Token 账户数据/所有者不合法。
    InvalidTokenAccount,
    /// 传入的 token program 不是 classic SPL Token。
    InvalidTokenProgram,
    /// 会话未冻结时尝试解冻。
    NotFrozen,
    /// 数值溢出。
    Overflow,
}

impl GuardError {
    /// 稳定错误码，供链下 SDK/测试断言。
    pub const fn code(self) -> u32 {
        match self {
            GuardError::UnauthorizedOwner => 6000,
            GuardError::UnauthorizedAgent => 6001,
            GuardError::InvalidConfig => 6002,
            GuardError::SessionRevoked => 6003,
            GuardError::SessionFrozen => 6004,
            GuardError::NotYetValid => 6005,
            GuardError::SessionExpired => 6006,
            GuardError::ZeroAmount => 6007,
            GuardError::ExceedsPerTx => 6008,
            GuardError::ExceedsDaily => 6009,
            GuardError::NonceReplay => 6010,
            GuardError::RecipientNotAllowed => 6011,
            GuardError::InvalidPda => 6012,
            GuardError::InvalidTokenAccount => 6013,
            GuardError::InvalidTokenProgram => 6014,
            GuardError::NotFrozen => 6015,
            GuardError::Overflow => 6016,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            GuardError::UnauthorizedOwner => "UnauthorizedOwner",
            GuardError::UnauthorizedAgent => "UnauthorizedAgent",
            GuardError::InvalidConfig => "InvalidConfig",
            GuardError::SessionRevoked => "SessionRevoked",
            GuardError::SessionFrozen => "SessionFrozen",
            GuardError::NotYetValid => "NotYetValid",
            GuardError::SessionExpired => "SessionExpired",
            GuardError::ZeroAmount => "ZeroAmount",
            GuardError::ExceedsPerTx => "ExceedsPerTx",
            GuardError::ExceedsDaily => "ExceedsDaily",
            GuardError::NonceReplay => "NonceReplay",
            GuardError::RecipientNotAllowed => "RecipientNotAllowed",
            GuardError::InvalidPda => "InvalidPda",
            GuardError::InvalidTokenAccount => "InvalidTokenAccount",
            GuardError::InvalidTokenProgram => "InvalidTokenProgram",
            GuardError::NotFrozen => "NotFrozen",
            GuardError::Overflow => "Overflow",
        }
    }
}

/// 链上 session 状态（PDA 所有）。
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub version: u8,
    pub bump: u8,
    pub session_id: [u8; 32],
    pub owner: [u8; 32],
    pub agent: [u8; 32],
    pub vault: [u8; 32],
    pub mint: [u8; 32],
    pub max_per_tx: u64,
    pub max_daily: u64,
    pub spent_today: u64,
    pub day_index: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub last_nonce: u64,
    pub revoked: bool,
    pub frozen: bool,
    pub allow_any_recipient: bool,
    pub whitelist_len: u8,
    pub whitelist: [[u8; 32]; MAX_WHITELIST],
}

/// InitializeSession 指令参数。
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitSessionArgs {
    pub session_id: [u8; 32],
    pub agent: [u8; 32],
    pub mint: [u8; 32],
    pub max_per_tx: u64,
    pub max_daily: u64,
    pub expires_at: i64,
    pub allow_any_recipient: bool,
    pub whitelist: Vec<[u8; 32]>,
}

/// Program 指令（Borsh 编码：1 字节变体序号 + 字段）。
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum GuardInstruction {
    /// variant 0: owner 创建 session PDA 与 vault token account。
    InitializeSession(InitSessionArgs),
    /// variant 1: agent 从 vault 转账 ≤ 限额且在白名单内。
    ExecuteTransfer {
        amount: u64,
        nonce: u64,
        recipient: [u8; 32],
    },
    /// variant 2: owner 全局撤销 session。
    RevokeSession,
    /// variant 3: owner 冻结 session（禁止转账）。
    FreezeSession,
    /// variant 4: owner 解冻 session。
    ResumeSession,
    /// variant 5: owner 从 vault 提取资金（不受限额限制，用于应急回收）。
    OwnerWithdraw { amount: u64 },
}
