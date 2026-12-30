//! Aegis Guard (Solana) — 纯逻辑状态机（不依赖 Solana runtime）
//!
//! `lib.rs` 在完成 PDA 校验、token account 解析与 CPI 之后调用这里的函数；
//! 这里的单元测试证明策略规则本身成立，但不等同于 Solana runtime 端到端测试。

use crate::state::{
    GuardError, InitSessionArgs, SessionState, MAX_WHITELIST, SECONDS_PER_DAY, SESSION_VERSION,
};

fn is_zero_key(key: &[u8; 32]) -> bool {
    key.iter().all(|b| *b == 0)
}

fn day_of(now: i64) -> i64 {
    now.div_euclid(SECONDS_PER_DAY)
}

/// 校验并构造一个新的 SessionState。
pub fn initialize_session(
    now: i64,
    owner: [u8; 32],
    vault: [u8; 32],
    bump: u8,
    args: &InitSessionArgs,
) -> Result<SessionState, GuardError> {
    if is_zero_key(&args.session_id)
        || is_zero_key(&owner)
        || is_zero_key(&args.agent)
        || is_zero_key(&vault)
        || is_zero_key(&args.mint)
    {
        return Err(GuardError::InvalidConfig);
    }
    if args.max_per_tx == 0 || args.max_daily == 0 {
        return Err(GuardError::InvalidConfig);
    }
    if args.expires_at <= now {
        return Err(GuardError::InvalidConfig);
    }
    if args.whitelist.len() > MAX_WHITELIST {
        return Err(GuardError::InvalidConfig);
    }
    let mut whitelist = [[0u8; 32]; MAX_WHITELIST];
    for (i, entry) in args.whitelist.iter().enumerate() {
        if is_zero_key(entry) {
            return Err(GuardError::InvalidConfig);
        }
        whitelist[i] = *entry;
    }
    Ok(SessionState {
        version: SESSION_VERSION,
        bump,
        session_id: args.session_id,
        owner,
        agent: args.agent,
        vault,
        mint: args.mint,
        max_per_tx: args.max_per_tx,
        max_daily: args.max_daily,
        spent_today: 0,
        day_index: day_of(now),
        issued_at: now,
        expires_at: args.expires_at,
        last_nonce: 0,
        revoked: false,
        frozen: false,
        allow_any_recipient: args.allow_any_recipient,
        whitelist_len: args.whitelist.len() as u8,
        whitelist,
    })
}

/// 白名单是否允许该收款人（空白名单 + 未显式 allow_any = 拒绝，fail-closed）。
pub fn is_recipient_allowed(session: &SessionState, recipient: &[u8; 32]) -> bool {
    if session.allow_any_recipient {
        return true;
    }
    let len = session.whitelist_len as usize;
    if len > MAX_WHITELIST {
        return false;
    }
    session.whitelist[..len].iter().any(|entry| entry == recipient)
}

fn require_owner(session: &SessionState, signer: &[u8; 32]) -> Result<(), GuardError> {
    if signer != &session.owner {
        return Err(GuardError::UnauthorizedOwner);
    }
    Ok(())
}

fn require_active(session: &SessionState, now: i64) -> Result<(), GuardError> {
    if session.revoked {
        return Err(GuardError::SessionRevoked);
    }
    if session.frozen {
        return Err(GuardError::SessionFrozen);
    }
    if now < session.issued_at {
        return Err(GuardError::NotYetValid);
    }
    if now > session.expires_at {
        return Err(GuardError::SessionExpired);
    }
    Ok(())
}

/// 执行转账的状态校验与状态推进（不执行 CPI）。
pub fn execute_transfer(
    session: &mut SessionState,
    now: i64,
    signer: [u8; 32],
    amount: u64,
    nonce: u64,
    recipient: [u8; 32],
) -> Result<(), GuardError> {
    if signer != session.agent {
        return Err(GuardError::UnauthorizedAgent);
    }
    require_active(session, now)?;
    if amount == 0 {
        return Err(GuardError::ZeroAmount);
    }
    if amount > session.max_per_tx {
        return Err(GuardError::ExceedsPerTx);
    }
    if nonce <= session.last_nonce {
        return Err(GuardError::NonceReplay);
    }
    if !is_recipient_allowed(session, &recipient) {
        return Err(GuardError::RecipientNotAllowed);
    }

    let current_day = day_of(now);
    let mut spent_today = session.spent_today;
    let mut day_index = session.day_index;
    if current_day > day_index {
        spent_today = 0;
        day_index = current_day;
    }
    let next_spent = spent_today.checked_add(amount).ok_or(GuardError::Overflow)?;
    if next_spent > session.max_daily {
        return Err(GuardError::ExceedsDaily);
    }

    session.spent_today = next_spent;
    session.day_index = day_index;
    session.last_nonce = nonce;
    Ok(())
}

/// owner 撤销会话（不可恢复）。
pub fn revoke_session(session: &mut SessionState, signer: [u8; 32]) -> Result<(), GuardError> {
    require_owner(session, &signer)?;
    if session.revoked {
        return Err(GuardError::SessionRevoked);
    }
    session.revoked = true;
    Ok(())
}

/// owner 冻结会话。
pub fn freeze_session(session: &mut SessionState, signer: [u8; 32]) -> Result<(), GuardError> {
    require_owner(session, &signer)?;
    if session.revoked {
        return Err(GuardError::SessionRevoked);
    }
    session.frozen = true;
    Ok(())
}

/// owner 解冻会话。
pub fn resume_session(session: &mut SessionState, signer: [u8; 32]) -> Result<(), GuardError> {
    require_owner(session, &signer)?;
    if session.revoked {
        return Err(GuardError::SessionRevoked);
    }
    if !session.frozen {
        return Err(GuardError::NotFrozen);
    }
    session.frozen = false;
    Ok(())
}

/// owner 提取资金（仅校验身份与金额；无论会话是否过期/冻结/撤销都允许回收）。
pub fn owner_withdraw(
    session: &SessionState,
    signer: [u8; 32],
    amount: u64,
) -> Result<(), GuardError> {
    require_owner(session, &signer)?;
    if amount == 0 {
        return Err(GuardError::ZeroAmount);
    }
    Ok(())
}

#[cfg(test)]
#[allow(unused_variables)]
mod tests {
    use super::*;
    use borsh::BorshDeserialize;

    fn key(v: u8) -> [u8; 32] {
        [v; 32]
    }

    fn args() -> InitSessionArgs {
        InitSessionArgs {
            session_id: key(0x10),
            agent: key(0x20),
            mint: key(0x30),
            max_per_tx: 100,
            max_daily: 150,
            expires_at: 1_000,
            allow_any_recipient: false,
            whitelist: vec![key(0x40)],
        }
    }

    fn session() -> SessionState {
        initialize_session(500, key(0x01), key(0x02), 255, &args()).expect("valid init")
    }

    // ── 初始化 ─────────────────────────────────────────────────────────

    #[test]
    fn initialize_rejects_zero_keys() {
        let mut a = args();
        a.agent = [0u8; 32];
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );

        let mut a = args();
        a.mint = [0u8; 32];
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );

        assert_eq!(
            initialize_session(500, [0u8; 32], key(2), 255, &args()),
            Err(GuardError::InvalidConfig)
        );
        assert_eq!(
            initialize_session(500, key(1), [0u8; 32], 255, &args()),
            Err(GuardError::InvalidConfig)
        );
    }

    #[test]
    fn initialize_rejects_zero_limits_and_bad_expiry() {
        let mut a = args();
        a.max_per_tx = 0;
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );

        let mut a = args();
        a.max_daily = 0;
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );

        let mut a = args();
        a.expires_at = 500;
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );
    }

    #[test]
    fn initialize_rejects_oversized_or_zero_whitelist_entries() {
        let mut a = args();
        a.whitelist = vec![key(0x41); MAX_WHITELIST + 1];
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );

        let mut a = args();
        a.whitelist = vec![[0u8; 32]];
        assert_eq!(
            initialize_session(500, key(1), key(2), 255, &a),
            Err(GuardError::InvalidConfig)
        );
    }

    #[test]
    fn initialize_sets_conservative_defaults() {
        let s = session();
        assert_eq!(s.version, SESSION_VERSION);
        assert_eq!(s.spent_today, 0);
        assert_eq!(s.last_nonce, 0);
        assert!(!s.revoked);
        assert!(!s.frozen);
        assert_eq!(s.issued_at, 500);
        assert_eq!(s.day_index, 500 / SECONDS_PER_DAY);
    }

    // ── 转账核心不变量 ─────────────────────────────────────────────────

    #[test]
    fn execute_transfer_updates_spent_and_nonce() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        let r = execute_transfer(&mut s, 600, agent, 100, 1, key(0x40));
        assert_eq!(r, Ok(()));
        assert_eq!(s.spent_today, 100);
        assert_eq!(s.last_nonce, 1);
    }

    #[test]
    fn execute_rejects_non_agent_signer() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, owner, 10, 1, key(0x40)),
            Err(GuardError::UnauthorizedAgent)
        );
        assert_eq!(
            execute_transfer(&mut s, 600, key(0x99), 10, 1, key(0x40)),
            Err(GuardError::UnauthorizedAgent)
        );
        assert_eq!(s.spent_today, 0);
        assert_eq!(s.last_nonce, 0);
    }

    #[test]
    fn execute_rejects_zero_and_per_tx_over_limit() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 0, 1, key(0x40)),
            Err(GuardError::ZeroAmount)
        );
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 101, 1, key(0x40)),
            Err(GuardError::ExceedsPerTx)
        );
        // 恰好等于单笔上限允许
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 100, 1, key(0x40)),
            Ok(())
        );
    }

    #[test]
    fn execute_enforces_daily_cap_and_no_state_mutation_on_reject() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 100, 1, key(0x40)),
            Ok(())
        );
        assert_eq!(
            execute_transfer(&mut s, 601, agent, 60, 2, key(0x40)),
            Err(GuardError::ExceedsDaily)
        );
        assert_eq!(s.spent_today, 100, "failed transfer must not consume budget");
        assert_eq!(s.last_nonce, 1, "failed transfer must not consume nonce");
    }

    #[test]
    fn execute_resets_daily_bucket_on_utc_day_boundary() {
        let now = SECONDS_PER_DAY * 10 + 10;
        let mut a = args();
        a.expires_at = now + SECONDS_PER_DAY * 2;
        let mut s = initialize_session(now, key(1), key(2), 255, &a).unwrap();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, now + 5, agent, 100, 1, key(0x40)),
            Ok(())
        );
        assert_eq!(
            execute_transfer(&mut s, now + 6, agent, 100, 2, key(0x40)),
            Err(GuardError::ExceedsDaily)
        );
        // 跨日：桶重置，允许新的日额度
        let next_day = now + SECONDS_PER_DAY;
        assert_eq!(
            execute_transfer(&mut s, next_day, agent, 100, 3, key(0x40)),
            Ok(())
        );
        assert_eq!(s.spent_today, 100);
        assert_eq!(s.day_index, next_day / SECONDS_PER_DAY);
    }

    #[test]
    fn execute_rejects_nonce_replay_and_allows_increasing_nonce() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Ok(())
        );
        assert_eq!(
            execute_transfer(&mut s, 601, agent, 10, 1, key(0x40)),
            Err(GuardError::NonceReplay)
        );
        assert_eq!(
            execute_transfer(&mut s, 602, agent, 10, 0, key(0x40)),
            Err(GuardError::NonceReplay)
        );
        assert_eq!(
            execute_transfer(&mut s, 603, agent, 10, 5, key(0x40)),
            Ok(())
        );
        assert_eq!(s.last_nonce, 5);
    }

    #[test]
    fn execute_rejects_expired_not_yet_valid_revoked_and_frozen() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 499, agent, 10, 1, key(0x40)),
            Err(GuardError::NotYetValid)
        );
        assert_eq!(
            execute_transfer(&mut s, 1_001, agent, 10, 1, key(0x40)),
            Err(GuardError::SessionExpired)
        );
        assert_eq!(
            execute_transfer(&mut s, 1_000, agent, 10, 1, key(0x40)),
            Ok(()),
            "expires_at boundary is inclusive"
        );

        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        freeze_session(&mut s, owner).unwrap();
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Err(GuardError::SessionFrozen)
        );
        resume_session(&mut s, owner).unwrap();
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Ok(())
        );

        revoke_session(&mut s, owner).unwrap();
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 2, key(0x40)),
            Err(GuardError::SessionRevoked)
        );
    }

    #[test]
    fn execute_handles_daily_overflow_without_panic() {
        let mut a = args();
        a.max_per_tx = u64::MAX;
        a.max_daily = u64::MAX;
        let mut s = initialize_session(500, key(1), key(2), 255, &a).unwrap();
        let (agent, owner) = (s.agent, s.owner);
        s.spent_today = u64::MAX - 5;
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Err(GuardError::Overflow)
        );
        assert_eq!(s.spent_today, u64::MAX - 5);
    }

    // ── 白名单 fail-closed ─────────────────────────────────────────────

    #[test]
    fn empty_whitelist_denies_all_unless_explicitly_open() {
        let mut a = args();
        a.whitelist = vec![];
        let mut s = initialize_session(500, key(1), key(2), 255, &a).unwrap();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Err(GuardError::RecipientNotAllowed)
        );

        let mut a = args();
        a.whitelist = vec![];
        a.allow_any_recipient = true;
        let mut s = initialize_session(500, key(1), key(2), 255, &a).unwrap();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x99)),
            Ok(())
        );
    }

    #[test]
    fn non_whitelisted_recipient_denied_and_whitelisted_allowed() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x41)),
            Err(GuardError::RecipientNotAllowed)
        );
        assert_eq!(
            execute_transfer(&mut s, 601, agent, 10, 2, key(0x40)),
            Ok(())
        );
    }

    #[test]
    fn corrupted_whitelist_length_fails_closed() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        s.whitelist_len = (MAX_WHITELIST + 1) as u8;
        assert_eq!(
            execute_transfer(&mut s, 600, agent, 10, 1, key(0x40)),
            Err(GuardError::RecipientNotAllowed)
        );
    }

    // ── 管理操作（权限、自提权） ───────────────────────────────────────

    #[test]
    fn agent_cannot_revoke_freeze_resume_or_withdraw() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(
            revoke_session(&mut s, agent),
            Err(GuardError::UnauthorizedOwner)
        );
        assert_eq!(
            freeze_session(&mut s, agent),
            Err(GuardError::UnauthorizedOwner)
        );
        assert_eq!(
            resume_session(&mut s, agent),
            Err(GuardError::UnauthorizedOwner)
        );
        assert_eq!(
            owner_withdraw(&s, agent, 10),
            Err(GuardError::UnauthorizedOwner)
        );
        assert!(!s.revoked && !s.frozen);
    }

    #[test]
    fn owner_lifecycle_freeze_resume_revoke_is_terminal() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(resume_session(&mut s, owner), Err(GuardError::NotFrozen));
        freeze_session(&mut s, owner).unwrap();
        resume_session(&mut s, owner).unwrap();
        revoke_session(&mut s, owner).unwrap();
        assert_eq!(revoke_session(&mut s, owner), Err(GuardError::SessionRevoked));
        assert_eq!(freeze_session(&mut s, owner), Err(GuardError::SessionRevoked));
        assert_eq!(resume_session(&mut s, owner), Err(GuardError::SessionRevoked));
    }

    #[test]
    fn owner_withdraw_requires_positive_amount_and_works_when_inactive() {
        let mut s = session();
        let (agent, owner) = (s.agent, s.owner);
        assert_eq!(owner_withdraw(&s, owner, 0), Err(GuardError::ZeroAmount));
        assert_eq!(owner_withdraw(&s, owner, 10), Ok(()));
        revoke_session(&mut s, owner).unwrap();
        assert_eq!(
            owner_withdraw(&s, owner, 10),
            Ok(()),
            "owner can always recover funds"
        );
    }

    #[test]
    fn session_state_borsh_roundtrip_fits_account_space() {
        let s = session();
        let bytes = borsh::to_vec(&s).unwrap();
        assert!(bytes.len() <= crate::state::SESSION_ACCOUNT_SPACE);
        let decoded = SessionState::try_from_slice(&bytes).unwrap();
        assert_eq!(decoded, s);
    }
}
