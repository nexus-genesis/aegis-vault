//! Aegis Guard (Solana) — Solana Program 入口
//!
//! 目标（任务 5 / P1-4）：为 Solana 路径提供链上硬约束的最后一道防线：
//!   - 每个 session 一个 Program-owned PDA（`["session", session_id]`）；
//!   - 每个 session 一个 PDA token account（`["vault", session_id]`，owner=PDA），
//!     由 Program 以 PDA 签名执行 SPL Token 转账；
//!   - 链上强制单笔/日累计上限、UTC 日桶、白名单（空白名单 fail-closed，
//!     `allow_any_recipient=true` 才显式开放）、过期、撤销/冻结、nonce 单调；
//!   - 只有 owner 可初始化/撤销/冻结/解冻/提取；session agent 不能自提权；
//!   - 与 EVM SmartAccount 一致，链上只验证 ed25519 交易签名，不做 ML-DSA 验签。
//!
//! 验证状态（诚实声明）：
//!   - `src/policy.rs` 的纯逻辑单元测试覆盖策略状态机；
//!   - 本文件通过 `cargo check` 编译检查；
//!   - **未**在 Solana runtime / validator 上做端到端执行测试，**未**部署；
//!     因此对外 `CHAIN_SECURITY_MODEL` 仍保持 `off-chain-soft`，直到 runtime
//!     集成测试与部署评审完成。
//!
//! 部署前必须把 `PLACEHOLDER_PROGRAM_ID` 替换为实际 program keypair 的地址。

#![allow(unexpected_cfgs)]

use borsh::BorshDeserialize;
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::{self, Sysvar},
};

pub mod policy;
pub mod state;

use crate::state::{
    GuardError, GuardInstruction, InitSessionArgs, SessionState, SESSION_ACCOUNT_SPACE,
    SESSION_SEED, TOKEN_ACCOUNT_LEN, VAULT_SEED,
};

// 占位 Program ID（未部署；部署前替换为真实 keypair 地址）。
solana_program::declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

/// classic SPL Token program id。
pub fn spl_token_program_id() -> Pubkey {
    solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
}

impl From<GuardError> for ProgramError {
    fn from(err: GuardError) -> Self {
        ProgramError::Custom(err.code())
    }
}

fn read_session(account: &AccountInfo, program_id: &Pubkey) -> Result<SessionState, ProgramError> {
    if account.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let data = account.try_borrow_data()?;
    if data.len() != SESSION_ACCOUNT_SPACE {
        return Err(ProgramError::InvalidAccountData);
    }
    SessionState::deserialize(&mut &data[..])
        .map_err(|_| ProgramError::InvalidAccountData)
}

fn write_session(account: &AccountInfo, session: &SessionState) -> ProgramResult {
    let bytes = borsh::to_vec(session).map_err(|_| ProgramError::InvalidAccountData)?;
    if bytes.len() > SESSION_ACCOUNT_SPACE {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut data = account.try_borrow_mut_data()?;
    if data.len() != SESSION_ACCOUNT_SPACE {
        return Err(ProgramError::InvalidAccountData);
    }
    data.fill(0);
    data[..bytes.len()].copy_from_slice(&bytes);
    Ok(())
}

/// 解析 classic SPL Token account：校验 owner=token program、状态已初始化，返回 (mint, owner)。
fn parse_token_account(
    account: &AccountInfo,
    token_program: &Pubkey,
) -> Result<(Pubkey, Pubkey), ProgramError> {
    if account.owner != token_program {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    let data = account.try_borrow_data()?;
    if data.len() < TOKEN_ACCOUNT_LEN {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    // SPL Token Account 布局：mint(0..32)、owner(32..64)、amount(64..72)、
    // ...、state(108)。state == 1 表示 Initialized。
    if data[108] != 1 {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    let mut mint = [0u8; 32];
    mint.copy_from_slice(&data[0..32]);
    let mut owner = [0u8; 32];
    owner.copy_from_slice(&data[32..64]);
    Ok((Pubkey::new_from_array(mint), Pubkey::new_from_array(owner)))
}

fn spl_initialize_account_ix(vault: &Pubkey, mint: &Pubkey, owner: &Pubkey) -> Instruction {
    Instruction {
        program_id: spl_token_program_id(),
        accounts: vec![
            AccountMeta::new(*vault, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(sysvar::rent::id(), false),
        ],
        // classic SPL Token InitializeAccount(tag = 1)
        data: vec![1],
    }
}

fn spl_transfer_ix(
    source: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(9);
    data.push(3); // classic SPL Token Transfer(tag = 3)
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: spl_token_program_id(),
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

fn process_initialize(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    args: InitSessionArgs,
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let owner_info = next_account_info(account_iter)?;
    let session_info = next_account_info(account_iter)?;
    let vault_info = next_account_info(account_iter)?;
    let mint_info = next_account_info(account_iter)?;
    let system_program_info = next_account_info(account_iter)?;
    let token_program_info = next_account_info(account_iter)?;
    let rent_info = next_account_info(account_iter)?;

    if !owner_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program_info.key != &system_program::id() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if token_program_info.key != &spl_token_program_id() {
        return Err(GuardError::InvalidTokenProgram.into());
    }
    if rent_info.key != &sysvar::rent::id() {
        return Err(ProgramError::InvalidArgument);
    }
    if session_info.owner == program_id {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let (expected_session, session_bump) =
        Pubkey::find_program_address(&[SESSION_SEED, &args.session_id[..]], program_id);
    if session_info.key != &expected_session {
        return Err(GuardError::InvalidPda.into());
    }
    let (expected_vault, vault_bump) =
        Pubkey::find_program_address(&[VAULT_SEED, &args.session_id[..]], program_id);
    if vault_info.key != &expected_vault {
        return Err(GuardError::InvalidPda.into());
    }

    let now = Clock::get()?.unix_timestamp;
    let session = policy::initialize_session(
        now,
        owner_info.key.to_bytes(),
        expected_vault.to_bytes(),
        session_bump,
        &args,
    )?;

    let rent = Rent::get()?;

    // 1) 创建 session PDA 账户（owner = program id）
    let create_session_ix = system_instruction::create_account(
        owner_info.key,
        session_info.key,
        rent.minimum_balance(SESSION_ACCOUNT_SPACE),
        SESSION_ACCOUNT_SPACE as u64,
        program_id,
    );
    invoke_signed(
        &create_session_ix,
        &[
            owner_info.clone(),
            session_info.clone(),
            system_program_info.clone(),
        ],
        &[&[SESSION_SEED, &args.session_id[..], &[session_bump]]],
    )?;

    // 2) 创建 vault token account（owner = token program，PDA 地址由本 program 签名）
    let create_vault_ix = system_instruction::create_account(
        owner_info.key,
        vault_info.key,
        rent.minimum_balance(TOKEN_ACCOUNT_LEN),
        TOKEN_ACCOUNT_LEN as u64,
        &spl_token_program_id(),
    );
    invoke_signed(
        &create_vault_ix,
        &[
            owner_info.clone(),
            vault_info.clone(),
            system_program_info.clone(),
        ],
        &[&[VAULT_SEED, &args.session_id[..], &[vault_bump]]],
    )?;

    // 3) 初始化 token account，owner（authority）= session PDA
    let init_vault_ix = spl_initialize_account_ix(vault_info.key, mint_info.key, session_info.key);
    invoke(
        &init_vault_ix,
        &[
            vault_info.clone(),
            mint_info.clone(),
            session_info.clone(),
            rent_info.clone(),
            token_program_info.clone(),
        ],
    )?;

    write_session(session_info, &session)?;
    msg!("aegis-guard: session initialized");
    Ok(())
}

fn process_execute(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
    nonce: u64,
    recipient: [u8; 32],
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let agent_info = next_account_info(account_iter)?;
    let session_info = next_account_info(account_iter)?;
    let vault_info = next_account_info(account_iter)?;
    let destination_info = next_account_info(account_iter)?;
    let token_program_info = next_account_info(account_iter)?;

    if !agent_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if token_program_info.key != &spl_token_program_id() {
        return Err(GuardError::InvalidTokenProgram.into());
    }

    let mut session = read_session(session_info, program_id)?;
    if vault_info.key.to_bytes() != session.vault {
        return Err(GuardError::InvalidPda.into());
    }

    // 校验 vault token account：mint 一致、owner = session PDA
    let (vault_mint, vault_owner) = parse_token_account(vault_info, token_program_info.key)?;
    if vault_mint.to_bytes() != session.mint || vault_owner != *session_info.key {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    // 校验目标 token account：mint 一致、owner == 指令声明的 recipient
    let (dest_mint, dest_owner) = parse_token_account(destination_info, token_program_info.key)?;
    if dest_mint.to_bytes() != session.mint || dest_owner.to_bytes() != recipient {
        return Err(GuardError::InvalidTokenAccount.into());
    }

    let now = Clock::get()?.unix_timestamp;
    policy::execute_transfer(
        &mut session,
        now,
        agent_info.key.to_bytes(),
        amount,
        nonce,
        recipient,
    )?;

    let transfer_ix = spl_transfer_ix(
        vault_info.key,
        destination_info.key,
        session_info.key,
        amount,
    );
    invoke_signed(
        &transfer_ix,
        &[
            vault_info.clone(),
            destination_info.clone(),
            session_info.clone(),
            token_program_info.clone(),
        ],
        &[&[SESSION_SEED, &session.session_id[..], &[session.bump]]],
    )?;

    write_session(session_info, &session)?;
    msg!("aegis-guard: transfer executed");
    Ok(())
}

fn process_owner_action(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    action: GuardInstruction,
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let owner_info = next_account_info(account_iter)?;
    let session_info = next_account_info(account_iter)?;

    if !owner_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    let mut session = read_session(session_info, program_id)?;
    let signer = owner_info.key.to_bytes();
    match action {
        GuardInstruction::RevokeSession => policy::revoke_session(&mut session, signer)?,
        GuardInstruction::FreezeSession => policy::freeze_session(&mut session, signer)?,
        GuardInstruction::ResumeSession => policy::resume_session(&mut session, signer)?,
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    write_session(session_info, &session)?;
    Ok(())
}

fn process_owner_withdraw(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let owner_info = next_account_info(account_iter)?;
    let session_info = next_account_info(account_iter)?;
    let vault_info = next_account_info(account_iter)?;
    let destination_info = next_account_info(account_iter)?;
    let token_program_info = next_account_info(account_iter)?;

    if !owner_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if token_program_info.key != &spl_token_program_id() {
        return Err(GuardError::InvalidTokenProgram.into());
    }

    let session = read_session(session_info, program_id)?;
    if vault_info.key.to_bytes() != session.vault {
        return Err(GuardError::InvalidPda.into());
    }
    let (vault_mint, vault_owner) = parse_token_account(vault_info, token_program_info.key)?;
    if vault_mint.to_bytes() != session.mint || vault_owner != *session_info.key {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    let (dest_mint, dest_owner) = parse_token_account(destination_info, token_program_info.key)?;
    if dest_mint.to_bytes() != session.mint || dest_owner != *owner_info.key {
        return Err(GuardError::InvalidTokenAccount.into());
    }

    policy::owner_withdraw(&session, owner_info.key.to_bytes(), amount)?;

    let transfer_ix = spl_transfer_ix(
        vault_info.key,
        destination_info.key,
        session_info.key,
        amount,
    );
    invoke_signed(
        &transfer_ix,
        &[
            vault_info.clone(),
            destination_info.clone(),
            session_info.clone(),
            token_program_info.clone(),
        ],
        &[&[SESSION_SEED, &session.session_id[..], &[session.bump]]],
    )?;
    msg!("aegis-guard: owner withdrew");
    Ok(())
}

/// Program 入口。
pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let instruction = GuardInstruction::try_from_slice(instruction_data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    match instruction {
        GuardInstruction::InitializeSession(args) => {
            process_initialize(program_id, accounts, args)
        }
        GuardInstruction::ExecuteTransfer {
            amount,
            nonce,
            recipient,
        } => process_execute(program_id, accounts, amount, nonce, recipient),
        GuardInstruction::OwnerWithdraw { amount } => {
            process_owner_withdraw(program_id, accounts, amount)
        }
        action @ (GuardInstruction::RevokeSession
        | GuardInstruction::FreezeSession
        | GuardInstruction::ResumeSession) => process_owner_action(program_id, accounts, action),
    }
}

#[cfg(not(feature = "no-entrypoint"))]
entrypoint!(process_instruction);

#[cfg(test)]
mod instruction_tests {
    use super::*;
    use crate::state::{MAX_WHITELIST, SESSION_VERSION};
    use borsh::BorshDeserialize;

    #[test]
    fn session_pda_helpers_are_deterministic() {
        let id = [0x42u8; 32];
        let a = Pubkey::find_program_address(&[SESSION_SEED, &id[..]], &ID);
        let b = Pubkey::find_program_address(&[SESSION_SEED, &id[..]], &ID);
        assert_eq!(a, b);
        let v = Pubkey::find_program_address(&[VAULT_SEED, &id[..]], &ID);
        assert_ne!(a.0, v.0);
    }

    #[test]
    fn instruction_borsh_roundtrip() {
        let args = InitSessionArgs {
            session_id: [1u8; 32],
            agent: [2u8; 32],
            mint: [3u8; 32],
            max_per_tx: 100,
            max_daily: 200,
            expires_at: 1_000,
            allow_any_recipient: false,
            whitelist: vec![[4u8; 32]; MAX_WHITELIST],
        };
        let ix = GuardInstruction::InitializeSession(args);
        let bytes = borsh::to_vec(&ix).unwrap();
        let decoded = GuardInstruction::try_from_slice(&bytes).unwrap();
        assert_eq!(decoded, ix);
        assert_eq!(SESSION_VERSION, 1);
    }

    #[test]
    fn token_account_parsing_is_fail_closed() {
        // 通过真实 AccountInfo 构造较繁琐，这里只验证错误分支的纯函数前提：
        // token program id 与程序占位 id 不同。
        assert_ne!(spl_token_program_id(), ID);
    }
}
