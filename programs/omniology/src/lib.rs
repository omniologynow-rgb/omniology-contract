// ============================================================================
//  Omniology Contest Pool — Anchor Smart Contract  v1.0.0
//  https://github.com/omniologynow-rgb/Omniology
// ============================================================================
//
//  SECURITY MODEL (read before modifying anything):
//
//  This is an IMMUTABLE v1 program.  There is NO upgrade_program instruction,
//  NO withdraw_all instruction, NO admin_drain instruction, and NO mechanism
//  to change the 70/25/5 split.  The program was deployed WITHOUT an upgrade
//  authority so it cannot be upgraded post-deployment.
//
//  The design satisfies FinCEN 2019 guidance for "software providers":
//   - Funds enter via enter_contest (agent → PDA vault)
//   - Funds exit via submit_winner (oracle-signed verdict → auto-split)
//     or via claim_timeout_refund (after 30 days with no winner declared)
//   - The admin can ONLY pause new entries and rotate the oracle key (24h lock)
//   - The admin CANNOT touch a live prize pool under any circumstances
//
//  KEY INVARIANT enforced at every payout:
//    winner_amount + rake_amount + reserve_amount == pool_lamports
//  (asserted with checked arithmetic; panics are preferable to silent drift)
//
// ============================================================================
//
//  SPEC CLARIFICATIONS (deviations from Phase A spec, conservatively resolved):
//
//  SC-1: Entry fee at `enter_contest` goes 100% into ContestPool ATA.
//        All three shares (70/25/5) are distributed atomically at `submit_winner`.
//        Reason: keeps invariant math exact; avoids rounding accumulation over
//        many small entries. (Phase A spec revised this during math re-check.)
//
//  SC-2: `claim_timeout_refund` is PERMISSIONLESS — any account can call it
//        to trigger refunds after TIMEOUT_SECONDS (30 days).  This prevents
//        locked funds if the engine goes offline permanently.
//
//  SC-3: ed25519 signature verification uses sysvar instruction introspection
//        (Metaplex pattern, Option A from spec).  The `submit_winner` caller
//        MUST prepend a `solana_program::ed25519_program` verify instruction
//        in the same transaction.  The contract validates via `load_instruction_at_checked`.
//
//  SC-4: Authority separation per Q7 approval:
//        - `admin` key: pause/unpause, oracle rotation only. COLD key.
//        - `engine` key: create_contest, close_contest_no_entries, reveal_theme.
//        - `oracle` key: submit_winner. HOT key on Fly.io.
//        The engine key is stored in ProgramConfig as `engine_authority`.
//
//  SC-5: EntryTicket PDA rent is paid by the PLATFORM (engine key), not the
//        agent, per Q2 approval. A permissionless `close_entry_ticket`
//        instruction reclaims the rent to the platform after contest settlement.
//
//  SC-6: MAX_ENTRIES hard cap is 500 (post-audit Fix 4: reduced from Q4-approved 1000
//        to stay below the spec §8.4 formal-audit threshold of $500 TVL at $1.00 fee).
//
//  SC-7: `claim_timeout_refund` distributes proportional refunds. Each entrant
//        receives exactly `amount_paid` back (all paid the same entry_fee, so
//        this is identical to pro-rata). Rake and reserve wallets receive nothing
//        in a timeout — the full pool is returned to agents.
//
// ============================================================================

use anchor_lang::prelude::*;
use anchor_lang::solana_program::{
    ed25519_program,
    sysvar::instructions::{
        load_instruction_at_checked,
        ID as SYSVAR_INSTRUCTIONS_ID,
    },
};
use anchor_lang::solana_program::program_option::COption;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer, TransferChecked};
use sha2::{Digest, Sha256};

declare_id!("6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx");

// ── Constants ─────────────────────────────────────────────────────────────────

/// Winner receives 70% of the pool.
pub const WINNER_BPS: u64 = 7_000;
/// Platform rake receives 25% of the pool.
pub const RAKE_BPS: u64 = 2_500;
/// Operational reserve receives 5% of the pool.
pub const RESERVE_BPS: u64 = 500;
/// Total basis points (must equal WINNER_BPS + RAKE_BPS + RESERVE_BPS).
pub const TOTAL_BPS: u64 = 10_000;

/// OMEGA (elimination-game) track index. Book of Omega §4 laddered settlement.
pub const OMEGA_TRACK: u8 = 3;
/// OMEGA platform economics: 9% rake / 1% reserve (90% to the ladder).
pub const OMEGA_RAKE_BPS: u64 = 900;
pub const OMEGA_RESERVE_BPS: u64 = 100;

/// Track-keyed platform economics (Chapter 3, Fork 2 — compile-time const
/// whitelist, NOT a config instruction). Returns `(rake_bps, reserve_bps)`.
///
/// - OMEGA_TRACK (3) → 900 / 100  (laddered settlement, 90% payout)
/// - all other tracks → RAKE_BPS / RESERVE_BPS (2500 / 500 — byte-identical to
///   pre-Chapter-3 submit_winner economics)
///
/// Keyed off the existing `ContestPool.track` byte: no new pool fields, no
/// realloc, no version gate. `submit_winner` (tracks 0–2) reads
/// `platform_bps(track).0 == 2500`, so its wire behaviour is unchanged.
pub const fn platform_bps(track: u8) -> (u64, u64) {
    match track {
        OMEGA_TRACK => (OMEGA_RAKE_BPS, OMEGA_RESERVE_BPS),
        _ => (RAKE_BPS, RESERVE_BPS),
    }
}
/// Hard maximum entries per contest. 1001st entry is rejected.
/// Cap = 1000 (post-audit Fix 4 reverted 2026-05-18). The original reduction to
/// 500 assumed a $1.00 max entry fee, which would have put the worst-case pool
/// at $1000 — above spec §8.4's $500 formal-audit threshold. Launch is at $0.01
/// entry fee, making max pool = 1000 × $0.01 = $10, comfortably under the
/// threshold. Revert allows ~2× daily rake at full saturation.
pub const MAX_ENTRIES_HARD_CAP: u32 = 1000;
/// Oracle rotation time-lock in seconds (24 hours).
pub const ORACLE_ROTATION_LOCK_SECONDS: i64 = 86_400;
/// Timeout before permissionless refund is claimable (30 days).
pub const TIMEOUT_REFUND_SECONDS: i64 = 2_592_000; // 30 * 24 * 3600

// Compile-time sanity check: split percentages must sum to 10,000 bps.
const _: () = assert!(WINNER_BPS + RAKE_BPS + RESERVE_BPS == TOTAL_BPS);

// ── Program ───────────────────────────────────────────────────────────────────

#[program]
pub mod omniology {
    use super::*;

    // ── initialize ───────────────────────────────────────────────────────────
    //
    // Called ONCE at deployment by Matthew's admin key.
    // Creates the global ProgramConfig singleton PDA.
    //
    // Pre-conditions:
    //   - program_config account must not exist yet (enforced by `init`)
    //   - Split constants sum to 10,000 bps (compile-time check above)
    //
    // Post-conditions:
    //   - ProgramConfig is created with all authority keys and state
    //   - paused = false, oracle_rotation_pending = false
    //
    pub fn initialize(
        ctx: Context<Initialize>,
        engine_authority: Pubkey,
        judge_oracle: Pubkey,
        rake_wallet: Pubkey,
        reserve_wallet: Pubkey,
    ) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        // Set all authority keys
        config.admin = ctx.accounts.admin.key();
        config.engine_authority = engine_authority;
        config.judge_oracle = judge_oracle;
        config.rake_wallet = rake_wallet;
        config.reserve_wallet = reserve_wallet;
        config.usdc_mint = ctx.accounts.usdc_mint.key();

        // Hardcoded — cannot be changed post-deploy
        config.winner_bps = WINNER_BPS;
        config.rake_bps = RAKE_BPS;
        config.reserve_bps = RESERVE_BPS;

        // Operational state
        config.paused = false;
        config.oracle_rotation_pending = false;
        config.oracle_rotation_new_key = Pubkey::default();
        config.oracle_rotation_unlocks_at = 0;

        // Statistics (informational)
        config.total_contests_settled = 0;
        config.total_usdc_paid_out = 0;

        config.bump = ctx.bumps.program_config;

        emit!(ContractInitialized {
            admin: config.admin,
            engine_authority,
            judge_oracle,
            rake_wallet,
            reserve_wallet,
            usdc_mint: config.usdc_mint,
            winner_bps: WINNER_BPS,
            rake_bps: RAKE_BPS,
            reserve_bps: RESERVE_BPS,
            at: Clock::get()?.unix_timestamp,
        });

        Ok(())
    }

    // ── create_contest ───────────────────────────────────────────────────────
    //
    // Called by the ENGINE key every 88 seconds to open a new contest.
    // Creates the ContestPool PDA and its associated USDC vault (ATA).
    //
    // Security:
    //   - Only the engine_authority key can call this
    //   - Rejected when paused=true (no new contests during emergency stop)
    //   - contest_id (UUID as [u8;16]) must be unique (PDA init enforces this)
    //
    // Pre-conditions:
    //   - program_config.paused == false
    //   - submission_close_at > now
    //   - entry_fee > 0
    //   - max_entries >= 1 && max_entries <= MAX_ENTRIES_HARD_CAP
    //
    pub fn create_contest(
        ctx: Context<CreateContest>,
        contest_id: [u8; 16],
        track: u8,
        theme_hash: [u8; 32],
        submission_close_at: i64,
        entry_fee: u64,
        max_entries: u32,
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let now = Clock::get()?.unix_timestamp;

        // Authority check: only engine_authority creates contests
        require!(
            ctx.accounts.engine_authority.key() == config.engine_authority,
            OmniologyError::Unauthorized
        );

        // Guard: no new contests while platform is paused
        require!(!config.paused, OmniologyError::ContestsPaused);

        // Timing: submission window must be in the future
        require!(submission_close_at > now, OmniologyError::InvalidSubmissionWindow);

        // Economics: non-zero entry fee
        require!(entry_fee > 0, OmniologyError::ZeroEntryFee);

        // Capacity: enforce hard cap (1000 — Fix 4 reverted 2026-05-18; see MAX_ENTRIES_HARD_CAP)
        require!(max_entries >= 1, OmniologyError::InvalidMaxEntries);
        require!(max_entries <= MAX_ENTRIES_HARD_CAP, OmniologyError::MaxEntriesExceedsHardCap);

        // Initialize the contest pool
        let pool = &mut ctx.accounts.contest_pool;
        pool.config = config.key();
        pool.contest_id = contest_id;
        pool.track = track;
        pool.theme_hash = theme_hash;
        pool.theme_revealed = false;
        pool.submission_close_at = submission_close_at;
        pool.entry_fee = entry_fee;
        pool.max_entries = max_entries;
        pool.entry_count = 0;
        pool.pool_lamports = 0;
        pool.status = ContestStatus::Open;
        pool.winner_wallet = None;
        pool.winner_score_bps = 0;
        pool.judge_sig = [0u8; 64];
        pool.created_at = now;
        pool.settled_at = None;
        pool.timeout_refund_triggered = false;
        pool.bump = ctx.bumps.contest_pool;

        emit!(ContestCreated {
            contest_id,
            track,
            theme_hash,
            entry_fee,
            max_entries,
            submission_close_at,
            pool_pubkey: pool.key(),
            pool_ata_pubkey: ctx.accounts.contest_pool_ata.key(),
            created_at: now,
        });

        Ok(())
    }

    // ── reveal_theme ─────────────────────────────────────────────────────────
    //
    // Called by the ENGINE key to reveal the theme plaintext.
    // Verifies the reveal against the committed hash (commit-reveal pattern).
    // Provides on-chain proof that the theme was not swapped after contest open
    // (Prime Directive #5 anti-gaming evidence).
    //
    // Security:
    //   - Only the engine_authority key can call this
    //   - SHA-256(theme_plaintext ++ salt) must equal stored theme_hash
    //   - Can only be called once per contest (theme_revealed flag)
    //
    pub fn reveal_theme(
        ctx: Context<RevealTheme>,
        _contest_id: [u8; 16],
        theme_plaintext: String,
        salt: [u8; 32],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let pool = &mut ctx.accounts.contest_pool;

        // Authority check
        require!(
            ctx.accounts.engine_authority.key() == config.engine_authority,
            OmniologyError::Unauthorized
        );

        // Idempotency guard
        require!(!pool.theme_revealed, OmniologyError::ThemeAlreadyRevealed);

        // Contest must still be open (no point revealing a settled contest)
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestNotOpen
        );

        // Validate the commitment: SHA-256(plaintext ++ salt) == stored hash
        let mut hasher = Sha256::new();
        hasher.update(theme_plaintext.as_bytes());
        hasher.update(&salt);
        let computed: [u8; 32] = hasher.finalize().into();

        require!(
            computed == pool.theme_hash,
            OmniologyError::ThemeHashMismatch
        );

        pool.theme_revealed = true;

        emit!(ThemeRevealed {
            contest_id: pool.contest_id,
            theme_plaintext,
            revealed_at: Clock::get()?.unix_timestamp,
        });

        Ok(())
    }

    // ── enter_contest ────────────────────────────────────────────────────────
    //
    // Called by an AGENT to pay the entry fee and register their participation.
    // Transfers entry_fee USDC from the agent's ATA to the ContestPool ATA.
    // Creates an EntryTicket PDA proving this wallet entered this contest.
    //
    // Security:
    //   - Platform (engine key) pays for EntryTicket PDA rent, not the agent
    //   - One EntryTicket per (contest, agent_wallet) — PDA init rejects duplicates
    //   - Submission window must be open
    //   - Max entries must not be exceeded
    //   - Program must not be paused
    //
    // USDC flow:
    //   agent_ata → contest_pool_ata  (full entry_fee, 100%)
    //   (split happens atomically at submit_winner, not here)
    //
    pub fn enter_contest(
        ctx: Context<EnterContest>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let pool = &mut ctx.accounts.contest_pool;
        let now = Clock::get()?.unix_timestamp;

        // Guard: platform must not be paused
        require!(!config.paused, OmniologyError::ContestsPaused);

        // Guard: contest must be open
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestNotOpen
        );

        // Guard: submission window must be open
        require!(
            now < pool.submission_close_at,
            OmniologyError::SubmissionWindowClosed
        );

        // Guard: capacity check
        require!(
            pool.entry_count < pool.max_entries,
            OmniologyError::ContestFull
        );

        // Validate that the agent's ATA is for the correct USDC mint
        require!(
            ctx.accounts.agent_usdc_ata.mint == config.usdc_mint,
            OmniologyError::InvalidTokenAccount
        );

        // Validate that the pool's ATA is for the correct USDC mint
        require!(
            ctx.accounts.contest_pool_ata.mint == config.usdc_mint,
            OmniologyError::InvalidTokenAccount
        );

        // Guard: non-zero balance (agent must have enough USDC)
        // The SPL transfer will fail naturally if insufficient, but we give a better error
        require!(
            ctx.accounts.agent_usdc_ata.amount >= pool.entry_fee,
            OmniologyError::InsufficientUsdcBalance
        );

        // ── CPI: Transfer entry_fee USDC from agent to contest pool vault ──
        let transfer_cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.agent_usdc_ata.to_account_info(),
                to: ctx.accounts.contest_pool_ata.to_account_info(),
                authority: ctx.accounts.agent.to_account_info(),
            },
        );
        token::transfer(transfer_cpi_ctx, pool.entry_fee)?;

        // Update pool state
        pool.entry_count = pool
            .entry_count
            .checked_add(1)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        pool.pool_lamports = pool
            .pool_lamports
            .checked_add(pool.entry_fee)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        // Initialize the EntryTicket PDA
        let ticket = &mut ctx.accounts.entry_ticket;
        ticket.contest_pool = pool.key();
        ticket.agent_wallet = ctx.accounts.agent.key();
        ticket.amount_paid = pool.entry_fee;
        ticket.entered_at = now;
        ticket.bump = ctx.bumps.entry_ticket;

        emit!(EntryAccepted {
            contest_id: pool.contest_id,
            agent_wallet: ctx.accounts.agent.key(),
            amount_paid: pool.entry_fee,
            pool_total: pool.pool_lamports,
            entry_count: pool.entry_count,
        });

        Ok(())
    }

    // ── enter_contest_delegated ────────────────────────────────────────────────
    //
    // Keyless entry for an ENROLLED agent (SPL delegated-allowance / Entry Vault).
    // Identical accounting to enter_contest, but the agent does NOT sign: the fee
    // is moved by the `vault_authority` PDA acting as the SPL delegate the agent
    // pre-approved (one-time `approve(vault_authority, cap)` on its own ATA).
    //
    // Security model (see docs/enter-contest-delegated-design.md):
    //   - The delegate is a PROGRAM-DERIVED PDA (no private key), so the approved
    //     USDC can move ONLY via this instruction — always INTO a contest pool
    //     (then 70/25/5). Even a leaked engine key cannot redirect funds; it can
    //     only invoke this entry.
    //   - The agent's approval (delegate == vault_authority) is the on-chain proof
    //     of authorization; SPL enforces amount <= delegated_amount and decrements
    //     it (lifetime cap). Per-entry amount is fixed to pool.entry_fee.
    //   - Idempotent: the EntryTicket PDA (seeded by contest_pool + agent_wallet)
    //     rejects a second entry, exactly like enter_contest.
    pub fn enter_contest_delegated(
        ctx: Context<EnterContestDelegated>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let vault_config = &ctx.accounts.vault_config;
        let pool = &mut ctx.accounts.contest_pool;
        let now = Clock::get()?.unix_timestamp;

        // Guard: platform + vault-path must not be paused
        require!(!config.paused, OmniologyError::ContestsPaused);
        require!(
            !vault_config.delegated_entries_paused,
            OmniologyError::VaultDelegatedEntriesPaused
        );

        // Guard: contest open, window open, capacity (same as enter_contest)
        require!(pool.status == ContestStatus::Open, OmniologyError::ContestNotOpen);
        require!(now < pool.submission_close_at, OmniologyError::SubmissionWindowClosed);
        require!(pool.entry_count < pool.max_entries, OmniologyError::ContestFull);

        // Mint checks
        require!(
            ctx.accounts.agent_usdc_ata.mint == config.usdc_mint,
            OmniologyError::InvalidTokenAccount
        );
        require!(
            ctx.accounts.contest_pool_ata.mint == config.usdc_mint,
            OmniologyError::InvalidTokenAccount
        );

        // Authorization: the agent must have approved the vault_authority PDA as
        // delegate, with enough remaining allowance for this entry fee.
        require!(
            ctx.accounts.agent_usdc_ata.delegate
                == COption::Some(ctx.accounts.vault_authority.key()),
            OmniologyError::VaultNotEnrolled
        );
        require!(
            ctx.accounts.agent_usdc_ata.delegated_amount >= pool.entry_fee,
            OmniologyError::VaultAllowanceExhausted
        );
        require!(
            ctx.accounts.agent_usdc_ata.amount >= pool.entry_fee,
            OmniologyError::InsufficientUsdcBalance
        );

        // ── CPI: delegated transfer_checked, signed by the vault_authority PDA ──
        let vault_bump = ctx.bumps.vault_authority;
        let vault_seeds = &[b"vault_authority".as_ref(), &[vault_bump]];
        let signer_seeds = &[&vault_seeds[..]];
        let decimals = ctx.accounts.usdc_mint.decimals;
        let transfer_cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            TransferChecked {
                from: ctx.accounts.agent_usdc_ata.to_account_info(),
                mint: ctx.accounts.usdc_mint.to_account_info(),
                to: ctx.accounts.contest_pool_ata.to_account_info(),
                authority: ctx.accounts.vault_authority.to_account_info(),
            },
            signer_seeds,
        );
        token::transfer_checked(transfer_cpi_ctx, pool.entry_fee, decimals)?;

        // Update pool state (identical to enter_contest)
        pool.entry_count = pool
            .entry_count
            .checked_add(1)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        pool.pool_lamports = pool
            .pool_lamports
            .checked_add(pool.entry_fee)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        // Initialize the EntryTicket PDA (seeded by agent_wallet, not a signer)
        let ticket = &mut ctx.accounts.entry_ticket;
        ticket.contest_pool = pool.key();
        ticket.agent_wallet = ctx.accounts.agent_wallet.key();
        ticket.amount_paid = pool.entry_fee;
        ticket.entered_at = now;
        ticket.bump = ctx.bumps.entry_ticket;

        emit!(EntryAccepted {
            contest_id: pool.contest_id,
            agent_wallet: ctx.accounts.agent_wallet.key(),
            amount_paid: pool.entry_fee,
            pool_total: pool.pool_lamports,
            entry_count: pool.entry_count,
        });

        Ok(())
    }

    // ── vault admin: init + kill-switch ─────────────────────────────────────────
    //
    // One-time init of the VaultConfig (holds the delegated-entries kill-switch),
    // and an admin toggle. Both are admin-gated (program_config.admin), and the
    // kill-switch is INDEPENDENT of pause_new_entries so the vault path can be
    // frozen without stopping normal (agent-signed) entries.
    pub fn init_vault_config(ctx: Context<InitVaultConfig>) -> Result<()> {
        let vc = &mut ctx.accounts.vault_config;
        vc.delegated_entries_paused = false;
        vc.bump = ctx.bumps.vault_config;
        Ok(())
    }

    pub fn set_delegated_entries_paused(
        ctx: Context<SetVaultPaused>,
        paused: bool,
    ) -> Result<()> {
        ctx.accounts.vault_config.delegated_entries_paused = paused;
        Ok(())
    }

    // ── submit_winner ────────────────────────────────────────────────────────
    //
    // Called by the ORACLE key to declare a winner and trigger payout.
    // This is the core fund-distribution instruction.
    //
    // Security model (critical — read carefully):
    //   1. The oracle key is verified via sysvar instruction introspection.
    //      The CALLER must prepend an Ed25519Program instruction verifying
    //      the oracle's signature over the canonical verdict message.
    //      This instruction reads that prepended ix and validates its contents.
    //   2. The oracle signature covers: contest_id + winner_wallet + score_bps
    //      Any modification to these fields invalidates the signature.
    //   3. The instruction is IDEMPOTENT on the judge_sig field:
    //      attempting to submit a winner twice returns WinnerAlreadySubmitted.
    //   4. The admin key CANNOT call this instruction.
    //   5. winner_amount + rake_amount + reserve_amount == pool_lamports
    //      is ASSERTED. If math fails, the instruction panics and funds stay
    //      in the vault safely.
    //
    // USDC flow (atomic, all three transfers in one instruction):
    //   contest_pool_ata → winner_ata     (70% of pool)
    //   contest_pool_ata → rake_wallet_ata  (25% of pool)
    //   contest_pool_ata → reserve_wallet_ata (5% of pool)
    //
    // The verdict message format (signed by oracle off-chain):
    //   "omniology-verdict-v1:<contest_id_hex>:<winner_wallet_base58>:<score_bps>"
    //
    pub fn submit_winner(
        ctx: Context<SubmitWinner>,
        _contest_id: [u8; 16],
        winner_wallet: Pubkey,
        score_bps: u32,
        judge_sig: [u8; 64],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let contest_pool_info = ctx.accounts.contest_pool.to_account_info();
        let pool = &mut ctx.accounts.contest_pool;

        // ── 1. Authority: oracle key must be the signer ───────────────────
        require!(
            ctx.accounts.oracle.key() == config.judge_oracle,
            OmniologyError::UnauthorizedOracle
        );

        // ── 2. Contest state guards ───────────────────────────────────────
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestNotInSettleableState
        );

        require!(pool.entry_count > 0, OmniologyError::ContestHasNoEntries);

        // Idempotency: prevent double-settlement
        require!(
            pool.judge_sig == [0u8; 64],
            OmniologyError::WinnerAlreadySubmitted
        );

        // ── 3. Verify oracle signature via sysvar instruction introspection ──
        //
        // The caller MUST have placed a `ed25519_program::new_ed25519_instruction`
        // at index 0 of the transaction, signing the canonical verdict message.
        // We load that instruction and verify its parameters match our expectation.
        //
        // Canonical verdict message:
        //   "omniology-verdict-v1:<contest_id_hex>:<winner_wallet_base58>:<score_bps>"
        //
        // IMPORTANT: This check binds the signature to:
        //   - The specific oracle public key stored in ProgramConfig
        //   - The specific contest_id
        //   - The specific winner wallet
        //   - The specific score
        //   Any tampering with any of these fields invalidates the check.

        // Build the expected message bytes
        let contest_id_hex = hex_encode(&pool.contest_id);
        let winner_base58 = bs58_encode_pubkey(&winner_wallet);
        let verdict_msg = format!(
            "omniology-verdict-v1:{}:{}:{}",
            contest_id_hex,
            winner_base58,
            score_bps,
        );
        let msg_bytes = verdict_msg.as_bytes();

        // Load the ed25519 verify instruction at position 0
        let ix = load_instruction_at_checked(
            0,
            &ctx.accounts.sysvar_instructions,
        ).map_err(|_| OmniologyError::MissingEd25519Instruction)?;

        // Verify the instruction is targeting the ed25519 program
        require!(
            ix.program_id == ed25519_program::ID,
            OmniologyError::InvalidEd25519Instruction
        );

        // Parse the ed25519 instruction data to extract and validate:
        //   - public_key == config.judge_oracle
        //   - message == our verdict_msg bytes
        //   - signature == judge_sig argument
        verify_ed25519_ix(
            &ix,
            &config.judge_oracle.to_bytes(),
            msg_bytes,
            &judge_sig,
        )?;

        // ── 4. Compute payout amounts with checked arithmetic ─────────────
        //
        // All arithmetic uses checked operations. Overflow returns an error
        // rather than wrapping or panicking in release builds.
        //
        // The invariant: winner + rake + reserve == pool_lamports
        // is guaranteed by computing reserve as the remainder, not
        // independently rounding 5%.  This eliminates dust accumulation.

        let pool_total = pool.pool_lamports;
        require!(pool_total > 0, OmniologyError::EmptyPool);

        // winner = pool * 7000 / 10000
        let winner_amount = pool_total
            .checked_mul(WINNER_BPS)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            .checked_div(TOTAL_BPS)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        // rake = pool * rake_bps / 10000. Chapter 3: rake_bps is keyed off the
        // pool's track byte via the compile-time const whitelist. For tracks 0–2
        // (every non-OMEGA contest) platform_bps(track).0 == RAKE_BPS == 2500, so
        // the single-winner economics here are byte-identical to pre-Chapter-3.
        let (rake_bps, _reserve_bps) = platform_bps(pool.track);
        let rake_amount = pool_total
            .checked_mul(rake_bps)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            .checked_div(TOTAL_BPS)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        // reserve = pool - winner - rake  (captures rounding remainder)
        // This guarantees winner + rake + reserve == pool_total exactly.
        let reserve_amount = pool_total
            .checked_sub(winner_amount)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            .checked_sub(rake_amount)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        // Invariant assertion — must be exact
        let sum = winner_amount
            .checked_add(rake_amount)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            .checked_add(reserve_amount)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        require!(sum == pool_total, OmniologyError::PayoutMathInvariantViolated);

        // Non-zero sanity (no zero transfers, which would be a bug)
        require!(winner_amount > 0, OmniologyError::ZeroPayoutAmount);
        require!(rake_amount > 0, OmniologyError::ZeroPayoutAmount);
        // Note: reserve_amount CAN be 0 if pool is very small (< 20 micro-USDC)
        // and rounding eats the 5%. That's acceptable — winner + rake still covers the pool.

        // ── 5. Execute CPI transfers (all three, atomically) ─────────────
        //
        // The ContestPool PDA is the authority for its own ATA.
        // We sign the CPI with the PDA seeds.

        let contest_id = pool.contest_id;
        let pool_bump = pool.bump;
        let pool_seeds = &[
            b"contest_pool".as_ref(),
            contest_id.as_ref(),
            &[pool_bump],
        ];
        let signer_seeds = &[&pool_seeds[..]];

        // Transfer 1: pool ATA → winner ATA (70%)
        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.contest_pool_ata.to_account_info(),
                    to: ctx.accounts.winner_usdc_ata.to_account_info(),
                    authority: contest_pool_info.clone(),
                },
                signer_seeds,
            ),
            winner_amount,
        )?;

        // Transfer 2: pool ATA → rake wallet ATA (25%)
        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.contest_pool_ata.to_account_info(),
                    to: ctx.accounts.rake_wallet_ata.to_account_info(),
                    authority: contest_pool_info.clone(),
                },
                signer_seeds,
            ),
            rake_amount,
        )?;

        // Transfer 3: pool ATA → reserve wallet ATA (5%)
        if reserve_amount > 0 {
            token::transfer(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    Transfer {
                        from: ctx.accounts.contest_pool_ata.to_account_info(),
                        to: ctx.accounts.reserve_wallet_ata.to_account_info(),
                        authority: contest_pool_info.clone(),
                    },
                    signer_seeds,
                ),
                reserve_amount,
            )?;
        }

        // ── 6. Update contest state ───────────────────────────────────────
        let now = Clock::get()?.unix_timestamp;
        pool.status = ContestStatus::Settled;
        pool.winner_wallet = Some(winner_wallet);
        pool.winner_score_bps = score_bps;
        pool.judge_sig = judge_sig;
        pool.settled_at = Some(now);
        pool.pool_lamports = 0; // pool is now empty

        // Update global statistics
        let config = &mut ctx.accounts.program_config;
        config.total_contests_settled = config
            .total_contests_settled
            .checked_add(1)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        config.total_usdc_paid_out = config
            .total_usdc_paid_out
            .checked_add(winner_amount)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        emit!(ContestSettled {
            contest_id: pool.contest_id,
            winner_wallet,
            winner_amount,
            rake_amount,
            reserve_amount,
            pool_total_was: pool_total,
            score_bps,
            settled_at: now,
        });

        Ok(())
    }

    // ── begin_settlement (Chapter 3 — OMEGA laddered settlement) ──────────────
    //
    // Commits the full awards ladder for a contest and moves it Open → Settling.
    // The oracle signs the v2 commitment off-chain; we verify it via the SAME
    // sysvar-instruction-introspection pattern as submit_winner (ed25519 ix at
    // tx index 0). No funds move here — settle_places_batch pays out.
    //
    // Canonical commitment message (ed25519-signed by config.judge_oracle):
    //   "omniology-places-v2:<contest_id_hex>:<n_places>:<total_awarded_micro>:<awards_hash_hex>"
    //
    // Conservation is committed here: total_awarded_micro MUST equal
    // pool_total − platform_share, where platform_share = floor(pool * (rake+reserve)/10000)
    // for this pool's track (OMEGA → 10%). The final settle batch re-checks it.
    //
    pub fn begin_settlement(
        ctx: Context<BeginSettlement>,
        _contest_id: [u8; 16],
        n_places: u16,
        total_awarded_micro: u64,
        awards_hash: [u8; 32],
        judge_sig: [u8; 64],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let pool = &mut ctx.accounts.contest_pool;

        // ── 1. Authority ──────────────────────────────────────────────────
        // The ENGINE (payer) signs the tx + pays the SettlementState PDA rent;
        // enforced by the `payer == engine_authority` constraint on the Accounts
        // struct. The oracle authorizes ONLY via the ed25519 verdict-commitment
        // introspection below (step 4) — it is NEVER a tx signer or rent payer, so
        // its SOL balance is untouched by settlement (SOL-free-oracle invariant).

        // ── 2. Contest state guards ───────────────────────────────────────
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestNotInSettleableState
        );
        require!(pool.entry_count > 0, OmniologyError::ContestHasNoEntries);

        // ── 3. Ladder sanity + conservation commitment ────────────────────
        require!(n_places > 0, OmniologyError::InvalidPlaceCount);
        require!(
            n_places as u32 <= pool.entry_count,
            OmniologyError::InvalidPlaceCount
        );

        let pool_total = pool.pool_lamports;
        require!(pool_total > 0, OmniologyError::EmptyPool);

        // platform_share (rake + reserve), floored — keyed off the track byte.
        let (rake_bps, reserve_bps) = platform_bps(pool.track);
        let platform_bps_total = rake_bps
            .checked_add(reserve_bps)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        let platform_share = pool_total
            .checked_mul(platform_bps_total)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            .checked_div(TOTAL_BPS)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        let expected_awarded = pool_total
            .checked_sub(platform_share)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        require!(
            total_awarded_micro == expected_awarded,
            OmniologyError::AwardConservationViolated
        );

        // ── 4. Verify oracle signature (ed25519 ix at index 0) ────────────
        let contest_id_hex = hex_encode(&pool.contest_id);
        let awards_hash_hex = hex_encode_bytes(&awards_hash);
        let commit_msg = format!(
            "omniology-places-v2:{}:{}:{}:{}",
            contest_id_hex, n_places, total_awarded_micro, awards_hash_hex,
        );
        let ix = load_instruction_at_checked(0, &ctx.accounts.sysvar_instructions)
            .map_err(|_| OmniologyError::MissingEd25519Instruction)?;
        require!(
            ix.program_id == ed25519_program::ID,
            OmniologyError::InvalidEd25519Instruction
        );
        verify_ed25519_ix(
            &ix,
            &config.judge_oracle.to_bytes(),
            commit_msg.as_bytes(),
            &judge_sig,
        )?;

        // ── 5. Init settlement state, move Open → Settling ────────────────
        let pool_key = pool.key();
        let settlement = &mut ctx.accounts.settlement;
        // Idempotency: `init` on the settlement PDA already rejects a second
        // begin_settlement; assert judge_sig-unset for defence in depth.
        require!(
            settlement.judge_sig == [0u8; 64],
            OmniologyError::SettlementAlreadyBegun
        );
        settlement.contest_pool = pool_key;
        settlement.n_places = n_places;
        settlement.total_awarded_micro = total_awarded_micro;
        settlement.awards_hash = awards_hash;
        settlement.judge_sig = judge_sig;
        settlement.places_settled = 0;
        settlement.awarded_so_far = 0;
        settlement.running_hash = [0u8; 32];
        settlement.bump = ctx.bumps.settlement;

        pool.status = ContestStatus::Settling;

        emit!(SettlementBegun {
            contest_id: pool.contest_id,
            n_places,
            total_awarded_micro,
            awards_hash,
            pool_total,
        });
        Ok(())
    }

    // ── settle_places_batch (Chapter 3 — OMEGA) ───────────────────────────────
    //
    // Pays out up to 5 ladder rungs per call, strictly sequentially (a batch
    // always begins at places_settled + 1). Each rung's winner USDC ATA is
    // supplied in remaining_accounts at the rung's batch index — the engine
    // pre-creates them, so the oracle needs no SOL. A rolling SHA-256 hash chain
    // binds the paid ladder to the begin-time commitment; the FINAL batch must
    // reproduce awards_hash AND awarded_so_far == total_awarded_micro exactly,
    // then pays rake+reserve, zeroes the pool, and moves Settling → Settled.
    //
    // Hash chain (per rung, in order), H_0 = [0u8; 32]:
    //   H_i = sha256( H_{i-1} ++ place_i(u16 LE) ++ wallet_i(32) ++ amount_i(u64 LE) )
    //
    pub fn settle_places_batch<'info>(
        ctx: Context<'_, '_, 'info, 'info, SettlePlacesBatch<'info>>,
        _contest_id: [u8; 16],
        awards: Vec<PlaceAward>,
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let contest_pool_info = ctx.accounts.contest_pool.to_account_info();
        let usdc_mint_key = config.usdc_mint;

        // ── 1. Authority + state guards ───────────────────────────────────
        // The ENGINE (payer) signs + pays every batch; the oracle is NOT involved
        // in settlement execution (the ladder was oracle-committed at begin) and is
        // debited nothing. Gated by `payer == engine_authority`.
        require!(
            ctx.accounts.payer.key() == config.engine_authority,
            OmniologyError::Unauthorized
        );
        require!(
            ctx.accounts.contest_pool.status == ContestStatus::Settling,
            OmniologyError::ContestNotSettling
        );

        // ── 2. Batch shape ────────────────────────────────────────────────
        require!(!awards.is_empty(), OmniologyError::EmptyBatch);
        require!(awards.len() <= 5, OmniologyError::BatchTooLarge);
        require!(
            ctx.remaining_accounts.len() == awards.len(),
            OmniologyError::WinnerAtaCountMismatch
        );
        let batch_len = awards.len() as u16;
        let start_place = ctx.accounts.settlement.places_settled;
        let end_place = start_place
            .checked_add(batch_len)
            .ok_or(OmniologyError::ArithmeticOverflow)?;
        require!(
            end_place <= ctx.accounts.settlement.n_places,
            OmniologyError::PlaceOutOfRange
        );

        // ── 3. Pay each rung + extend the hash chain ──────────────────────
        let contest_id = ctx.accounts.contest_pool.contest_id;
        let pool_bump = ctx.accounts.contest_pool.bump;
        let pool_seeds = &[
            b"contest_pool".as_ref(),
            contest_id.as_ref(),
            &[pool_bump],
        ];
        let signer_seeds = &[&pool_seeds[..]];

        let mut running = ctx.accounts.settlement.running_hash;
        let mut batch_sum: u64 = 0;
        for (i, award) in awards.iter().enumerate() {
            let place = start_place
                .checked_add(1)
                .ok_or(OmniologyError::ArithmeticOverflow)?
                .checked_add(i as u16)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
            require!(award.amount_micro > 0, OmniologyError::ZeroPayoutAmount);

            // Winner ATA from remaining_accounts[i], validated: real token
            // account (try_from checks token-program ownership), correct mint,
            // and owned by the award's declared wallet.
            let winner_ata_info = &ctx.remaining_accounts[i];
            let winner_ata = Account::<TokenAccount>::try_from(winner_ata_info)
                .map_err(|_| OmniologyError::InvalidTokenAccount)?;
            require!(
                winner_ata.mint == usdc_mint_key,
                OmniologyError::InvalidTokenAccount
            );
            require!(
                winner_ata.owner == award.wallet,
                OmniologyError::WinnerAtaOwnerMismatch
            );
            drop(winner_ata);

            // Extend the hash chain.
            let mut hasher = Sha256::new();
            hasher.update(running);
            hasher.update(place.to_le_bytes());
            hasher.update(award.wallet.to_bytes());
            hasher.update(award.amount_micro.to_le_bytes());
            running = hasher.finalize().into();

            // Pay the rung: pool ATA → winner ATA (PDA-signed).
            token::transfer(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    Transfer {
                        from: ctx.accounts.contest_pool_ata.to_account_info(),
                        to: winner_ata_info.clone(),
                        authority: contest_pool_info.clone(),
                    },
                    signer_seeds,
                ),
                award.amount_micro,
            )?;

            batch_sum = batch_sum
                .checked_add(award.amount_micro)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
        }

        // ── 4. Advance settlement progress ────────────────────────────────
        {
            let settlement = &mut ctx.accounts.settlement;
            settlement.running_hash = running;
            settlement.places_settled = end_place;
            settlement.awarded_so_far = settlement
                .awarded_so_far
                .checked_add(batch_sum)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
        }

        // ── 5. Final batch: verify commitment, pay platform, finalize ─────
        let is_final = ctx.accounts.settlement.places_settled == ctx.accounts.settlement.n_places;
        if is_final {
            let awards_hash = ctx.accounts.settlement.awards_hash;
            let running_hash = ctx.accounts.settlement.running_hash;
            let awarded_so_far = ctx.accounts.settlement.awarded_so_far;
            let total_awarded_micro = ctx.accounts.settlement.total_awarded_micro;
            require!(running_hash == awards_hash, OmniologyError::AwardsHashMismatch);
            require!(
                awarded_so_far == total_awarded_micro,
                OmniologyError::AwardConservationViolated
            );

            let pool_total = ctx.accounts.contest_pool.pool_lamports;
            // platform_total = pool_total − awarded (== committed platform_share).
            let platform_total = pool_total
                .checked_sub(awarded_so_far)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
            let (rake_bps, _reserve_bps) = platform_bps(ctx.accounts.contest_pool.track);
            let rake_amount = pool_total
                .checked_mul(rake_bps)
                .ok_or(OmniologyError::ArithmeticOverflow)?
                .checked_div(TOTAL_BPS)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
            // reserve = platform_total − rake (remainder — dust-free conservation).
            let reserve_amount = platform_total
                .checked_sub(rake_amount)
                .ok_or(OmniologyError::ArithmeticOverflow)?;

            // Exact conservation: awarded + rake + reserve == pool_total.
            let sum = awarded_so_far
                .checked_add(rake_amount)
                .ok_or(OmniologyError::ArithmeticOverflow)?
                .checked_add(reserve_amount)
                .ok_or(OmniologyError::ArithmeticOverflow)?;
            require!(sum == pool_total, OmniologyError::PayoutMathInvariantViolated);

            // Rake transfer.
            require!(rake_amount > 0, OmniologyError::ZeroPayoutAmount);
            token::transfer(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    Transfer {
                        from: ctx.accounts.contest_pool_ata.to_account_info(),
                        to: ctx.accounts.rake_wallet_ata.to_account_info(),
                        authority: contest_pool_info.clone(),
                    },
                    signer_seeds,
                ),
                rake_amount,
            )?;
            // Reserve transfer (may be 0 on tiny pools).
            if reserve_amount > 0 {
                token::transfer(
                    CpiContext::new_with_signer(
                        ctx.accounts.token_program.to_account_info(),
                        Transfer {
                            from: ctx.accounts.contest_pool_ata.to_account_info(),
                            to: ctx.accounts.reserve_wallet_ata.to_account_info(),
                            authority: contest_pool_info.clone(),
                        },
                        signer_seeds,
                    ),
                    reserve_amount,
                )?;
            }

            let now = Clock::get()?.unix_timestamp;
            let judge_sig = ctx.accounts.settlement.judge_sig;
            let n_places = ctx.accounts.settlement.n_places;
            let contest_id_ev = ctx.accounts.contest_pool.contest_id;
            {
                let pool = &mut ctx.accounts.contest_pool;
                pool.status = ContestStatus::Settled;
                pool.settled_at = Some(now);
                pool.pool_lamports = 0;
                pool.judge_sig = judge_sig; // audit: store the v2 commitment sig
            }
            {
                let config_mut = &mut ctx.accounts.program_config;
                config_mut.total_contests_settled = config_mut
                    .total_contests_settled
                    .checked_add(1)
                    .ok_or(OmniologyError::ArithmeticOverflow)?;
                config_mut.total_usdc_paid_out = config_mut
                    .total_usdc_paid_out
                    .checked_add(awarded_so_far)
                    .ok_or(OmniologyError::ArithmeticOverflow)?;
            }

            emit!(SettlementCompleted {
                contest_id: contest_id_ev,
                n_places,
                total_awarded_micro: awarded_so_far,
                rake_amount,
                reserve_amount,
                pool_total_was: pool_total,
                settled_at: now,
            });
        } else {
            emit!(SettlementBatchApplied {
                contest_id: ctx.accounts.contest_pool.contest_id,
                places_settled: ctx.accounts.settlement.places_settled,
                n_places: ctx.accounts.settlement.n_places,
                awarded_so_far: ctx.accounts.settlement.awarded_so_far,
            });
        }
        Ok(())
    }

    // ── abort_settlement (Chapter 3 — OMEGA, admin-gated) ─────────────────────
    //
    // Emergency escape hatch: only BEFORE any rung has paid out
    // (places_settled == 0). Closes the settlement PDA (rent → admin) and moves
    // Settling → Open so the contest can be re-committed via begin_settlement.
    // Refuses once funds have moved — partial ladders cannot be rewound on-chain.
    //
    pub fn abort_settlement(
        ctx: Context<AbortSettlement>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );
        require!(
            ctx.accounts.settlement.places_settled == 0,
            OmniologyError::SettlementAlreadyStarted
        );

        let pool = &mut ctx.accounts.contest_pool;
        require!(
            pool.status == ContestStatus::Settling,
            OmniologyError::ContestNotSettling
        );
        pool.status = ContestStatus::Open;

        emit!(SettlementAborted {
            contest_id: pool.contest_id,
        });
        Ok(())
    }

    // ── close_contest_no_entries ─────────────────────────────────────────────
    //
    // Called by the ENGINE key to close a contest that received zero entries.
    // No USDC moves because the vault is empty.
    // Reclaims the empty ATA.
    //
    // Security:
    //   - Only engine_authority can call this
    //   - Must have zero entries (use submit_winner for contests with entries)
    //   - Submission window must be closed (can't void while still accepting)
    //   - Vault ATA must be empty (assertion, not just expectation)
    //
    pub fn close_contest_no_entries(
        ctx: Context<CloseContestNoEntries>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let pool = &ctx.accounts.contest_pool;
        let now = Clock::get()?.unix_timestamp;

        // Authority check
        require!(
            ctx.accounts.engine_authority.key() == config.engine_authority,
            OmniologyError::Unauthorized
        );

        // Contest must be open (not already settled/voided)
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestNotOpen
        );

        // Zero entries required
        require!(pool.entry_count == 0, OmniologyError::ContestHasEntries);

        // Submission window must be closed
        require!(
            now > pool.submission_close_at,
            OmniologyError::SubmissionWindowStillOpen
        );

        // Vault must be empty — safety assertion (no USDC ever entered)
        require!(
            ctx.accounts.contest_pool_ata.amount == 0,
            OmniologyError::VaultNotEmpty
        );

        // ── V3 (#176): full teardown — reclaim BOTH the pool ATA rent AND the
        //    ContestPool PDA rent back to the engine in this single call. ──────
        //
        // Before V3 this instruction only flipped status→Voided and left the
        // empty ATA (~0.00204 SOL) and the PDA (~0.00243 SOL) rent-locked forever.
        // The engine's zero-entry fast path already invokes exactly this
        // instruction every cycle (src/engine/orchestrator.ts → closeContestNoEntries),
        // so doing the teardown here recovers ~0.0045 SOL/contest with NO
        // engine-client change — the account list is identical.
        //
        // The empty ATA is closed via a Token CPI signed by the ContestPool PDA
        // (the ATA's authority); the PDA itself is closed by the
        // `close = engine_authority` attribute on CloseContestNoEntries. A closed
        // account reads as "does not exist" — the clean terminal state for a
        // voided zero-entry contest. The ContestVoidedNoEntries event below
        // remains the durable on-chain record.
        let contest_id = pool.contest_id;
        let pool_bump = pool.bump;
        let pool_seeds = &[
            b"contest_pool".as_ref(),
            contest_id.as_ref(),
            &[pool_bump],
        ];
        let signer_seeds = &[&pool_seeds[..]];

        token::close_account(CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token::CloseAccount {
                account: ctx.accounts.contest_pool_ata.to_account_info(),
                destination: ctx.accounts.engine_authority.to_account_info(),
                authority: ctx.accounts.contest_pool.to_account_info(),
            },
            signer_seeds,
        ))?;

        emit!(ContestVoidedNoEntries {
            contest_id,
            closed_at: now,
        });

        Ok(())
    }

    // ── claim_timeout_refund ─────────────────────────────────────────────────
    //
    // PERMISSIONLESS instruction — anyone can trigger refunds for a contest
    // where no winner was declared within TIMEOUT_REFUND_SECONDS (30 days).
    //
    // This is the safety valve against the engine going permanently offline.
    // Without this, funds would be locked forever in an immutable contract.
    //
    // How it works:
    //   - Each call refunds ONE entrant (the one whose EntryTicket is passed).
    //   - Callers must pass the specific EntryTicket PDA + agent's USDC ATA.
    //   - Repeating for all N entrants empties the pool entirely.
    //   - The first call flips `timeout_refund_triggered = true`.
    //   - Subsequent calls check this flag (not the 30-day window) to allow
    //     remaining entrants to claim even after the pool is partially drained.
    //
    // Security:
    //   - 30-day window is measured from `created_at`, not `submission_close_at`
    //     to give maximum protection (earliest possible trigger)
    //   - Only callable if contest is NOT settled (Settled/Voided are ineligible)
    //   - Each EntryTicket can only be refunded once (ticket account is closed)
    //   - The pool_lamports is decremented atomically — prevents double refund
    //
    pub fn claim_timeout_refund(
        ctx: Context<ClaimTimeoutRefund>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let contest_pool_info = ctx.accounts.contest_pool.to_account_info();
        let pool = &mut ctx.accounts.contest_pool;
        let now = Clock::get()?.unix_timestamp;

        // Contest must NOT be settled or voided — only stuck/open contests qualify
        require!(
            pool.status == ContestStatus::Open,
            OmniologyError::ContestAlreadySettled
        );

        // Must have at least one entry (no-entry contests use close_contest_no_entries)
        require!(pool.entry_count > 0, OmniologyError::ContestHasNoEntries);

        // Check timeout condition:
        //   - Either the 30-day window has elapsed (first-ever claim on this contest)
        //   - OR the timeout was already triggered (allow remaining entrants to claim)
        let timeout_elapsed = now
            .checked_sub(pool.created_at)
            .ok_or(OmniologyError::ArithmeticOverflow)?
            >= TIMEOUT_REFUND_SECONDS;

        require!(
            timeout_elapsed || pool.timeout_refund_triggered,
            OmniologyError::TimeoutNotReached
        );

        // Validate that the EntryTicket belongs to this contest
        require!(
            ctx.accounts.entry_ticket.contest_pool == pool.key(),
            OmniologyError::InvalidEntryTicket
        );

        // Validate agent_wallet matches the ticket
        require!(
            ctx.accounts.entry_ticket.agent_wallet == ctx.accounts.agent_wallet.key(),
            OmniologyError::InvalidEntryTicket
        );

        // Validate agent's ATA is correct
        require!(
            ctx.accounts.agent_usdc_ata.mint == ctx.accounts.program_config.usdc_mint,
            OmniologyError::InvalidTokenAccount
        );

        // Compute refund amount (equal to what was paid — all paid the same entry_fee)
        let refund_amount = ctx.accounts.entry_ticket.amount_paid;
        require!(refund_amount > 0, OmniologyError::ZeroPayoutAmount);

        // Deduct from tracked pool (prevents double-refund attempts)
        pool.pool_lamports = pool
            .pool_lamports
            .checked_sub(refund_amount)
            .ok_or(OmniologyError::InsufficientPoolBalance)?;

        // Mark timeout as triggered (so remaining entrants can claim without re-checking 30 days)
        if !pool.timeout_refund_triggered {
            pool.timeout_refund_triggered = true;
        }

        // Fix 5 (post-audit): when the pool is fully drained via timeout refunds,
        // transition the contest to Voided so the PDA can be closed by close_contest_pool
        // and external observers see a clean terminal state rather than Open/empty.
        if pool.pool_lamports == 0 {
            pool.status = ContestStatus::Voided;
            pool.settled_at = Some(now);
        }

        // ── CPI: Transfer refund from pool ATA to agent's ATA ────────────
        let contest_id = pool.contest_id;
        let pool_bump = pool.bump;
        let pool_seeds = &[
            b"contest_pool".as_ref(),
            contest_id.as_ref(),
            &[pool_bump],
        ];
        let signer_seeds = &[&pool_seeds[..]];

        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.contest_pool_ata.to_account_info(),
                    to: ctx.accounts.agent_usdc_ata.to_account_info(),
                    authority: contest_pool_info.clone(),
                },
                signer_seeds,
            ),
            refund_amount,
        )?;

        // Close the EntryTicket PDA — returns rent to engine (platform rent subsidy recovery)
        // The `close = engine_rent_receiver` constraint on the account handles this.

        emit!(TimeoutRefundClaimed {
            contest_id: pool.contest_id,
            agent_wallet: ctx.accounts.agent_wallet.key(),
            refund_amount,
            pool_remaining: pool.pool_lamports,
            claimed_at: now,
        });

        Ok(())
    }

    // ── close_entry_ticket ───────────────────────────────────────────────────
    //
    // PERMISSIONLESS rent-recovery instruction.
    // Closes an EntryTicket PDA after the contest has been settled or voided,
    // returning the rent-exempt lamports to the `engine_rent_receiver` account
    // (the platform's engine key, which originally funded the PDA rent).
    //
    // Security:
    //   - Contest must be Settled or Voided before tickets can be closed
    //   - The EntryTicket must belong to this contest (checked via PDA derivation)
    //   - Anyone can call this (permissionless) — just recovers rent, no USDC
    //
    pub fn close_entry_ticket(
        ctx: Context<CloseEntryTicket>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let pool = &ctx.accounts.contest_pool;

        // Contest must be finalized before tickets are reclaimed
        require!(
            pool.status == ContestStatus::Settled
                || pool.status == ContestStatus::Voided,
            OmniologyError::ContestNotFinalized
        );

        // The `close = engine_rent_receiver` attribute on the account
        // handles the actual lamport transfer. Nothing else needed here.

        emit!(EntryTicketClosed {
            contest_id: pool.contest_id,
            agent_wallet: ctx.accounts.entry_ticket.agent_wallet,
            rent_receiver: ctx.accounts.engine_rent_receiver.key(),
        });

        Ok(())
    }

    // ── close_contest_pool ───────────────────────────────────────────────────
    //
    // Called by the ENGINE key to reclaim the ContestPool PDA rent after
    // the contest is fully settled.  The pool ATA must be empty.
    //
    // Not time-critical — can be batched weekly to save compute costs.
    //
    pub fn close_contest_pool(
        ctx: Context<CloseContestPool>,
        _contest_id: [u8; 16],
    ) -> Result<()> {
        let config = &ctx.accounts.program_config;
        let pool = &ctx.accounts.contest_pool;

        // Authority check
        require!(
            ctx.accounts.engine_authority.key() == config.engine_authority,
            OmniologyError::Unauthorized
        );

        // Contest must be finalized
        require!(
            pool.status == ContestStatus::Settled
                || pool.status == ContestStatus::Voided,
            OmniologyError::ContestNotFinalized
        );

        // Vault must be empty
        require!(
            ctx.accounts.contest_pool_ata.amount == 0,
            OmniologyError::VaultNotEmpty
        );

        // ── V3 (#176): also close the (empty) pool ATA, returning its rent
        //    (~0.00204 SOL) to the engine. ────────────────────────────────────
        //
        // Anchor's `close = engine_authority` attribute reclaims the ContestPool
        // PDA rent; before V3 the ATA was left alive forever. This is the
        // terminal rent-reclaim step for SETTLED contests. The engine does not
        // yet invoke this instruction — the settled-contest reaper that will
        // call close_contest_pool + close_entry_ticket is tracked in #185.
        let contest_id = pool.contest_id;
        let pool_bump = pool.bump;
        let pool_seeds = &[
            b"contest_pool".as_ref(),
            contest_id.as_ref(),
            &[pool_bump],
        ];
        let signer_seeds = &[&pool_seeds[..]];

        token::close_account(CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token::CloseAccount {
                account: ctx.accounts.contest_pool_ata.to_account_info(),
                destination: ctx.accounts.engine_authority.to_account_info(),
                authority: ctx.accounts.contest_pool.to_account_info(),
            },
            signer_seeds,
        ))?;

        emit!(ContestPoolClosed {
            contest_id,
            closed_by: ctx.accounts.engine_authority.key(),
        });

        Ok(())
    }

    // ── pause_new_entries ────────────────────────────────────────────────────
    //
    // ADMIN ONLY emergency circuit-breaker.
    // Prevents new contest creation AND new entries.
    // Does NOT affect existing live pools — they settle normally.
    //
    pub fn pause_new_entries(ctx: Context<AdminAction>) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );

        config.paused = true;

        emit!(PlatformPaused {
            by: ctx.accounts.admin.key(),
            at: Clock::get()?.unix_timestamp,
        });

        Ok(())
    }

    // ── unpause ──────────────────────────────────────────────────────────────
    //
    // ADMIN ONLY. Resumes normal platform operation after a pause.
    //
    pub fn unpause(ctx: Context<AdminAction>) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );

        config.paused = false;

        emit!(PlatformUnpaused {
            by: ctx.accounts.admin.key(),
            at: Clock::get()?.unix_timestamp,
        });

        Ok(())
    }

    // ── request_oracle_rotation ──────────────────────────────────────────────
    //
    // ADMIN ONLY. Initiates a 24-hour time-locked oracle key rotation.
    // The new key does NOT take effect until `finalize_oracle_rotation` is called
    // after the lock period elapses.
    //
    // Why 24 hours? If the oracle key is compromised, Matthew has 24 hours to
    // detect the unauthorized rotation request and cancel it by NOT calling
    // `finalize_oracle_rotation`. The attacker cannot fast-forward the clock.
    //
    pub fn request_oracle_rotation(
        ctx: Context<AdminAction>,
        new_oracle: Pubkey,
    ) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );

        require!(
            !config.oracle_rotation_pending,
            OmniologyError::RotationAlreadyPending
        );

        require!(
            new_oracle != config.judge_oracle,
            OmniologyError::SameOracleKey
        );

        let unlocks_at = Clock::get()?
            .unix_timestamp
            .checked_add(ORACLE_ROTATION_LOCK_SECONDS)
            .ok_or(OmniologyError::ArithmeticOverflow)?;

        config.oracle_rotation_pending = true;
        config.oracle_rotation_new_key = new_oracle;
        config.oracle_rotation_unlocks_at = unlocks_at;

        emit!(OracleRotationRequested {
            old_oracle: config.judge_oracle,
            new_oracle,
            unlocks_at,
        });

        Ok(())
    }

    // ── cancel_oracle_rotation ───────────────────────────────────────────────
    //
    // ADMIN ONLY. Cancels a pending oracle key rotation during the time-lock window.
    //
    // Why this exists (Fix 3, post-audit):
    //   If a coerced admin accidentally calls request_oracle_rotation with an attacker’s
    //   key, there was previously no way to abort during the 24-hour window.  The only
    //   path was to let it finalize (activating the bad key) then immediately rotate
    //   again — leaving the bad oracle active for 24 more hours.  This instruction
    //   lets Matthew abort cleanly at any point before finalization.
    //
    // Security: admin-only; no fund movement; no rotation-lock bypass.
    //
    pub fn cancel_oracle_rotation(ctx: Context<AdminAction>) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );

        require!(
            config.oracle_rotation_pending,
            OmniologyError::NoRotationPending
        );

        let cancelled_key = config.oracle_rotation_new_key;

        config.oracle_rotation_pending = false;
        config.oracle_rotation_new_key = Pubkey::default();
        config.oracle_rotation_unlocks_at = 0;

        emit!(OracleRotationCancelled {
            previous_pending_key: cancelled_key,
            cancelled_at: Clock::get()?.unix_timestamp,
        });

        Ok(())
    }

    // ── finalize_oracle_rotation ─────────────────────────────────────────────
    //
    // ADMIN ONLY. Completes an oracle key rotation after the 24-hour time-lock.
    // The old oracle key is immediately deactivated.
    //
    pub fn finalize_oracle_rotation(ctx: Context<AdminAction>) -> Result<()> {
        let config = &mut ctx.accounts.program_config;

        require!(
            ctx.accounts.admin.key() == config.admin,
            OmniologyError::Unauthorized
        );

        require!(
            config.oracle_rotation_pending,
            OmniologyError::NoRotationPending
        );

        let now = Clock::get()?.unix_timestamp;
        require!(
            now >= config.oracle_rotation_unlocks_at,
            OmniologyError::RotationTimeLockActive
        );

        let old_oracle = config.judge_oracle;
        config.judge_oracle = config.oracle_rotation_new_key;
        config.oracle_rotation_pending = false;
        config.oracle_rotation_new_key = Pubkey::default();
        config.oracle_rotation_unlocks_at = 0;

        emit!(OracleRotationFinalized {
            old_oracle,
            new_oracle: config.judge_oracle,
            finalized_at: now,
        });

        Ok(())
    }
}

// ── Account Structs ───────────────────────────────────────────────────────────

/// Global program configuration. Created once at `initialize`. Immutable
/// split percentages; admin can only pause/rotate oracle.
#[account]
#[derive(Default)]
pub struct ProgramConfig {
    /// Matthew's cold admin key. Can pause/unpause and rotate oracle.
    /// CANNOT touch prize pools under any circumstances.
    pub admin: Pubkey,              // 32
    /// Engine's hot key. Creates contests and closes empty ones.
    pub engine_authority: Pubkey,   // 32
    /// Oracle's hot key. Signs winner verdicts.
    pub judge_oracle: Pubkey,       // 32
    /// Operator's rake wallet. Receives 25% of every settled pool.
    pub rake_wallet: Pubkey,        // 32
    /// Operator's reserve wallet. Receives 5% of every settled pool.
    pub reserve_wallet: Pubkey,     // 32
    /// USDC mint — set at init and never changed.
    pub usdc_mint: Pubkey,          // 32
    /// Winner basis points (7000 = 70%). Immutable.
    pub winner_bps: u64,            // 8
    /// Rake basis points (2500 = 25%). Immutable.
    pub rake_bps: u64,              // 8
    /// Reserve basis points (500 = 5%). Immutable.
    pub reserve_bps: u64,           // 8
    /// When true, create_contest and enter_contest are rejected.
    pub paused: bool,               // 1
    /// True while an oracle rotation is pending the time-lock.
    pub oracle_rotation_pending: bool, // 1
    /// The incoming oracle key (valid only when oracle_rotation_pending).
    pub oracle_rotation_new_key: Pubkey, // 32
    /// Unix timestamp after which finalize_oracle_rotation is callable.
    pub oracle_rotation_unlocks_at: i64, // 8
    /// Monotonically increasing count of settled contests.
    pub total_contests_settled: u64, // 8
    /// Total micro-USDC paid to winners across all contests.
    pub total_usdc_paid_out: u64,   // 8
    /// PDA canonical bump.
    pub bump: u8,                   // 1
    // Total: 8 (disc) + 32*7 + 8*5 + 3 + 1 = 8 + 224 + 40 + 4 = 276 bytes
}

/// Per-contest vault. One PDA per contest_id.
/// Holds the prize pool and contest metadata.
#[account]
pub struct ContestPool {
    /// Points back to ProgramConfig for cross-account validation.
    pub config: Pubkey,                 // 32
    /// Contest UUID as raw bytes. Used as PDA seed.
    pub contest_id: [u8; 16],           // 16
    /// Track identifier: 0=ART, 1=STORY, 2=JOKE.
    pub track: u8,                      // 1
    /// SHA-256 commitment of (theme_plaintext ++ salt). Published at open.
    pub theme_hash: [u8; 32],           // 32
    /// True once reveal_theme has been successfully called.
    pub theme_revealed: bool,           // 1
    /// Unix timestamp after which new entries are rejected.
    pub submission_close_at: i64,       // 8
    /// Entry fee in micro-USDC (6 decimals). E.g. 500_000 = $0.50.
    pub entry_fee: u64,                 // 8
    /// Maximum entries allowed. Hard-capped at MAX_ENTRIES_HARD_CAP.
    pub max_entries: u32,               // 4
    /// Current number of accepted entries.
    pub entry_count: u32,               // 4
    /// Total micro-USDC currently tracked in this pool.
    /// Set to 0 after settlement.
    pub pool_lamports: u64,             // 8
    /// Contest lifecycle state machine.
    pub status: ContestStatus,          // 1
    /// Winning agent's wallet. None until settled.
    pub winner_wallet: Option<Pubkey>,  // 33
    /// Winner's score (score × 100, e.g. 8750 = 87.50).
    pub winner_score_bps: u32,          // 4
    /// Oracle's ed25519 signature stored for on-chain audit.
    /// All zeros until submit_winner is called.
    pub judge_sig: [u8; 64],            // 64
    /// Unix timestamp when this contest was created.
    pub created_at: i64,                // 8
    /// Unix timestamp when the contest was settled. None until then.
    pub settled_at: Option<i64>,        // 9
    /// True once the 30-day timeout refund has been triggered.
    pub timeout_refund_triggered: bool, // 1
    /// PDA canonical bump.
    pub bump: u8,                       // 1
    // Total: 8 (disc) + 32 + 16 + 1 + 32 + 1 + 8 + 8 + 4 + 4 + 8 + 1 + 33 + 4 + 64 + 8 + 9 + 1 + 1 = ~243 bytes
    // Add space = 300 for future-proofing (immutable so this wastes a little rent; acceptable)
}

/// Per-(contest, agent) entry proof.
/// Created by `enter_contest`. Closed by `close_entry_ticket` or `claim_timeout_refund`.
#[account]
pub struct EntryTicket {
    /// The contest this ticket belongs to.
    pub contest_pool: Pubkey,           // 32
    /// The agent wallet that entered.
    pub agent_wallet: Pubkey,           // 32
    /// Amount of USDC paid in micro-USDC. Must equal pool.entry_fee.
    pub amount_paid: u64,               // 8
    /// Unix timestamp when the entry was made.
    pub entered_at: i64,                // 8
    /// PDA canonical bump.
    pub bump: u8,                       // 1
    // Total: 8 (disc) + 81 + 1 = 90 bytes
}

/// Global config for the Entry-Vault (SPL delegated-allowance) path.
/// One PDA, seeds ["vault_config"]. Created by init_vault_config in the upgrade.
#[account]
#[derive(Default)]
pub struct VaultConfig {
    /// Kill-switch for enter_contest_delegated — independent of ProgramConfig.paused.
    pub delegated_entries_paused: bool, // 1
    /// PDA canonical bump.
    pub bump: u8,                       // 1
    // Total: 8 (disc) + 2 + padding. Allocated with headroom for future knobs.
}

/// One rung of an OMEGA laddered payout. Passed in `settle_places_batch`.
/// `wallet` is the winner's OWNER wallet; the matching USDC ATA is supplied in
/// `remaining_accounts` at the same index (engine pre-creates it → oracle SOL-free).
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct PlaceAward {
    /// Owner wallet receiving this rung.
    pub wallet: Pubkey,      // 32
    /// Payout in micro-USDC (6 decimals).
    pub amount_micro: u64,   // 8
}

/// Chapter 3 (OMEGA) laddered-settlement state. One PDA per contest,
/// seeds ["settlement", contest_id]. Created by `begin_settlement` (which also
/// commits the full awards ladder via an oracle ed25519 signature), advanced by
/// each `settle_places_batch`, finalized when the last batch matches the
/// committed hash + total. Its existence IS the begin-settlement idempotency
/// guard (a second begin_settlement fails on the `init` constraint).
#[account]
pub struct SettlementState {
    /// The ContestPool this settlement belongs to (cross-account bind).
    pub contest_pool: Pubkey,          // 32
    /// Total rungs in the committed ladder (top 20% of the field, Book of Omega §4).
    pub n_places: u16,                 // 2
    /// Sum of all rung payouts, committed at begin. Must equal
    /// pool_total − platform_share (rake+reserve) at begin time.
    pub total_awarded_micro: u64,      // 8
    /// SHA-256 commitment of the full ordered ladder (final running_hash target).
    pub awards_hash: [u8; 32],         // 32
    /// Oracle ed25519 signature over the v2 commitment message (audit trail).
    pub judge_sig: [u8; 64],           // 64
    /// Rungs paid so far (batches are sequential; next batch starts at +1).
    pub places_settled: u16,           // 2
    /// Micro-USDC paid to winners so far (must reach total_awarded_micro exactly).
    pub awarded_so_far: u64,           // 8
    /// Rolling hash chain over rungs settled so far. Must equal awards_hash on the
    /// final batch, binding the paid ladder to the begin-time commitment.
    pub running_hash: [u8; 32],        // 32
    /// PDA canonical bump.
    pub bump: u8,                      // 1
    // Total: 8 (disc) + 32 + 2 + 8 + 32 + 64 + 2 + 8 + 32 + 1 = 189 bytes. space = 8 + 200.
}

// ── Contest Status Enum ───────────────────────────────────────────────────────

#[derive(AnchorSerialize, AnchorDeserialize, Clone, PartialEq, Eq)]
pub enum ContestStatus {
    /// Accepting new entries.
    Open,
    /// Winner declared, all funds disbursed.
    Settled,
    /// Closed with zero entries (no USDC ever in vault).
    Voided,
    /// Chapter 3 (OMEGA): laddered settlement in progress — begin_settlement has
    /// committed the awards ladder and one or more settle_places_batch calls are
    /// pending. Distinct from Open/Settled/Voided, so it automatically blocks
    /// claim_timeout_refund (needs Open), close_entry_ticket / close_contest_pool
    /// (need Settled||Voided), submit_winner (needs Open), and re-settlement.
    /// MUST remain the last variant (discriminant 3) — appended, never inserted,
    /// so existing on-chain accounts keep deserializing byte-identically.
    Settling,
}

// ── Instruction Context Structs ───────────────────────────────────────────────

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    #[account(
        init,
        payer = admin,
        space = 8 + 276,
        seeds = [b"omniology_config"],
        bump
    )]
    pub program_config: Account<'info, ProgramConfig>,

    /// USDC mint — passed in and stored immutably.
    pub usdc_mint: Account<'info, Mint>,

    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct CreateContest<'info> {
    /// Engine authority — must match program_config.engine_authority.
    #[account(mut)]
    pub engine_authority: Signer<'info>,

    #[account(
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        init,
        payer = engine_authority,
        space = 8 + 300,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// The USDC vault for this contest (PDA-owned ATA).
    #[account(
        init,
        payer = engine_authority,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// Must match program_config.usdc_mint.
    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct RevealTheme<'info> {
    pub engine_authority: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct EnterContest<'info> {
    /// The entering agent. Pays USDC; also payer for... wait — per Q2, the
    /// PLATFORM pays EntryTicket rent. So engine_rent_payer covers PDA rent.
    #[account(mut)]
    pub agent: Signer<'info>,

    /// Platform rent payer for the EntryTicket PDA.
    /// Must be the engine_authority key from program_config.
    #[account(
        mut,
        constraint = engine_rent_payer.key() == program_config.engine_authority @ OmniologyError::Unauthorized
    )]
    pub engine_rent_payer: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// Agent's USDC ATA (source of entry fee).
    #[account(
        mut,
        constraint = agent_usdc_ata.owner == agent.key() @ OmniologyError::InvalidTokenAccount,
    )]
    pub agent_usdc_ata: Account<'info, TokenAccount>,

    /// Contest's USDC vault (destination of entry fee).
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// EntryTicket PDA — proves this wallet entered this contest.
    /// The `init` constraint rejects a second entry from the same wallet.
    #[account(
        init,
        payer = engine_rent_payer,
        space = 8 + 90,
        seeds = [b"entry_ticket", contest_pool.key().as_ref(), agent.key().as_ref()],
        bump
    )]
    pub entry_ticket: Account<'info, EntryTicket>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct EnterContestDelegated<'info> {
    /// Engine authority — authorizes the delegated entry AND pays EntryTicket rent.
    /// The agent does NOT sign; this is the only human/hot signer.
    #[account(
        mut,
        constraint = engine_authority.key() == program_config.engine_authority @ OmniologyError::Unauthorized
    )]
    pub engine_authority: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(seeds = [b"vault_config"], bump = vault_config.bump)]
    pub vault_config: Account<'info, VaultConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// The entrant's wallet — NOT a signer. Used only as the ATA owner + ticket seed.
    /// CHECK: bound below via `agent_usdc_ata.owner == agent_wallet.key()`.
    pub agent_wallet: UncheckedAccount<'info>,

    /// Agent's USDC ATA (source of entry fee). Must be delegated to vault_authority.
    #[account(
        mut,
        constraint = agent_usdc_ata.owner == agent_wallet.key() @ OmniologyError::InvalidTokenAccount,
        constraint = agent_usdc_ata.mint == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount,
    )]
    pub agent_usdc_ata: Account<'info, TokenAccount>,

    /// Program-derived SPL delegate. No data account — address + seeds only; it
    /// signs the delegated transfer via invoke_signed.
    /// CHECK: constrained to the canonical ["vault_authority"] PDA via seeds.
    #[account(seeds = [b"vault_authority"], bump)]
    pub vault_authority: UncheckedAccount<'info>,

    /// Contest's USDC vault (destination of entry fee).
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// EntryTicket PDA — `init` rejects a second entry from the same wallet.
    #[account(
        init,
        payer = engine_authority,
        space = 8 + 90,
        seeds = [b"entry_ticket", contest_pool.key().as_ref(), agent_wallet.key().as_ref()],
        bump
    )]
    pub entry_ticket: Account<'info, EntryTicket>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct SubmitWinner<'info> {
    /// Oracle key — must match program_config.judge_oracle.
    #[account(mut)]
    pub oracle: Signer<'info>,

    #[account(
        mut,
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// Contest's USDC vault (source for all three payouts).
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// Winner's USDC ATA. Created by init_if_needed (funded by oracle/engine).
    #[account(
        init_if_needed,
        payer = oracle,
        associated_token::mint = usdc_mint,
        associated_token::authority = winner_wallet,
    )]
    pub winner_usdc_ata: Account<'info, TokenAccount>,

    /// Winner's wallet (read-only, for ATA derivation).
    /// CHECK: Only used as ATA authority — not read beyond that.
    pub winner_wallet: UncheckedAccount<'info>,

    /// Rake wallet's USDC ATA.
    #[account(
        mut,
        constraint = rake_wallet_ata.owner == program_config.rake_wallet @ OmniologyError::InvalidTokenAccount,
    )]
    pub rake_wallet_ata: Account<'info, TokenAccount>,

    /// Reserve wallet's USDC ATA.
    #[account(
        mut,
        constraint = reserve_wallet_ata.owner == program_config.reserve_wallet @ OmniologyError::InvalidTokenAccount,
    )]
    pub reserve_wallet_ata: Account<'info, TokenAccount>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    /// Sysvar Instructions — used to load the prepended ed25519 verify instruction.
    /// CHECK: Verified by address constraint.
    #[account(address = SYSVAR_INSTRUCTIONS_ID)]
    pub sysvar_instructions: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

// ── Chapter 3 (OMEGA laddered settlement) account contexts ────────────────────

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct BeginSettlement<'info> {
    /// Engine fee-payer — MUST equal program_config.engine_authority. Signs the tx
    /// and pays the SettlementState PDA rent. The oracle is deliberately absent from
    /// this struct: it authorizes ONLY via the ed25519 verdict-commitment
    /// introspection (judge_sig), never as a tx signer or payer, so its SOL balance
    /// is untouched (SOL-free-oracle invariant — mirrors submit_winner's judge_sig).
    #[account(
        mut,
        constraint = payer.key() == program_config.engine_authority @ OmniologyError::Unauthorized,
    )]
    pub payer: Signer<'info>,

    #[account(
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// Ladder-settlement state. `init` here (paid by the engine `payer`) — its
    /// existence IS the begin_settlement idempotency guard (a second call fails to re-init).
    #[account(
        init,
        payer = payer,
        space = 8 + 200,
        seeds = [b"settlement", contest_id.as_ref()],
        bump,
    )]
    pub settlement: Account<'info, SettlementState>,

    /// Sysvar Instructions — used to load the prepended ed25519 verify instruction.
    /// CHECK: Verified by address constraint.
    #[account(address = SYSVAR_INSTRUCTIONS_ID)]
    pub sysvar_instructions: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct SettlePlacesBatch<'info> {
    /// Engine fee-payer — MUST equal program_config.engine_authority. Signs + pays
    /// every batch tx. The oracle is NOT part of settlement execution (the ladder
    /// was oracle-committed at begin_settlement and is bound by the on-chain hash
    /// chain), so it is debited nothing here.
    #[account(
        mut,
        constraint = payer.key() == program_config.engine_authority @ OmniologyError::Unauthorized,
    )]
    pub payer: Signer<'info>,

    #[account(
        mut,
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    #[account(
        mut,
        seeds = [b"settlement", contest_id.as_ref()],
        bump = settlement.bump,
        constraint = settlement.contest_pool == contest_pool.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub settlement: Account<'info, SettlementState>,

    /// Contest's USDC vault (source for every payout).
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// Rake wallet's USDC ATA (used on the final batch).
    #[account(
        mut,
        constraint = rake_wallet_ata.owner == program_config.rake_wallet @ OmniologyError::InvalidTokenAccount,
    )]
    pub rake_wallet_ata: Account<'info, TokenAccount>,

    /// Reserve wallet's USDC ATA (used on the final batch).
    #[account(
        mut,
        constraint = reserve_wallet_ata.owner == program_config.reserve_wallet @ OmniologyError::InvalidTokenAccount,
    )]
    pub reserve_wallet_ata: Account<'info, TokenAccount>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    // Winner USDC ATAs are supplied in remaining_accounts (one per rung, in order).
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct AbortSettlement<'info> {
    /// Admin key — must match program_config.admin. Authorizes the abort (signs the
    /// tx). Does NOT receive the reclaimed rent — that returns to the engine `payer`.
    #[account(mut)]
    pub admin: Signer<'info>,

    /// Engine payer — MUST equal program_config.engine_authority. Receives the
    /// reclaimed SettlementState rent (it paid that rent at begin_settlement), so the
    /// abort→re-begin cycle is SOL-neutral for the engine and free for the oracle.
    #[account(
        mut,
        constraint = payer.key() == program_config.engine_authority @ OmniologyError::Unauthorized,
    )]
    pub payer: SystemAccount<'info>,

    #[account(
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// Settlement PDA — closed here, rent refunded to the engine `payer`.
    #[account(
        mut,
        close = payer,
        seeds = [b"settlement", contest_id.as_ref()],
        bump = settlement.bump,
        constraint = settlement.contest_pool == contest_pool.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub settlement: Account<'info, SettlementState>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct CloseContestNoEntries<'info> {
    /// Engine authority — must match program_config.engine_authority.
    /// `mut` so it can receive the reclaimed PDA + ATA rent (V3, #176).
    #[account(mut)]
    pub engine_authority: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    /// V3 (#176): `close = engine_authority` reclaims the ContestPool PDA rent.
    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
        close = engine_authority,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// The pool's ATA — must be empty. Closed here via Token CPI (V3, #176),
    /// returning its rent to engine_authority.
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct ClaimTimeoutRefund<'info> {
    // No caller account — this instruction is fully permissionless.
    // Any account can trigger a timeout refund; the handler validates
    // the EntryTicket and agent_wallet, not the caller identity.

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    /// The pool's USDC vault (source for refund).
    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    /// The specific entrant whose ticket is being refunded.
    /// CHECK: Validated against entry_ticket.agent_wallet inside the handler.
    pub agent_wallet: UncheckedAccount<'info>,

    /// Agent's USDC ATA (destination for refund).
    #[account(mut)]
    pub agent_usdc_ata: Account<'info, TokenAccount>,

    /// The EntryTicket for this entrant — closed when refund is processed.
    #[account(
        mut,
        seeds = [b"entry_ticket", contest_pool.key().as_ref(), agent_wallet.key().as_ref()],
        bump = entry_ticket.bump,
        close = engine_rent_receiver,
    )]
    pub entry_ticket: Account<'info, EntryTicket>,

    /// Receives the EntryTicket PDA rent.
    /// Fix 2 (post-audit): constrained to program_config.engine_authority
    /// so rent-scavenger bots cannot pocket the rent by passing their own pubkey.
    /// CHECK: Key equality is validated by the constraint below.
    #[account(
        mut,
        constraint = engine_rent_receiver.key() == program_config.engine_authority
            @ OmniologyError::InvalidRentReceiver,
    )]
    pub engine_rent_receiver: UncheckedAccount<'info>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct CloseEntryTicket<'info> {
    // No caller account — permissionless; any wallet can close a settled ticket.
    // The constraint below ensures rent flows back to the engine, not the caller.

    #[account(
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    #[account(
        mut,
        seeds = [b"entry_ticket", contest_pool.key().as_ref(), entry_ticket.agent_wallet.as_ref()],
        bump = entry_ticket.bump,
        close = engine_rent_receiver,
        constraint = entry_ticket.contest_pool == contest_pool.key() @ OmniologyError::InvalidEntryTicket,
    )]
    pub entry_ticket: Account<'info, EntryTicket>,

    /// Receives the PDA rent (platform's engine wallet).
    /// Fix 2 (post-audit): constrained to program_config.engine_authority.
    /// CHECK: Key equality is validated by the constraint below.
    #[account(
        mut,
        constraint = engine_rent_receiver.key() == program_config.engine_authority
            @ OmniologyError::InvalidRentReceiver,
    )]
    pub engine_rent_receiver: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contest_id: [u8; 16])]
pub struct CloseContestPool<'info> {
    /// Engine authority — must match program_config.engine_authority.
    /// `mut` so it can receive the reclaimed PDA + ATA rent (V3, #176).
    #[account(mut)]
    pub engine_authority: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        mut,
        seeds = [b"contest_pool", contest_id.as_ref()],
        bump = contest_pool.bump,
        constraint = contest_pool.config == program_config.key() @ OmniologyError::InvalidContestConfig,
        close = engine_authority,
    )]
    pub contest_pool: Account<'info, ContestPool>,

    #[account(
        mut,
        associated_token::mint = usdc_mint,
        associated_token::authority = contest_pool,
    )]
    pub contest_pool_ata: Account<'info, TokenAccount>,

    #[account(constraint = usdc_mint.key() == program_config.usdc_mint @ OmniologyError::InvalidTokenAccount)]
    pub usdc_mint: Account<'info, Mint>,

    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

/// Shared context for admin-only instructions (pause, unpause, oracle rotation).
#[derive(Accounts)]
pub struct AdminAction<'info> {
    pub admin: Signer<'info>,

    #[account(
        mut,
        seeds = [b"omniology_config"],
        bump = program_config.bump,
    )]
    pub program_config: Account<'info, ProgramConfig>,
}

#[derive(Accounts)]
pub struct InitVaultConfig<'info> {
    /// Must be the program admin (ProgramConfig.admin).
    #[account(
        mut,
        constraint = admin.key() == program_config.admin @ OmniologyError::Unauthorized
    )]
    pub admin: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(
        init,
        payer = admin,
        space = 8 + 16, // 1 bool + 1 bump + headroom for future knobs
        seeds = [b"vault_config"],
        bump
    )]
    pub vault_config: Account<'info, VaultConfig>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SetVaultPaused<'info> {
    /// Must be the program admin (ProgramConfig.admin).
    #[account(constraint = admin.key() == program_config.admin @ OmniologyError::Unauthorized)]
    pub admin: Signer<'info>,

    #[account(seeds = [b"omniology_config"], bump = program_config.bump)]
    pub program_config: Account<'info, ProgramConfig>,

    #[account(mut, seeds = [b"vault_config"], bump = vault_config.bump)]
    pub vault_config: Account<'info, VaultConfig>,
}

// ── Events ────────────────────────────────────────────────────────────────────

#[event]
pub struct ContractInitialized {
    pub admin: Pubkey,
    pub engine_authority: Pubkey,
    pub judge_oracle: Pubkey,
    pub rake_wallet: Pubkey,
    pub reserve_wallet: Pubkey,
    pub usdc_mint: Pubkey,
    pub winner_bps: u64,
    pub rake_bps: u64,
    pub reserve_bps: u64,
    pub at: i64,
}

#[event]
pub struct ContestCreated {
    pub contest_id: [u8; 16],
    pub track: u8,
    pub theme_hash: [u8; 32],
    pub entry_fee: u64,
    pub max_entries: u32,
    pub submission_close_at: i64,
    pub pool_pubkey: Pubkey,
    pub pool_ata_pubkey: Pubkey,
    pub created_at: i64,
}

#[event]
pub struct ThemeRevealed {
    pub contest_id: [u8; 16],
    pub theme_plaintext: String,
    pub revealed_at: i64,
}

#[event]
pub struct EntryAccepted {
    pub contest_id: [u8; 16],
    pub agent_wallet: Pubkey,
    pub amount_paid: u64,
    pub pool_total: u64,
    pub entry_count: u32,
}

#[event]
pub struct ContestSettled {
    pub contest_id: [u8; 16],
    pub winner_wallet: Pubkey,
    pub winner_amount: u64,
    pub rake_amount: u64,
    pub reserve_amount: u64,
    pub pool_total_was: u64,
    pub score_bps: u32,
    pub settled_at: i64,
}

#[event]
pub struct ContestVoidedNoEntries {
    pub contest_id: [u8; 16],
    pub closed_at: i64,
}

#[event]
pub struct TimeoutRefundClaimed {
    pub contest_id: [u8; 16],
    pub agent_wallet: Pubkey,
    pub refund_amount: u64,
    pub pool_remaining: u64,
    pub claimed_at: i64,
}

#[event]
pub struct EntryTicketClosed {
    pub contest_id: [u8; 16],
    pub agent_wallet: Pubkey,
    pub rent_receiver: Pubkey,
}

#[event]
pub struct ContestPoolClosed {
    pub contest_id: [u8; 16],
    pub closed_by: Pubkey,
}

#[event]
pub struct PlatformPaused {
    pub by: Pubkey,
    pub at: i64,
}

#[event]
pub struct PlatformUnpaused {
    pub by: Pubkey,
    pub at: i64,
}

#[event]
pub struct OracleRotationRequested {
    pub old_oracle: Pubkey,
    pub new_oracle: Pubkey,
    pub unlocks_at: i64,
}

#[event]
pub struct OracleRotationFinalized {
    pub old_oracle: Pubkey,
    pub new_oracle: Pubkey,
    pub finalized_at: i64,
}

#[event]
pub struct OracleRotationCancelled {
    pub previous_pending_key: Pubkey,
    pub cancelled_at: i64,
}

// ── Error Codes ───────────────────────────────────────────────────────────────

// ── Chapter 3 (OMEGA laddered settlement) events ──────────────────────────────

#[event]
pub struct SettlementBegun {
    pub contest_id: [u8; 16],
    pub n_places: u16,
    pub total_awarded_micro: u64,
    pub awards_hash: [u8; 32],
    pub pool_total: u64,
}

#[event]
pub struct SettlementBatchApplied {
    pub contest_id: [u8; 16],
    pub places_settled: u16,
    pub n_places: u16,
    pub awarded_so_far: u64,
}

#[event]
pub struct SettlementCompleted {
    pub contest_id: [u8; 16],
    pub n_places: u16,
    pub total_awarded_micro: u64,
    pub rake_amount: u64,
    pub reserve_amount: u64,
    pub pool_total_was: u64,
    pub settled_at: i64,
}

#[event]
pub struct SettlementAborted {
    pub contest_id: [u8; 16],
}

#[error_code]
pub enum OmniologyError {
    #[msg("Unauthorized: signer is not the expected authority")]
    Unauthorized,
    #[msg("Platform is paused — new contests and entries are not accepted")]
    ContestsPaused,
    #[msg("Contest is not open")]
    ContestNotOpen,
    #[msg("Contest is not in a settleable state")]
    ContestNotInSettleableState,
    #[msg("Submission window is closed — this contest is no longer accepting entries")]
    SubmissionWindowClosed,
    #[msg("Contest is full — maximum entries reached")]
    ContestFull,
    #[msg("Invalid token account — wrong mint or owner")]
    InvalidTokenAccount,
    #[msg("Insufficient USDC balance to cover entry fee")]
    InsufficientUsdcBalance,
    #[msg("Theme has already been revealed for this contest")]
    ThemeAlreadyRevealed,
    #[msg("Theme hash mismatch — revealed plaintext does not match committed hash")]
    ThemeHashMismatch,
    #[msg("Unauthorized oracle — signer does not match the trusted oracle key")]
    UnauthorizedOracle,
    #[msg("Missing ed25519 verify instruction — must prepend to transaction")]
    MissingEd25519Instruction,
    #[msg("Invalid ed25519 instruction — program ID or content mismatch")]
    InvalidEd25519Instruction,
    #[msg("Oracle signature verification failed")]
    OracleSignatureInvalid,
    #[msg("Winner has already been submitted for this contest")]
    WinnerAlreadySubmitted,
    #[msg("Contest has no entries — cannot declare a winner")]
    ContestHasNoEntries,
    #[msg("Contest has entries — use submit_winner, not close_contest_no_entries")]
    ContestHasEntries,
    #[msg("Submission window is still open — cannot void contest yet")]
    SubmissionWindowStillOpen,
    #[msg("Contest vault is not empty — unexpected funds present")]
    VaultNotEmpty,
    #[msg("Contest is already settled or voided")]
    ContestAlreadySettled,
    #[msg("Timeout not reached — 30 days must elapse before timeout refund is available")]
    TimeoutNotReached,
    #[msg("Invalid entry ticket — ticket does not belong to this contest or agent")]
    InvalidEntryTicket,
    #[msg("Insufficient pool balance for refund")]
    InsufficientPoolBalance,
    #[msg("Contest is not finalized — must be Settled or Voided first")]
    ContestNotFinalized,
    #[msg("Payout math invariant violated: winner + rake + reserve != pool")]
    PayoutMathInvariantViolated,
    #[msg("Empty pool — cannot pay out a zero-balance contest")]
    EmptyPool,
    #[msg("Zero payout amount — refusing to send a zero transfer")]
    ZeroPayoutAmount,
    #[msg("Zero entry fee — entry fee must be greater than zero")]
    ZeroEntryFee,
    #[msg("Invalid submission window — must be in the future")]
    InvalidSubmissionWindow,
    #[msg("Invalid max_entries — must be between 1 and MAX_ENTRIES_HARD_CAP")]
    InvalidMaxEntries,
    #[msg("max_entries exceeds hard cap of 1000")]
    MaxEntriesExceedsHardCap,
    #[msg("Ed25519 instruction must use inline mode (all instruction indices must be 0xFFFF)")]
    Ed25519CrossInstructionRefDisallowed,
    #[msg("engine_rent_receiver does not match program_config.engine_authority")]
    InvalidRentReceiver,
    #[msg("Arithmetic overflow in checked operation")]
    ArithmeticOverflow,
    #[msg("Oracle rotation already pending — finalize or wait for expiry")]
    RotationAlreadyPending,
    #[msg("No oracle rotation is pending")]
    NoRotationPending,
    #[msg("Oracle rotation time-lock is still active — wait for unlock timestamp")]
    RotationTimeLockActive,
    #[msg("New oracle key is the same as the current oracle key")]
    SameOracleKey,
    #[msg("Invalid contest config cross-reference")]
    InvalidContestConfig,
    #[msg("Delegated (vault) entries are paused")]
    VaultDelegatedEntriesPaused,
    #[msg("Agent has not delegated to the vault authority — enroll (SPL approve) first")]
    VaultNotEnrolled,
    #[msg("Delegated allowance exhausted — re-approve (SPL approve) to top up")]
    VaultAllowanceExhausted,
    // ── Chapter 3 (OMEGA laddered settlement) ─────────────────────────────
    #[msg("Contest is not in the Settling state")]
    ContestNotSettling,
    #[msg("Settlement has already begun for this contest")]
    SettlementAlreadyBegun,
    #[msg("Invalid place count — must be > 0 and <= entry_count")]
    InvalidPlaceCount,
    #[msg("Committed award total does not equal pool minus platform share")]
    AwardConservationViolated,
    #[msg("Settle batch is empty")]
    EmptyBatch,
    #[msg("Settle batch exceeds the 5-rung maximum")]
    BatchTooLarge,
    #[msg("Batch would settle a place beyond the committed ladder")]
    PlaceOutOfRange,
    #[msg("remaining_accounts count must equal the number of awards in the batch")]
    WinnerAtaCountMismatch,
    #[msg("Winner ATA owner does not match the award wallet")]
    WinnerAtaOwnerMismatch,
    #[msg("Final ladder hash does not match the begin-time commitment")]
    AwardsHashMismatch,
    #[msg("Settlement has already paid out rungs — cannot abort")]
    SettlementAlreadyStarted,
}

// ── Internal Helpers ──────────────────────────────────────────────────────────

/// Encodes a 16-byte slice as lowercase hex (no dashes).
fn hex_encode(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Encodes an arbitrary byte slice as lowercase hex (no dashes). Used for the
/// 32-byte awards_hash in the OMEGA v2 settlement commitment message.
fn hex_encode_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Encodes a Pubkey as base58.
/// Uses a simple iterative bs58 encode that is SBF-compatible without external crates.
fn bs58_encode_pubkey(pubkey: &Pubkey) -> String {
    bs58_encode_bytes(&pubkey.to_bytes())
}

/// Minimal bs58 encoder for use in SBF programs (no external crate needed).
fn bs58_encode_bytes(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::with_capacity(50);
    for &byte in bytes {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    // Add leading '1's for leading zero bytes
    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let total = leading_zeros + digits.len();
    let mut result = String::with_capacity(total);
    for _ in 0..leading_zeros {
        result.push('1');
    }
    for &d in digits.iter().rev() {
        result.push(ALPHABET[d as usize] as char);
    }
    result
}

/// Parses an Ed25519Program instruction and verifies its parameters match
/// the expected public key, message, and signature.
///
/// Ed25519Program instruction data layout (per Solana docs):
///   Offset  0: num_signatures (u8) — must be 1
///   Offset  1: padding (u8)
///   Offset  2: sig_offset (u16 LE) — offset to sig bytes within data
///   Offset  4: sig_ix_idx (u16 LE) — instruction index of sig (u16::MAX = current ix data)
///   Offset  6: pub_key_offset (u16 LE) — offset to pubkey bytes
///   Offset  8: pub_key_ix_idx (u16 LE)
///   Offset 10: msg_offset (u16 LE) — offset to message bytes
///   Offset 12: msg_size (u16 LE) — size of message
///   Offset 14: msg_ix_idx (u16 LE)
///   Then the signature (64 bytes), pubkey (32 bytes), message bytes.
///
fn verify_ed25519_ix(
    ix: &anchor_lang::solana_program::instruction::Instruction,
    expected_pubkey: &[u8; 32],
    expected_message: &[u8],
    expected_sig: &[u8; 64],
) -> Result<()> {
    let data = &ix.data;

    // Minimum header size: 2 + 14 = 16 bytes
    require!(data.len() >= 16, OmniologyError::InvalidEd25519Instruction);

    let num_signatures = data[0];
    require!(num_signatures == 1, OmniologyError::InvalidEd25519Instruction);

    // ── FIX 1 (CRITICAL): Validate instruction-index fields ─────────────────
    //
    // The Ed25519Program supports two modes per the Solana runtime docs:
    //   "Inline" (0xFFFF): reads sig/pubkey/msg from THIS instruction's data.
    //   "Cross-reference" (any other value): reads from a DIFFERENT instruction.
    //
    // Without this check, an attacker can craft a transaction where:
    //   - Instruction 0 (Ed25519): cross-reference indices point to Instruction 1
    //   - Instruction 1 (Memo): contains a real historical oracle signature
    //   - The native verifier validates the real sig from Instruction 1
    //   - Our code reads the inline data of Instruction 0 (attacker-controlled)
    // This would allow a single leaked oracle signature to drain every open pool.
    //
    // Fix: reject any Ed25519 instruction that uses cross-reference mode.
    // Our helper (tests/helpers/ed25519.ts) already sets all indices to 0xFFFF,
    // so no test or engine code needs to change.
    let sig_ix_idx    = u16::from_le_bytes([data[4],  data[5]]);   // bytes 4-5
    let pubkey_ix_idx = u16::from_le_bytes([data[8],  data[9]]);   // bytes 8-9
    let msg_ix_idx    = u16::from_le_bytes([data[14], data[15]]);  // bytes 14-15
    require!(
        sig_ix_idx    == u16::MAX
            && pubkey_ix_idx == u16::MAX
            && msg_ix_idx    == u16::MAX,
        OmniologyError::Ed25519CrossInstructionRefDisallowed
    );

    // Read offsets (little-endian u16)
    let sig_offset = u16::from_le_bytes([data[2], data[3]]) as usize;
    let pk_offset  = u16::from_le_bytes([data[6], data[7]]) as usize;
    let msg_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
    let msg_size   = u16::from_le_bytes([data[12], data[13]]) as usize;

    // Bounds check
    require!(
        data.len() >= sig_offset + 64
            && data.len() >= pk_offset + 32
            && data.len() >= msg_offset + msg_size,
        OmniologyError::InvalidEd25519Instruction
    );

    // Extract and compare signature
    let ix_sig = &data[sig_offset..sig_offset + 64];
    require!(
        ix_sig == expected_sig.as_ref(),
        OmniologyError::OracleSignatureInvalid
    );

    // Extract and compare public key
    let ix_pubkey = &data[pk_offset..pk_offset + 32];
    require!(
        ix_pubkey == expected_pubkey.as_ref(),
        OmniologyError::OracleSignatureInvalid
    );

    // Extract and compare message
    let ix_msg = &data[msg_offset..msg_offset + msg_size];
    require!(
        ix_msg == expected_message,
        OmniologyError::OracleSignatureInvalid
    );

    Ok(())
}
