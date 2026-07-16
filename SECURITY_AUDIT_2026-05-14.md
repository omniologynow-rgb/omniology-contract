> ## ✅ STATUS: All findings resolved before mainnet deployment
>
> **All actionable findings (F1–F9) below were resolved or consciously
> accepted before the program was deployed to Solana mainnet.** The exploit
> narratives in this document describe **pre-fix vulnerabilities on a codebase
> that no longer runs**. In particular, the one CRITICAL finding (F1) was fixed
> and verified before any mainnet deployment.
>
> This report is published verbatim (aside from removing a local filesystem
> path) as a point-in-time record of the pre-mainnet security review. For the
> current resolution status of every finding, see
> [`SECURITY.md`](SECURITY.md). For the live program, see
> [Solscan](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx).
>
> — *Published as part of Omniology's smart-contract transparency release.*

---

# Omniology Smart Contract — Line-by-Line Audit

**Date:** 2026-05-14
**Auditor:** Claude Opus 4.7 (read-only audit, second pass after the toolchain session that got `anchor test` to 30/33 passing)
**Subject:** `programs/omniology/src/lib.rs` (1,841 lines) at the repository root
**Spec under audit:** `omniology_smart_contract_spec.md` Phase A
**Build/test state:** `anchor build --skip-lint` clean; `anchor test --skip-lint` reports 30/33 passing (the 3 failures are independent test/contract design conflicts, not contract bugs — see Tier 2 §F4).

> **⚠️ Scope of this audit.** This is a careful single-reviewer pass, not a substitute for a professional Solana audit by Halborn / OtterSec / Neodyme. Per spec §8.4 the formal-audit threshold is "single-day USDC flow > $1,000" or "TVL > $500". This document is meant to (a) get Matthew clear-eyed visibility into the residual risk before mainnet, (b) catch the high-impact bugs that any independent reviewer would also flag, and (c) drive the pre-deployment fix list. It is **not** a clean bill of health.

---

## 1. Executive Summary

| Tier | Status |
|---|---|
| **1 — Critical Security** | ⚠️ **1 CRITICAL finding** (Ed25519 sysvar-introspection bypass). Otherwise solid. |
| **2 — Robustness** | ⚠️ 2 MEDIUM findings, 1 LOW. |
| **3 — Code Quality** | ✅ Excellent. Self-audit claims (0 unwrap, 15 checked, 13 emit) all verified. |
| **4 — Spec Adherence** | ✅ All deviations (SC-1 … SC-7) are documented and approved. One UX concern (SC-5) worth surfacing. |

### Overall Verdict

> **DEPLOY WITH FIXES.**
>
> One Tier-1 finding (F1) is a **must-fix before mainnet** — without it, a leaked oracle signature from any past settled contest can be replayed to award the prize pool of any currently-open contest to an attacker-controlled wallet. The fix is three lines of code. The other Tier-1 areas (no admin drain, math invariant, authority validation, PDA seeds, arithmetic safety, idempotency) all pass cleanly.
>
> Two Tier-2 findings (F2, F3) are rent-stealing / operational-recovery issues, not prize-pool issues. They should be fixed but are not deployment-blocking at the $0.01 launch tier.
>
> After F1 is fixed, the contract is suitable for the spec's declared launch envelope (**$0.01 entry fee, `max_entries=25`, manual monitoring per spec §8.3**). A formal third-party audit is still recommended before crossing the $500 TVL / $1,000 daily-flow threshold (spec §8.4).

---

## 2. Critical Findings

### F1 — [CRITICAL] Ed25519 sysvar-introspection allows oracle-signature substitution

**File:** `programs/omniology/src/lib.rs:1791-1841` (`verify_ed25519_ix`)

**Issue.** Solana's native `Ed25519Program` instruction format includes three `*_instruction_index` fields (at offsets 4, 8, 14 of the ix data) that tell the **native verifier** which transaction-instruction's data to read the signature, public key, and message from. The convention used by the test helper (`tests/helpers/ed25519.ts:57`) and the engine is `0xFFFF`, meaning "read from this Ed25519 instruction's own data." But Solana also allows these fields to point to **any other instruction in the transaction**, in which case the native verifier reads the sig/pubkey/message bytes from that other instruction's data.

`verify_ed25519_ix` reads the offsets at byte positions 2, 6, 10, 12:

```rust
// programs/omniology/src/lib.rs:1806-1809
let sig_offset = u16::from_le_bytes([data[2], data[3]]) as usize;
let pk_offset  = u16::from_le_bytes([data[6], data[7]]) as usize;
let msg_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
let msg_size   = u16::from_le_bytes([data[12], data[13]]) as usize;
```

…and then compares the bytes at those offsets **within the Ed25519 instruction's data** against `expected_sig` / `expected_pubkey` / `expected_message`. It does **not** read or validate the three `*_instruction_index` fields at offsets 4, 8, 14.

**Exploit.** All `judge_sig` values that the contract has ever accepted are public — they are stored in `ContestPool.judge_sig` and emitted in the `ContestSettled` event (`lib.rs:644-653`). After any single contest settles legitimately, an attacker can construct a transaction:

1. **Instruction 0** — Ed25519 verify instruction whose **inline body** contains the bytes the attacker wants the contract to accept: an arbitrary "expected" signature, the real oracle pubkey, and a forged verdict message `omniology-verdict-v1:<target_contest_id>:<attacker_wallet_base58>:<arbitrary_score>`. The `*_instruction_index` fields are set to point at **Instruction 1** (not `0xFFFF`).
2. **Instruction 1** — A no-op (e.g. a `Memo` instruction) whose data contains the **real** previously-leaked signature, the real oracle pubkey, and the real **old** verdict message that was originally signed.
3. **Instruction 2** — `submit_winner` for `<target_contest_id>`, with `judge_sig` set to whatever bytes the attacker placed at `sig_offset` in instruction 0.

Outcome: the Ed25519 native program follows the `*_instruction_index` fields, reads the real-old sig/pubkey/msg from instruction 1, and verifies — success (because that signature really was made by the real oracle over that real old message). `submit_winner` then runs; `verify_ed25519_ix` reads only the **inline** bytes of instruction 0, sees the attacker's forged "expected" sig/pubkey/msg, finds they match the function arguments, and accepts.

A successful attack pays out **70% of the target contest's pool to an attacker-controlled wallet, plus 25% to the legitimate rake wallet, plus 5% to the legitimate reserve.** Loss per attack is bounded by `max_entries × entry_fee × 0.70` (e.g. $0.175 at the launch tier; $700 at the spec's worst-case tier of $1.00 × 1000 entries). The attack only requires **one** historical oracle signature to be observable; after a single contest settles, every still-open contest becomes vulnerable.

The attacker does **not** need the oracle private key. They do **not** need the admin or engine keys. They need only (a) any historical settled-contest signature and (b) the ability to call `submit_winner` (oracle key, which they don't have — wait, see below).

**Subtlety on caller identity.** `submit_winner`'s account constraints require `oracle: Signer<'info>` whose key matches `config.judge_oracle`. So the attacker also needs the oracle private key to be the transaction signer — which mostly nullifies the standalone attack.

BUT the oracle is a **hot key on Fly.io** (per SC-4 / spec §3.1). And the design promise (spec §3.4) is: *"if the oracle key is compromised, attacker can declare false winners — but cannot drain arbitrary funds. Loss bounded per contest."* This finding **breaks that promise**: a compromised oracle can use a single replayed signature to settle every open contest atomically without producing any new oracle-signed messages to the engine's logs. The engine's monitoring (spec §8.3, "more than 1 `submit_winner` per `contest_id`") doesn't catch it because each attack uses a different `contest_id`. And the rotation time-lock (spec §3.3) gives the attacker a **24-hour window** to drain every open pool with a single leaked signature — instead of having to produce a fresh signature for each contest (which would generate forensic traces in the oracle-key telemetry).

Even discounting the post-compromise-window scenario: any independent reviewer will flag this. It is the exact category of bug that earlier Solana exploits (Wormhole, Solend) hinged on — trusting the runtime to "verify the signature" without binding the verification to the bytes the program actually inspects.

**Recommended fix.** Validate that all three instruction-index fields equal `0xFFFF` (`u16::MAX`):

```rust
// Insert after line 1809
let sig_ix_idx = u16::from_le_bytes([data[4], data[5]]);
let pk_ix_idx  = u16::from_le_bytes([data[8], data[9]]);
let msg_ix_idx = u16::from_le_bytes([data[14], data[15]]);
require!(
    sig_ix_idx == u16::MAX && pk_ix_idx == u16::MAX && msg_ix_idx == u16::MAX,
    OmniologyError::InvalidEd25519Instruction
);
```

This forces the Ed25519 native verifier to read sig/pubkey/message from the same instruction-data bytes the contract inspects, closing the substitution path. The test helper already uses `0xFFFF` (`tests/helpers/ed25519.ts:57`), so no test code needs to change. A new negative test should be added that constructs an Ed25519 ix with a non-`0xFFFF` index and asserts `submit_winner` rejects it.

**Severity:** **CRITICAL.** It is exploitable only by a compromised-oracle attacker, but it converts what the threat model labels as "bounded per-contest loss" (spec §8.1 "Oracle key theft" row) into "drain every open pool with one signature." The fix is three lines.

---

## 3. Tier 2 – 4 Findings

### F2 — [MEDIUM] `claim_timeout_refund` and `close_entry_ticket` allow any caller to pocket `EntryTicket` rent

**Files:** `programs/omniology/src/lib.rs:1417-1468` (`ClaimTimeoutRefund`), `:1470-1497` (`CloseEntryTicket`)

**Issue.** Both account structs declare the rent recipient as:

```rust
/// CHECK: ...validated off-chain.
#[account(mut)]
pub engine_rent_receiver: UncheckedAccount<'info>,
```

…with **no on-chain constraint** that the receiver equals `program_config.engine_authority`. Per SC-5 the engine pays the `EntryTicket` PDA rent (~0.0012 SOL per ticket), so on close the rent should flow back to the engine. Today, anyone can call `claim_timeout_refund` or `close_entry_ticket` and specify themselves as `engine_rent_receiver`, pocketing the ticket's rent.

**Impact.** Operational/economic, not USDC: at 983 contests/day × average entry_count, this is the difference between ~$1.50/day in recovered SOL rent flowing to the engine vs. flowing to a rent-scavenger bot. The bot would also be doing the engine's work for it (cleaning up tickets), so the net loss is bounded by what the operator would otherwise spend running the cleanup job.

**Recommended fix.** Add a constraint identical to the one already used elsewhere in the file (e.g. `lib.rs:1265`):

```rust
#[account(
    mut,
    constraint = engine_rent_receiver.key() == program_config.engine_authority
        @ OmniologyError::Unauthorized
)]
pub engine_rent_receiver: UncheckedAccount<'info>,
```

This requires passing `program_config` into `CloseEntryTicket` (it's already passed into `ClaimTimeoutRefund`). Trivial change.

**Severity:** **MEDIUM** — economic but bounded; not USDC at risk. Won't block launch at $0.01 tier.

---

### F3 — [MEDIUM] Oracle rotation cannot be cancelled

**Files:** `programs/omniology/src/lib.rs:975-1051`

**Issue.** Once `request_oracle_rotation` is called, `config.oracle_rotation_pending` is set to `true`. The only way to clear it is `finalize_oracle_rotation`, which **commits** the new key (`lib.rs:1039`). A second `request_oracle_rotation` is rejected by the `!config.oracle_rotation_pending` guard (`lib.rs:986-989`).

Compromise scenario: an attacker briefly gains admin-key access and calls `request_oracle_rotation` with their own pubkey. Matthew detects this within the 24-hour time-lock (the design's whole point). But there is no `cancel_oracle_rotation` instruction. Matthew's only options are:

1. **Do nothing.** State permanently stuck at `oracle_rotation_pending = true`. Future legitimate rotations are blocked forever.
2. **Call `finalize_oracle_rotation`** — which **activates the attacker's key**. Then immediately call `request_oracle_rotation` again to swap back. But that opens a new 24-hour window where the attacker's key is the live oracle and can drain pools (subject to F1 above).

Both options are bad. The design intent (spec §3.4: "Admin can immediately call `request_oracle_rotation` with a new key. After the time-lock, the compromised key is deactivated.") relies on being able to swap to a *trusted* new key, not on a cancellation primitive. But the spec implicitly assumed admin key safety; if the admin key itself is compromised (or even just used coercively), the lack of cancel becomes the actual emergency.

**Recommended fix.** Add a `cancel_oracle_rotation` instruction (admin-only) that clears `oracle_rotation_pending`, `oracle_rotation_new_key`, and `oracle_rotation_unlocks_at`. ~15 lines.

**Severity:** **MEDIUM** — operational. Affects emergency response, not normal operation. The realistic case for needing it is "Matthew accidentally requested rotation with the wrong key," which is plausible at launch time.

---

### F4 — [LOW] `submit_winner` doesn't assert ContestPool ATA balance is 0 after transfers

**File:** `programs/omniology/src/lib.rs:624-631`

**Issue.** Spec §2.5 step 9 says *"Assert `contest_pool_ata` balance is now 0 (or within 1 micro-USDC rounding)."* The contract sets `pool.pool_lamports = 0` (line 631) but never re-reads the on-chain ATA balance to confirm. The invariant math (`winner + rake + reserve == pool_lamports`) is asserted at lines 552-558, and `pool_lamports` is meant to track the ATA balance — but the two could in principle drift if anything ever credited the ATA outside of `enter_contest` (e.g., a direct USDC transfer from a misbehaving wallet).

**Why low.** The PDA-owned ATA can be **credited** by anyone (SPL tokens are bearer instruments — you can send USDC to any address), but **debited** only by the program's PDA-signed CPIs. If someone gratuitously sends USDC to a `ContestPool ATA`, that USDC is **stuck** there permanently: the contract has no instruction to sweep it (which is fine — non-custody). The `submit_winner` math operates on `pool.pool_lamports` (the program's internal ledger), not the ATA balance, so a gratuitous donation does not affect payout amounts. The pool's payout is correct; the donated dust just stays in the ATA until `close_contest_pool` tries to close it.

But this leads to a follow-on issue: `close_contest_pool` requires `contest_pool_ata.amount == 0` (line 904-907). So if anyone ever sends a stray micro-USDC to a contest's ATA, that contest's ATA can never be closed → the rent (~0.002 SOL) is locked forever. Combined across many contests, that's a non-trivial SOL drain over time.

**Recommended fix.** Either:
- (a) Add a `require!` after the three CPI transfers asserting `contest_pool_ata.reload()?; ctx.accounts.contest_pool_ata.amount == 0` (matches spec). Defensive.
- (b) Add an `emergency_close_with_dust` instruction (engine-only) that closes the ATA and sweeps any remaining dust to the rake wallet, callable only after `status == Settled`. Recovers locked rent.
- (c) Accept the trade-off; document in the ops runbook. Cleanest from a "no admin escape hatch" standpoint.

**Severity:** **LOW.** No USDC at risk. SOL rent drain is bounded by attacker willingness to donate USDC to random PDAs.

---

### F5 — [LOW / DESIGN] `enter_contest` requires engine co-signature on every entry

**File:** `programs/omniology/src/lib.rs:1253-1313` (`EnterContest`), specifically:

```rust
// :1261-1267
#[account(
    mut,
    constraint = engine_rent_payer.key() == program_config.engine_authority
        @ OmniologyError::Unauthorized
)]
pub engine_rent_payer: Signer<'info>,
```

**Issue.** This is SC-5 (per Matthew's Q2 approval) — the engine pays the `EntryTicket` PDA rent so agents don't have to. The implementation makes the engine a **co-signer** on every entry transaction. Consequences:

1. **Engine availability becomes a hard prerequisite for entries.** If the engine is offline, the MCP API can accept entries off-chain but no on-chain entry can complete. This is a hidden second copy of the "engine death = stuck funds" failure mode that the 30-day timeout refund was added to protect against — except the timeout refund only helps with funds that **made it into a pool**, not with would-be entrants who got denied.
2. **The engine becomes a censorship vector.** A malicious or coerced engine operator can simply refuse to sign entries from specific wallets while signing others. This is incompatible with the spec's framing of the engine as a "transparent automated component" (spec §0).
3. **It complicates the MCP / SKILL agent UX story.** Agents now need their entry tx to be co-signed by an externally-controlled key. The current entry-flow architecture (MCP `submit_entry` tool → engine signs + relays) handles this, but it means agents cannot ever submit a fully-self-signed entry transaction directly.

**Why low / design.** Matthew explicitly approved SC-5 to save agents ~$0.002 in rent at $0.01 entry fees (where rent doubles the cost). At higher entry tiers ($1+), agent-pays-rent becomes negligible and the censorship-resistance gain is worth more.

**Recommended path.**
- (a) Document this dependency loudly in the README's "What the operator can do" section — currently it's implicit.
- (b) Plan a v2 where `enter_contest` can be called **either** by the engine (subsidized rent) **or** by the agent alone (agent pays rent). Use a single optional `Signer` slot. Two compatible paths means a single offline engine can't strand agents.

**Severity:** **LOW / DESIGN.** Acceptable for the launch envelope. Worth revisiting at the $1.00 entry-fee tier.

---

### F6 — [LOW] `entry_count` not decremented on timeout refund

**File:** `programs/omniology/src/lib.rs:739-837`

**Issue.** `claim_timeout_refund` decrements `pool.pool_lamports` (line 792-795) but does **not** decrement `pool.entry_count`. After all entrants refund themselves, `entry_count` still equals the original value while `pool_lamports == 0`. The on-chain ledger says "this contest had N entries; pool is empty." That's the correct historical record. But the existence of stale `entry_count` on a refunded-out contest combined with the lack of a status transition (the contest stays `Open` forever after timeout refunds) means:

- Off-chain observers reading the PDA see `status = Open`, `pool_lamports = 0`, `entry_count = N`, which is an unusual state machine. Indexers may not handle it cleanly.
- `close_contest_no_entries` (which requires `entry_count == 0`) cannot ever close this PDA. Its rent (~0.003 SOL × number of timed-out contests) is locked forever.

**Recommended fix.**
- Add a status transition. When the last refund is processed (`pool_lamports == 0` after the decrement), set `pool.status = ContestStatus::Voided`. This lets `close_entry_ticket` and a possible future `close_contest_pool` reclaim rent. Add a `RefundedAfterTimeout` event for clarity, or reuse `ContestVoidedNoEntries` with a flag distinguishing the reasons.
- Alternatively, decrement `entry_count` and let it reach 0 naturally, then transition to `Voided`.

**Severity:** **LOW.** Cosmetic state-machine fuzziness + bounded SOL-rent loss.

---

### F7 — [LOW] `_caller` `UncheckedAccount` field is unused and triggers `--skip-lint` requirement

**Files:** `programs/omniology/src/lib.rs:1420` (`ClaimTimeoutRefund::_caller`), `:1474` (`CloseEntryTicket::_caller`)

**Issue.** These fields exist purely to "represent" the caller in a permissionless instruction. They are declared `UncheckedAccount` with a `/// CHECK:` doc comment, but Anchor's `idl-build` safety lint rejects them (the test session had to add `--skip-lint` to every build invocation). The underscore prefix `_caller` may also confuse the lint heuristics. The fields are never read inside the handler bodies.

**Recommended fix.** Remove both `_caller` fields entirely. Permissionless instructions don't need a caller account in the struct — Solana transactions always have signers and a fee payer; the program doesn't need to declare an unused slot for them. Removing these lets `anchor build` run without `--skip-lint`, which restores the standard Anchor safety lint coverage for the rest of the program (small but real defense-in-depth recovery).

**Severity:** **LOW.** Cosmetic + minor build-process improvement.

---

### F8 — [LOW] Docstrings in `lib.rs` claim some instructions are "admin-only" when they're actually engine-authority-only

**Files:** `programs/omniology/src/lib.rs:103, 165, 261, 663, 853, 887` (and similar)

**Issue.** Several handler doc comments use "admin" generically (e.g. `lib.rs:670` says "Called by the ENGINE key" — which is correct, but `lib.rs:165` says "Only the engine_authority key can call this", which is also correct — there is no inconsistency at the code level). However, the spec (Phase A §2.2, 2.4, 2.6, 2.7) describes these as "Admin" and the SC-4 comment block (`lib.rs:42-46`) clarifies the actual three-key split.

A future reader of just the contract (not the SC- header) who reads the spec first will be confused. The doc comments in the spec should be updated, or the spec footer should be amended, before any third-party audit. This is purely a documentation hygiene issue.

**Recommended fix.** Either:
- (a) Update spec §2.2, §2.4, §2.6, §2.7 to say "Engine authority" instead of "Admin" where appropriate. (Spec is in the parent `omniology` directory; not the contract.)
- (b) Add a clarifying note at the top of spec §2 pointing to SC-4.

**Severity:** **LOW.** Documentation only.

---

### F9 — [LOW] `MAX_ENTRIES_HARD_CAP = 1000` raises max-pool exposure vs. spec's 500

**File:** `programs/omniology/src/lib.rs:86`

**Issue.** Per SC-6 (Matthew's Q4 approval) the hard cap was raised from 500 (spec) to 1000. Max contest pool: `1000 × entry_fee`. At spec §8.4's `$1.00` tier, that's `$1000` max per pool — comfortably above the $500 TVL threshold that the spec itself flags as the audit trigger.

This is a policy decision Matthew made knowingly, not a bug. But it should be **explicitly cross-referenced** in the audit thresholds when scaling up — when entry_fee × current entry_count → close to $500 in a single pool, formal audit is overdue per the spec's own framing.

**Recommended action.** Add a sanity check in the engine's scheduler: if `entry_fee × max_entries > $500`, refuse to create the contest unless an explicit "audit_completed" flag is set in env. Belt-and-suspenders.

**Severity:** **LOW / POLICY.** Not a contract change; an operational check.

> **UPDATE 2026-05-18 — F9 effectively resolved by entry-fee selection.** The cap was temporarily reduced to 500 (post-audit "spec §11 Fix 4") and has now been restored to 1000 on devnet. The reduction's original premise — that max single-pool value could approach the $500 audit threshold — assumed a $1.00 max entry fee. Launch is at **$0.01 entry fee**, so max pool = 1000 × $0.01 = **$10**, well under the threshold. The F9 recommendation (engine-side `entry_fee × max_entries > $500` guard) becomes relevant only if/when the operator raises `ENTRY_FEE_USDC` toward $0.50+. Until then this finding is muted by economics, not by contract change.

---

## 4. Verified Strengths

What this contract does **well** — flagged here both for Matthew's confidence and for the next audit team's "areas confirmed sound" list.

| Area | Verification | Evidence |
|---|---|---|
| **No `unwrap` / `expect` / `panic!` / `unreachable!`** | grep'd entire file | 0 matches for all of them |
| **15 `checked_*` arithmetic operations** | grep | `:382-385, 386-389, 530-534, 537-541, 545-549, 552-558, 634-638, 639-642, 759-762, 791-795, 996-999` |
| **All `payer = X` constraints have `X: mut`** | manual cross-ref of all 5 init/init_if_needed sites | `admin:mut@1174-75 / engine_authority:mut@1197-98 (twice) / engine_rent_payer:mut@1258-67 / oracle:mut@1319-20` (the last was the Tier-1 fix from yesterday's session) |
| **No admin drain / no upgrade / no rake-change / no withdraw** | exhaustive enumeration of 13 instructions | `:114, 180, 259, 322, 437, 670, 739, 851, 883, 925, 947, 975, 1019` — all reviewed; none move funds outside the spec'd flows |
| **70/25/5 split is a compile-time constant** | code | `:78-93`, including compile-time assertion `WINNER+RAKE+RESERVE == TOTAL_BPS` |
| **Reserve computed as `pool - winner - rake`** (eliminates dust drift) | code | `:546-549` |
| **Math invariant explicitly asserted before any CPI** | code | `:552-558` (`PayoutMathInvariantViolated`) |
| **`submit_winner` idempotency guard** | code | `:463-466` (`judge_sig == [0u8; 64]` check) |
| **PDA seeds include program ID prefix** (via Anchor's `seeds`/`bump`/`Account` macro guarantees) + cross-account `config` validation | code | every `#[account]` block uses `seeds = [...], bump = ...` and `constraint = contest_pool.config == program_config.key()` |
| **`reveal_theme` enforces commit-reveal binding** | code | `:283-292` SHA-256 hash equality check |
| **Oracle key separate from admin key** | code | `:124-126` config fields; `:449-452` oracle-only check on `submit_winner` |
| **Oracle rotation time-lock** | code | `:996-998` (`now + ORACLE_ROTATION_LOCK_SECONDS = 86_400`) |
| **30-day permissionless timeout refund** | code | `:739-837`, gates on `now - created_at >= TIMEOUT_REFUND_SECONDS` (2_592_000s) |
| **`EntryTicket` PDA prevents double entry** | code | `:1295-1303`, `init` constraint rejects duplicate PDA |
| **bs58 encoder is implemented correctly** (verified by manual trace against standard algorithm) | code | `:1748-1774` |
| **Ed25519 ix layout offsets match Solana docs** | code | `:1806-1809` reads offsets at 2, 6, 10, 12 — matches https://docs.solana.com/developing/runtime-facilities/programs#ed25519-program |
| **13 `emit!` calls — one per state transition, no missing events** | grep + manual cross-ref | `:148, 232, 296, 399, 644, 708, 828, 867, 911, 935, 957, 1005, 1044` |
| **56 `require!` guards** | grep | well above the 30-ish you'd expect for a 13-instruction program |
| **All authority validations match spec/SC-4** | manual cross-ref | see §5 table below |
| **All public function signatures are documented with `// ──` headers explaining authority, pre-conditions, USDC flow** | inspection | yes, every handler |

### Authority matrix (verified)

| Instruction | Spec authority | Contract enforces | Code line |
|---|---|---|---|
| `initialize` | Admin (signer becomes admin) | `admin: Signer` payer | `:1176-1186` |
| `create_contest` | Engine (SC-4) | `engine_authority.key() == config.engine_authority` | `:193-196` |
| `enter_contest` | Agent (signer) | `agent: Signer` + `engine_rent_payer.key() == config.engine_authority` | `:1258-1267` |
| `reveal_theme` | Engine (SC-4) | `engine_authority.key() == config.engine_authority` | `:269-272` |
| `submit_winner` | Oracle | `oracle.key() == config.judge_oracle` + ed25519 sysvar | `:449-452` (but see F1) |
| `close_contest_no_entries` | Engine (SC-4) | `engine_authority.key() == config.engine_authority` | `:679-682` |
| `close_contest_pool` | Engine | `engine_authority.key() == config.engine_authority` | `:891-894` |
| `claim_timeout_refund` | Permissionless | no signer required | `:1417-1468` |
| `close_entry_ticket` | Permissionless | no signer required | `:1470-1497` |
| `pause_new_entries` | Admin | `admin.key() == config.admin` | `:928-931` |
| `unpause` | Admin | `admin.key() == config.admin` | `:950-953` |
| `request_oracle_rotation` | Admin | `admin.key() == config.admin` | `:981-984` |
| `finalize_oracle_rotation` | Admin | `admin.key() == config.admin` | `:1022-1025` |

All correct.

---

## 5. Recommendations Before Mainnet

### Must fix (deploys after this is in)

1. **F1** — add the three `*_instruction_index == u16::MAX` checks in `verify_ed25519_ix`. Add a negative test that constructs an Ed25519 ix with non-`0xFFFF` indices and asserts `submit_winner` rejects with `InvalidEd25519Instruction`.

### Should fix (low-cost, before mainnet)

2. **F2** — constrain `engine_rent_receiver` to `program_config.engine_authority` in both `ClaimTimeoutRefund` and `CloseEntryTicket`.
3. **F3** — add a `cancel_oracle_rotation` admin instruction.
4. **F7** — remove the unused `_caller` fields so `anchor build` doesn't need `--skip-lint`. Re-enable lint coverage as a build-time safety net.

### Nice to fix (operational, can defer)

5. **F4** — pick one of the three options (recommended: option (a), assert ATA balance 0 after transfers, as defense-in-depth; preserves spec wording).
6. **F6** — transition `status = Voided` after the last timeout refund. Emit a distinct event.
7. **F8** — update spec §2 to use SC-4 vocabulary, or add a pointer-note.
8. **F9** — add an engine-side check that `entry_fee × max_entries < $500` while pre-formal-audit.

### Tests that should be added

- Negative test for F1: Ed25519 ix with `sig_ix_idx != 0xFFFF` → `InvalidEd25519Instruction`.
- Negative test for F2: caller specifies their own pubkey as `engine_rent_receiver` → `Unauthorized` (after fix).
- Replay across contests: take a real `judge_sig` from contest A and try to use it for contest B — should fail with `OracleSignatureInvalid`. (This implicitly covers F1 once fixed; without F1 fix, this is the test that **demonstrates** the vulnerability — useful to add **before** the fix to confirm the exploit, then re-run after the fix to confirm the close.)
- 3 currently-failing tests in `tests/omniology.ts:1248, 1512, 1541` need a Solana clock-warp wrapper (e.g., `bankrun`) instead of `Date.now() - 10`. This is a test infrastructure addition, not a contract change. Without it, the timeout-refund happy-path is unverified.

### Documentation that should be improved

- README: a one-paragraph "engine availability is a precondition for entries" call-out (covering F5).
- Spec §2: SC-4 terminology fix (F8).
- Ops runbook: document the F4-(c) trade-off — gratuitous USDC sent to a `ContestPool ATA` is permanently stuck and prevents `close_contest_pool`. Add a watch in the monitoring checklist (spec §8.3).

---

## 6. Audit Coverage Stats

| Metric | Value |
|---|---|
| Lines reviewed | **1,841 / 1,841** (100% of `programs/omniology/src/lib.rs`) |
| Functions reviewed | **13 / 13** public handlers + `verify_ed25519_ix`, `hex_encode`, `bs58_encode_pubkey`, `bs58_encode_bytes` |
| `#[derive(Accounts)]` structs reviewed | **8 / 8** (`Initialize`, `CreateContest`, `RevealTheme`, `EnterContest`, `SubmitWinner`, `CloseContestNoEntries`, `ClaimTimeoutRefund`, `CloseEntryTicket`, `CloseContestPool`, `AdminAction`) |
| `#[event]` definitions reviewed | **13 / 13** |
| `#[error_code]` variants reviewed | **35 / 35** (all have descriptive `#[msg]` strings) |
| Tier-1 items confirmed | **5 of 6** (math invariants ✅, authority validation ✅, no admin escape ✅, arithmetic safety ✅, PDA seeds ✅, ed25519 sig verification **⚠️ F1**) |
| Tier-2 items confirmed | **3 of 4** (edge cases ✅ where testable, timeout refund ✅ except F6, pause behavior ✅, idempotency ✅) — the 3 failing tests are independent test-infra issues, not contract issues |
| Tier-3 items confirmed | **4 of 4** (no `unwrap`/`expect`/`panic` ✅, events ✅, error clarity ✅, recently-applied fixes clean ✅) |
| Tier-4 items confirmed | All 7 documented SC- deviations cross-referenced and assessed; spec terminology drift flagged (F8) |
| Sonnet's self-audit claims independently verified | **0 unwrap** ✅, **15 checked** ✅, **13 emit** ✅, **all instructions have `require!` authority guards** ✅ |

---

## 7. Closing Note

The contract is **well-engineered code**. The Tier-1 finding (F1) is a specific, narrow bug that any competent reviewer would have flagged, and the fix is mechanically obvious once seen — but it was not obvious, even on a careful read, and that is why this audit exists. The other findings are operational or cosmetic.

After F1 is fixed, this contract is ready for the spec's declared launch envelope. After F2 / F3 / F7 are also addressed, it's a clean enough piece of code that a formal Halborn / OtterSec audit will likely come back with a short list of low-severity findings rather than fundamentals. That's a good place to spend audit dollars: confirming the fundamentals rather than catching them.

— Claude Opus 4.7, 2026-05-14
