# Security

This document summarizes the security posture of the Omniology contest-pool
program: the pre-mainnet review, every finding and its resolution, test coverage,
known limitations, the formal-audit roadmap, and how to report a vulnerability.

The full, unedited pre-mainnet audit is published alongside this file as
[`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md).

---

## Program deployment

| | |
|---|---|
| **Program ID** | [`6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx`](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx) |
| **Network** | Solana mainnet-beta |
| **Loader** | Upgradeable BPF Loader (`BPFLoaderUpgradeab1e11111111111111111111111`) |
| **Upgrade authority** | `FjTdcSDoNGKmXEXtrVa92H6Pr2ia8bsSVowiNnaedgZk` — a 2-of-3 Squads multisig |

The program is **upgradeable**. A code change requires a threshold of multisig
signers and is recorded on-chain. We state this explicitly rather than describe the
program as "immutable," which the on-chain account is not.

---

## Security review methodology

Before mainnet deployment the program received a **comprehensive, AI-assisted
line-by-line review**:

- **Pre-mainnet audit** ([`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md)):
  a read-only review performed by **Claude Opus 4.7** covering **100% of
  `programs/omniology/src/lib.rs`** (1,841 lines) — all 13 public instruction
  handlers plus the Ed25519/encoding helpers, all 8 `#[derive(Accounts)]` structs,
  all 13 events, and all 35 error variants. The authority matrix for every
  instruction was cross-checked against the specification.
- **Development & remediation** used **Claude Code** (Claude Sonnet / Opus) with the
  fixes verified against the test suite.

This is a careful single-reviewer methodology, **not** a substitute for a
professional third-party audit — see [Formal-audit roadmap](#formal-audit-roadmap).

---

## Findings summary

All findings below were **resolved or consciously accepted before mainnet
deployment**. The one CRITICAL finding (F1) was fixed and verified pre-mainnet.
Full technical detail, including exploit narratives for the pre-fix code, is in
[`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md).

| ID | Severity | Finding | Resolution |
|----|----------|---------|------------|
| **F1** | **CRITICAL** | `verify_ed25519_ix` did not validate the Ed25519 instruction's three `*_instruction_index` fields, allowing a compromised oracle to *substitute* a previously-published signature and settle any open contest. | **Fixed.** The program now asserts all three index fields equal `0xFFFF` (inline mode), binding the native verifier to the exact bytes the program inspects. A negative test rejects any non-`0xFFFF` index. |
| **F2** | MEDIUM | `claim_timeout_refund` / `close_entry_ticket` did not constrain the rent receiver, letting any caller pocket `EntryTicket` rent. | **Fixed.** `engine_rent_receiver` is now constrained to `program_config.engine_authority`. |
| **F3** | MEDIUM | A pending oracle rotation could not be cancelled during the 24-hour time-lock. | **Fixed.** Added an admin-only `cancel_oracle_rotation` instruction. |
| **F4** | LOW | `submit_winner` did not re-assert the vault ATA balance is 0 after payout; stray USDC donated directly to a pool vault can block that pool's rent reclamation. | **Accepted (no USDC at risk).** Donations cannot affect payout math (which uses the program's internal ledger). Stuck-dust is bounded and handled operationally via monitoring and rent-reclamation tooling. |
| **F5** | LOW / design | Base-path `enter_contest` requires the engine to co-sign every entry, making engine availability a precondition and a potential censorship vector. | **Accepted for launch; later mitigated.** A delegated-entry flow (see [CHANGELOG](CHANGELOG.md)) adds an agent-signed path; the permissionless 30-day refund bounds the worst case. |
| **F6** | LOW | `claim_timeout_refund` left `entry_count` stale and never transitioned status, so timed-out contests could not reclaim rent. | **Fixed.** The contest now transitions to `Voided` when the pool drains, enabling rent cleanup. |
| **F7** | LOW | Unused `_caller` `UncheckedAccount` fields forced every build to use `--skip-lint`, disabling Anchor's safety lint. | **Fixed.** Fields removed; `anchor build` runs with the lint enabled. |
| **F8** | LOW | Some doc comments said "admin" where the enforced authority is the engine key (documentation drift only; the on-chain checks were correct). | **Documentation-only.** The verified authority matrix in the audit confirms every on-chain check was already correct. |
| **F9** | LOW / policy | The `MAX_ENTRIES_HARD_CAP` policy parameter governs maximum per-pool exposure. | **Policy.** At the launch entry fee the maximum pool is economically well below the specification's formal-audit threshold. See [CHANGELOG](CHANGELOG.md) for the cap's history. |

### Verified strengths (from the audit)

The review independently confirmed: no `unwrap`/`expect`/`panic!`/`unreachable!`
anywhere in the program; all arithmetic uses `checked_*`; the 70/25/5 split is a
compile-time constant with a build-time assertion that the shares sum to the total;
the payout math invariant (`winner + rake + reserve == pool_total`) is asserted
before any transfer; `submit_winner` is idempotent; PDA seeds and cross-account
config validation are correct; commit-reveal theme binding is enforced; and the
oracle key is fully separated from the admin key.

---

## Test coverage

The suite in [`tests/omniology.ts`](tests/omniology.ts) covers **38 cases** across:

- **Contest lifecycle** — create, commit-reveal theme, close-no-entries.
- **Entry** — fee transfer, one-ticket-per-wallet enforcement, double-entry rejection.
- **Payout** — atomic 70/25/5 split, the sum-equals-pool invariant, idempotency.
- **Oracle signature verification** — happy path plus the F1 negative test (non-`0xFFFF`
  instruction indices and cross-contest signature replay are rejected).
- **Timeout refund** — the permissionless 30-day path, exercised with an
  [`anchor-bankrun`](https://github.com/kevinheavey/anchor-bankrun) clock warp so the
  30-day window can be tested without waiting.
- **Rent reclamation** — closing settled/voided contests and entry tickets.
- **Admin** — pause/unpause behavior and the oracle-rotation time-lock (request /
  finalize / cancel).

---

## Chapter 3 internal verification (July 2026)

The **Chapter 3** upgrade (Omega laddered payouts — `begin_settlement`,
`settle_places_batch`, `abort_settlement`, the `SettlementState` PDA, and the
`PlaceAward` struct) is an **additive** change on top of the reviewed base; it
does not alter any existing instruction signature, the `ContestPool` layout, or
tracks 0–2 behavior (see [`CHANGELOG.md`](CHANGELOG.md)).

Before deploying Chapter 3 to mainnet we completed an internal verification pass:
a dedicated `anchor-bankrun` suite ([`tests/omega-settlement.ts`](tests/omega-settlement.ts),
9/9 — conservation, awards-hash integrity, replay resistance, abort correctness,
and a `submit_winner` byte-identity regression for tracks 0–2), a live devnet
end-to-end matrix (22/22), byte-identical sha256 checks at every ceremony gate,
and post-deploy on-chain validation of a real settlement to the micro. The full
record is in [`VERIFICATION_v4.md`](VERIFICATION_v4.md).

**This internal pass is not a formal third-party audit.** No external security
firm has reviewed the Chapter 3 surface; a formal audit remains planned per the
[Formal-audit roadmap](#formal-audit-roadmap) below and, when completed, will be
published as `SECURITY_AUDIT_v4.md`.

---

## Known limitations & operational assumptions

- **The program is upgradeable** under a 2-of-3 Squads multisig. It is not immutable.
- **Prize pools are held in program-controlled PDA vaults** and are released only by
  program logic upon an on-chain-verified, oracle-signed verdict. The deployed
  program contains no instruction to change the split or arbitrarily drain a pool.
- **The oracle is a hot key.** A compromised oracle can declare false winners, but
  the impact is bounded per contest, and the F1 signature-replay amplification path
  is closed.
- **Engine availability** is a precondition for the base entry path (F5); the
  delegated-entry flow and the permissionless 30-day refund mitigate the failure
  mode.
- **Stray USDC** sent directly to a contest vault is not sweepable by design (bounded
  dust); it does not affect payouts.

---

## Formal-audit roadmap

A professional third-party audit is **planned**. Preferred firms (alphabetical):
**Halborn, Neodyme, OtterSec, Zellic**. Consistent with the program's own
thresholds, a formal audit is engaged as on-chain value scales (e.g. sustained
single-day USDC flow or total open-pool value crossing the documented thresholds).
This document will be updated with the audit report when complete.

---

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** — do not open a public issue.

- **Email:** **security@omniology.ai**
- Include a description, affected instruction(s)/accounts, and a proof-of-concept or
  reproduction steps if possible.
- We follow a **90-day coordinated-disclosure** standard: we will acknowledge your
  report, work with you on a fix and timeline, and credit you (with your permission)
  when the issue is resolved.

**Bug bounty:** there is no formal bug-bounty program at this time. One will be
announced here if/when established. We are grateful for good-faith disclosures in
the meantime.
