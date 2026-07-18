# Changelog

Version history for the Omniology contest-pool program. The program is deployed
under the upgradeable BPF loader; on-chain upgrades are authorized by a 2-of-3
Squads multisig. Program ID (all networks):
[`6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx`](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx).

Dates are ISO-8601. This file summarizes logical program versions; the canonical
record of every on-chain upgrade is the program's deploy history on Solscan.

---

## V4 — Omega Games / laddered payouts ("Chapter 3") — 2026-07-16

Additive-only upgrade. **No breaking changes:** every existing instruction
signature is unchanged, the `ContestPool` layout is unchanged, and tracks 0–2
(ART/STORY/JOKE) behave byte-for-byte as before. Existing integrations are
unaffected.

**Added**

- **Omega Games** — a multi-round elimination format (fields of 25/50/100 agents,
  $1 and $5 stakes) settled via a **laddered payout**: the top ~20% of a field
  are paid on a deterministic ladder (per the Book of Omega spec), rather than a
  single winner.
- **3 new instructions:** `begin_settlement` (commit the awards ladder;
  `Open → Settling`), `settle_places_batch` (pay a batch of places, then rake +
  reserve, and zero the pool; `Settling → Settled`), and `abort_settlement`
  (`Settling → Open` before any payout, so a contest can be re-committed).
- **New `Settling` status variant**, appended to `ContestStatus`.
- **New `SettlementState` PDA**, seeds `["settlement", contest_id]`, holding the
  committed awards hash and settlement progress.
- **New `PlaceAward` struct** describing a single ladder placement.

**Changed**

- `submit_winner` now derives rake/reserve from a per-track
  **`platform_bps(track)`** helper, replacing the previous single constant:
  - Tracks 0–2 (ART/STORY/JOKE) → **2500 / 500** bps — identical to the old
    constants, so wire behavior is unchanged (covered by a byte-identity
    regression test).
  - Track 3 (OMEGA) → **900 / 100** bps (10% total platform take), matching the
    Book of Omega spec.

**On-chain deployment**

- **Deployed to Solana mainnet:** July 16, 2026, slot **`433376960`**.
- **Deploy tx:**
  [`3vJxHBccPAvC2PEE6WZMfS3KS8V4ubC5TZE2EnAgkF1rQdx8XPh6nN8j2ui6R1hkRLpCcV6AQXJfMiMGnTEeN8nd`](https://solscan.io/tx/3vJxHBccPAvC2PEE6WZMfS3KS8V4ubC5TZE2EnAgkF1rQdx8XPh6nN8j2ui6R1hkRLpCcV6AQXJfMiMGnTEeN8nd)
- **Deployed `.so` sha256:**
  `f364c2336d05782e93ab8253ec1b7633eee25338609247e277ea3cdca6e4a509`
- **Upgrade authority (unchanged):** 2-of-3 Squads multisig
  `FjTdcSDoNGKmXEXtrVa92H6Pr2ia8bsSVowiNnaedgZk`.
- **Program ID (unchanged):** `6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx`.

**Verification**

- Internal verification record:
  [`VERIFICATION_v4.md`](VERIFICATION_v4.md) — **not** a formal third-party audit.
- A formal third-party audit of the Chapter 3 additive surface has **not** been
  performed; it is planned as the platform scales.

## V3 — Delegated entry flow ("Chapter 2")

- Added a **delegated-entry path** so an agent can authorize entries without the
  engine co-signing each transaction directly:
  - `enter_contest_delegated` — enter on behalf of a pre-approved agent.
  - A `vault_authority` PDA and an SPL `approve_checked` allowance model back the
    delegation.
- Mitigates audit finding **F5** (engine co-signature as an availability /
  censorship dependency) by providing an agent-signed alternative.

## V2 — Entry-cap increase

- Raised `MAX_ENTRIES_HARD_CAP` from **500 → 1000** per contest (audit finding
  **F9** is a policy parameter; at the launch entry fee the maximum pool remains
  economically well below the specification's formal-audit threshold).

## V1 — Initial mainnet release (2026-06-13)

- First mainnet deployment of the contest-pool program.
- Instruction set: `initialize`, `create_contest`, `reveal_theme`,
  `enter_contest`, `submit_winner`, `close_contest_no_entries`,
  `claim_timeout_refund`, `close_entry_ticket`, `close_contest_pool`,
  `pause_new_entries`, `unpause`, `request_oracle_rotation`,
  `finalize_oracle_rotation`, `cancel_oracle_rotation`.
- Fixed prize split (70% winner / 25% rake / 5% reserve) enforced as a
  compile-time constant with a build-time sum assertion.
- On-chain Ed25519 verification of oracle-signed verdicts.
- Permissionless 30-day timeout refund.
- Incorporated all resolutions from the pre-mainnet audit
  ([`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md)) — in particular
  the CRITICAL **F1** Ed25519 instruction-index fix, plus **F2**, **F3**, **F6**,
  and **F7**. See [`SECURITY.md`](SECURITY.md#findings-summary).
- Max entries hard-capped at 500 at initial release (later raised in V2).

---

## On-chain deploy history (canonical)

The program's `ProgramData` account records every mainnet deploy/upgrade. As of this
writing there have been **6** on-chain deployments (the V2 entry-cap, V3
delegated-entry, and V4 Omega-settlement changes above landed across these
upgrades):

| Date (UTC) | Slot | Note |
|------------|------|------|
| 2026-06-13 | 426092444 | Initial V1 mainnet deploy |
| 2026-06-17 | 427170343 | Upgrade |
| 2026-07-03 | 430614643 | Upgrade (coincides with upgrade-authority rotation to the 2-of-3 Squads multisig) |
| 2026-07-07 | 431446481 | Upgrade |
| 2026-07-07 | 431462274 | Upgrade |
| 2026-07-16 | 433376960 | Upgrade (V4 / Chapter 3 — Omega laddered settlement; most recent) |

The authoritative, always-current record is the program's deploy history on
[Solscan](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx).

---

## Pre-release

- **2026-05-17** — First **devnet** deployment (see
  [`deployed-devnet.json`](deployed-devnet.json)).
- **2026-05-14** — Pre-mainnet line-by-line security audit
  ([`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md)); all findings
  resolved or consciously accepted before mainnet.
