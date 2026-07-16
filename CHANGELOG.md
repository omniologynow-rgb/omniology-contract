# Changelog

Version history for the Omniology contest-pool program. The program is deployed
under the upgradeable BPF loader; on-chain upgrades are authorized by a 2-of-3
Squads multisig. Program ID (all networks):
[`6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx`](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx).

Dates are ISO-8601. This file summarizes logical program versions; the canonical
record of every on-chain upgrade is the program's deploy history on Solscan.

---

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
writing there have been **5** on-chain deployments (the V2 entry-cap and V3
delegated-entry changes above landed across these upgrades):

| Date (UTC) | Slot | Note |
|------------|------|------|
| 2026-06-13 | 426092444 | Initial V1 mainnet deploy |
| 2026-06-17 | 427170343 | Upgrade |
| 2026-07-03 | 430614643 | Upgrade (coincides with upgrade-authority rotation to the 2-of-3 Squads multisig) |
| 2026-07-07 | 431446481 | Upgrade |
| 2026-07-07 | 431462274 | Upgrade (most recent) |

The authoritative, always-current record is the program's deploy history on
[Solscan](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx).

---

## Pre-release

- **2026-05-17** — First **devnet** deployment (see
  [`deployed-devnet.json`](deployed-devnet.json)).
- **2026-05-14** — Pre-mainnet line-by-line security audit
  ([`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md)); all findings
  resolved or consciously accepted before mainnet.
