# Chapter 3 Internal Verification Record

This document records the internal verification steps Omniology completed before
deploying **Chapter 3** (the Omega laddered-payout upgrade) to Solana mainnet on
**July 16, 2026**.

## What This Is (and What It Is NOT)

**This is not a formal third-party audit. No external security firm reviewed
Chapter 3. A formal audit is planned as the platform scales.** Preferred firms
under evaluation are, alphabetically, **Halborn, Neodyme, OtterSec, and Zellic**
— the same shortlist named in [`SECURITY.md`](SECURITY.md#formal-audit-roadmap).

What this document *does* provide is an honest, reproducible account of the
verification we performed in-house: the automated test coverage, the end-to-end
devnet validation, the byte-identical hash checks enforced at every gate of the
deploy ceremony, and the post-deploy on-chain validation. Every claim here is
independently checkable against the public source in this repository and the
on-chain program itself.

For context, the pre-mainnet line-by-line review of the original program
(Chapters 1–2) is published verbatim as
[`SECURITY_AUDIT_2026-05-14.md`](SECURITY_AUDIT_2026-05-14.md); Chapter 3 is an
**additive** upgrade on top of that already-reviewed base (see
[`CHANGELOG.md`](CHANGELOG.md)).

---

## What Chapter 3 Changed

Chapter 3 is **purely additive** — no existing instruction signature, account
layout, or track 0–2 behavior changed. The new surface is:

- **3 new instructions:** `begin_settlement`, `settle_places_batch`,
  `abort_settlement`.
- **1 new status variant:** `Settling` (appended to the existing `ContestStatus`
  enum).
- **1 new PDA:** `SettlementState`, seeds `["settlement", contest_id]`.
- **1 new struct:** `PlaceAward`.
- **Per-track platform economics:** `submit_winner` now derives its rake/reserve
  from `platform_bps(track)` instead of a single constant. Tracks 0–2
  (ART/STORY/JOKE) resolve to `2500/500` bps — **byte-identical** to the previous
  constants, so their behavior is unchanged. Track 3 (OMEGA) resolves to
  `900/100` bps (10% total platform take), matching the Book of Omega spec.

These instructions implement the Omega laddered payout: the top ~20% of a field
are paid on a deterministic ladder, with exact-conservation and replay-resistance
invariants enforced on-chain.

---

## Internal Verification Steps Completed

### 1. Test Suite Coverage

The Chapter 3 settlement instructions are covered by a dedicated
[`anchor-bankrun`](https://github.com/kevinheavey/anchor-bankrun) suite,
[`tests/omega-settlement.ts`](tests/omega-settlement.ts), run against the
**built `target/deploy/omniology.so`** in an isolated in-process context
(deterministic; no live validator). **9/9 cases passing**, covering:

- An OMEGA (track 3) contest with 25 entries settled across the **20-place worst
  case** (4 batches × 5 places).
- **Exact conservation:** `Σ place awards + rake (9%) + reserve (1%) == pool`,
  with the vault balance zeroed after the final batch.
- **Awards-hash integrity:** the running settlement hash equals the
  `awards_hash` committed at `begin_settlement`.
- **Replay resistance:** replaying an already-settled batch fails.
- **Abort correctness:** `abort_settlement` before the first payout returns the
  contest `Settling → Open`, and re-committing via `begin_settlement` then works.
- **Lifecycle guards:** `claim_timeout_refund` and `close_contest_pool` are
  blocked while a contest is `Settling`.
- The **`submit_winner` byte-identity regression** — confirming tracks 0–2
  produce the exact same rake/reserve amounts as before Chapter 3.
- The **oracle-delta-0 edge case** — settlement moves funds via the program's
  PDA-signed CPIs only; the oracle signs a commitment and pays no rent or fees.

### 2. Devnet End-to-End Validation

The full settlement matrix was exercised against a **live devnet** deployment of
the Chapter 3 program (real RPC, real transactions, real SPL token accounts) —
**22/22 checks passing**. This mirrors the bankrun matrix on real network
conditions: multi-batch settlement, conservation to the micro, hash-commit
binding, replay rejection, and the abort/re-begin path.

### 3. Byte-Identical Hash Verification (Ceremony)

The mainnet upgrade was performed through a gated deploy ceremony. At **every
gate**, the artifact was verified by independent byte-identical sha256 comparison
— the compiled `.so` handed to the multisig signers was confirmed to match the
reviewed source's build output before, during, and after the upgrade
transaction, with no substitution possible between gates.

The upgrade itself is authorized by the program's **2-of-3 Squads multisig**
upgrade authority (`FjTdcSDoNGKmXEXtrVa92H6Pr2ia8bsSVowiNnaedgZk`), unchanged by
this upgrade.

### 4. On-Chain Post-Deploy Validation

After the upgrade landed, a real Omega proof-game was settled on mainnet and its
payouts verified **to the micro** against the expected ladder. The deployed
bytecode was independently confirmed by dumping the live program from mainnet and
hashing it (see [Independent Verification](#independent-verification) below).

---

## On-Chain Deployment Metadata

| | |
|---|---|
| **Program ID** (unchanged) | [`6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx`](https://solscan.io/account/6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx) |
| **Network** | Solana mainnet-beta |
| **Deploy date** | July 16, 2026 |
| **Deploy slot** | `433376960` |
| **Upgrade transaction** | [`3vJxHBccPAvC2PEE6WZMfS3KS8V4ubC5TZE2EnAgkF1rQdx8XPh6nN8j2ui6R1hkRLpCcV6AQXJfMiMGnTEeN8nd`](https://solscan.io/tx/3vJxHBccPAvC2PEE6WZMfS3KS8V4ubC5TZE2EnAgkF1rQdx8XPh6nN8j2ui6R1hkRLpCcV6AQXJfMiMGnTEeN8nd) |
| **Deployed `.so` sha256** | `f364c2336d05782e93ab8253ec1b7633eee25338609247e277ea3cdca6e4a509` |
| **Upgrade authority** (unchanged) | `FjTdcSDoNGKmXEXtrVa92H6Pr2ia8bsSVowiNnaedgZk` — 2-of-3 Squads multisig |

---

## Independent Verification

Anyone can confirm the deployed program matches the source in this repository.

**Verify the on-chain bytecode hash directly from mainnet** (no build required):

```bash
solana program dump 6tMufwHLKpcbZLW9Wnw8A3YaGk71eLpBi3UXc9UiczAx onchain.so \
  --url mainnet-beta
sha256sum onchain.so
# Expected: f364c2336d05782e93ab8253ec1b7633eee25338609247e277ea3cdca6e4a509
```

**Or reproduce the build from source** and compare (requires the pinned
toolchain — Anchor `0.30.1`, Solana `1.18.26`, Rust `nightly-2024-08-01`; see
[`README.md`](README.md#build--test)):

```bash
RUSTUP_TOOLCHAIN=nightly-2024-08-01 anchor build
sha256sum target/deploy/omniology.so
# Expected: f364c2336d05782e93ab8253ec1b7633eee25338609247e277ea3cdca6e4a509
```

---

## Known Gap

**A formal, paid third-party audit of the Chapter 3 additive surface**
(`begin_settlement`, `settle_places_batch`, `abort_settlement`, the
`SettlementState` PDA, and the `PlaceAward` struct) **has not been performed.**
The internal verification above is careful and reproducible, but it is not a
substitute for an independent professional audit.

Such an audit is on the roadmap and will be engaged as on-chain value scales,
consistent with the thresholds described in
[`SECURITY.md`](SECURITY.md#formal-audit-roadmap). When completed, the report
will be published in this repository as `SECURITY_AUDIT_v4.md` and linked here.

---

## Reporting a Vulnerability

Please report suspected vulnerabilities **privately** to **security@omniology.ai**
— do not open a public issue. See
[`SECURITY.md`](SECURITY.md#reporting-a-vulnerability) for the full disclosure
policy.
