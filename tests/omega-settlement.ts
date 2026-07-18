/**
 * omega-settlement.ts — Anchor test suite for the Chapter 3 OMEGA laddered
 * settlement instructions (begin_settlement / settle_places_batch / abort_settlement)
 * plus the track-keyed economics const and the submit_winner byte-identity regression.
 *
 * Fully self-contained via anchor-bankrun (isolated in-process context — loads the
 * built target/deploy/omniology.so). No live validator, no devnet SOL. Deterministic.
 *
 * Run from contract/:
 *   yarn ts-mocha -p ./tsconfig.json -t 1000000 tests/omega-settlement.ts
 *
 * Coverage (mirrors the Phase-B devnet matrix):
 *   ✅ OMEGA (track 3) contest, 25 entries, 20-place worst case (4 batches × 5)
 *   ✅ exact conservation: Σ awards + rake(9%) + reserve(1%) == pool; vault zeroed
 *   ✅ final running_hash == committed awards_hash
 *   ✅ sequential batches; replay of a settled batch FAILS
 *   ✅ abort_settlement before first payout → Settling→Open, then re-begin works
 *   ✅ claim_timeout_refund + close_contest_pool BLOCKED while Settling
 *   ✅ begin_settlement conservation guard rejects a wrong total_awarded
 *   ✅ REGRESSION: standard track (0) settles via submit_winner byte-identically (70/25/5)
 */

import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import { Omniology } from "../target/types/omniology";
import {
  Keypair,
  PublicKey,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  Transaction,
  TransactionInstruction,
  ComputeBudgetProgram,
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddress,
  createInitializeMintInstruction,
  createAssociatedTokenAccountInstruction,
  createMintToInstruction,
  MintLayout,
  AccountLayout,
} from "@solana/spl-token";
import { createEd25519Instruction } from "./helpers/ed25519";
import * as crypto from "crypto";
import { assert } from "chai";
import { startAnchor, BankrunProvider } from "anchor-bankrun";
import type { ProgramTestContext } from "solana-bankrun";

const USDC_DECIMALS = 6;
const toMicro = (usdc: number): bigint => BigInt(Math.round(usdc * 10 ** USDC_DECIMALS));

const OMEGA_TRACK = 3;
const OMEGA_RAKE_BPS = 900n;
const OMEGA_RESERVE_BPS = 100n;

function randomContestId(): Uint8Array {
  const id = new Uint8Array(16);
  crypto.getRandomValues(id);
  return id;
}
function configPda(programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from("omniology_config")], programId)[0];
}
function poolPda(cid: Uint8Array, programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from("contest_pool"), Buffer.from(cid)], programId)[0];
}
function settlementPda(cid: Uint8Array, programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from("settlement"), Buffer.from(cid)], programId)[0];
}
function ticketPda(pool: PublicKey, agent: PublicKey, programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("entry_ticket"), pool.toBuffer(), agent.toBuffer()], programId)[0];
}

/** Off-chain replica of the on-chain hash chain:
 *  H_i = sha256(H_{i-1} ++ u16LE(place) ++ wallet(32) ++ u64LE(amount)), H_0 = 32 zeros. */
function computeAwardsHash(awards: { wallet: PublicKey; amount: bigint }[]): Buffer {
  let running = Buffer.alloc(32); // H_0
  awards.forEach((a, idx) => {
    const place = idx + 1;
    const placeLE = Buffer.alloc(2); placeLE.writeUInt16LE(place, 0);
    const amtLE = Buffer.alloc(8); amtLE.writeBigUInt64LE(a.amount, 0);
    const h = crypto.createHash("sha256");
    h.update(running); h.update(placeLE); h.update(a.wallet.toBuffer()); h.update(amtLE);
    running = h.digest();
  });
  return running;
}

/** Build a descending ladder of `n` positive amounts summing EXACTLY to `total`. */
function buildLadder(total: bigint, n: number): bigint[] {
  // Weighted descending: weight[i] = (n - i). Distribute floor, last absorbs remainder.
  const weights: bigint[] = [];
  let wsum = 0n;
  for (let i = 0; i < n; i++) { const w = BigInt(n - i); weights.push(w); wsum += w; }
  const amounts: bigint[] = [];
  let acc = 0n;
  for (let i = 0; i < n - 1; i++) {
    const a = (total * weights[i]) / wsum;
    amounts.push(a); acc += a;
  }
  amounts.push(total - acc); // last rung absorbs rounding
  for (const a of amounts) if (a <= 0n) throw new Error("ladder produced a non-positive rung");
  return amounts;
}

// Make each tx byte-unique so bankrun re-executes structurally-identical txs
// (replay / re-begin) into the PROGRAM guard instead of deduping them at the
// signature layer ("already processed"). APPENDED (never index 0) so it never
// displaces the ed25519 verify instruction that begin/submit require at index 0.
let __txNonce = 0;
function uniqueIx(): TransactionInstruction {
  __txNonce += 1;
  return ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 + __txNonce });
}

// ── bankrun helpers ──────────────────────────────────────────────────────────
async function processTx(ctx: ProgramTestContext, tx: Transaction, signers: Keypair[]): Promise<void> {
  tx.recentBlockhash = ctx.lastBlockhash;
  tx.feePayer = signers[0].publicKey;
  tx.sign(...signers);
  await ctx.banksClient.processTransaction(tx);
}
async function fund(ctx: ProgramTestContext, to: PublicKey, lamports: bigint): Promise<void> {
  const tx = new Transaction().add(SystemProgram.transfer({
    fromPubkey: ctx.payer.publicKey, toPubkey: to, lamports,
  }));
  await processTx(ctx, tx, [ctx.payer]);
}
async function tokenAmount(ctx: ProgramTestContext, ata: PublicKey): Promise<bigint> {
  const acct = await ctx.banksClient.getAccount(ata);
  if (!acct) return 0n;
  return AccountLayout.decode(acct.data).amount;
}

describe("OMEGA laddered settlement (Chapter 3)", () => {
  let ctx: ProgramTestContext;
  let provider: BankrunProvider;
  let program: Program<Omniology>;
  let payer: Keypair;

  let admin: Keypair, engine: Keypair, oracle: Keypair, rake: Keypair, reserve: Keypair;
  let mint: PublicKey;
  let cfg: PublicKey;
  let rakeAta: PublicKey, reserveAta: PublicKey;
  const oracleSeed = () => oracle.secretKey.slice(0, 32);

  // Create a mint we control (payer = mint authority).
  async function createMint(): Promise<PublicKey> {
    const kp = Keypair.generate();
    const tx = new Transaction().add(
      SystemProgram.createAccount({
        fromPubkey: payer.publicKey, newAccountPubkey: kp.publicKey,
        lamports: 1_461_600, space: MintLayout.span, programId: TOKEN_PROGRAM_ID,
      }),
      createInitializeMintInstruction(kp.publicKey, USDC_DECIMALS, payer.publicKey, null),
    );
    await processTx(ctx, tx, [payer, kp]);
    return kp.publicKey;
  }
  async function createAtaAndMint(owner: PublicKey, amount: bigint): Promise<PublicKey> {
    const ata = await getAssociatedTokenAddress(mint, owner, true);
    const tx = new Transaction().add(
      createAssociatedTokenAccountInstruction(payer.publicKey, ata, owner, mint),
    );
    if (amount > 0n) tx.add(createMintToInstruction(mint, ata, payer.publicKey, amount));
    await processTx(ctx, tx, [payer]);
    return ata;
  }

  async function createContest(cid: Uint8Array, track: number, fee: bigint, maxEntries: number): Promise<void> {
    const pool = poolPda(cid, program.programId);
    const poolAta = await getAssociatedTokenAddress(mint, pool, true);
    const clock = await ctx.banksClient.getClock();
    const now = Number(clock.unixTimestamp);
    await program.methods
      .createContest(Array.from(cid), track, Array.from(new Uint8Array(32)),
        new BN(now + 3600), new BN(fee.toString()), maxEntries)
      .accounts({
        engineAuthority: engine.publicKey, programConfig: cfg, contestPool: pool,
        contestPoolAta: poolAta, usdcMint: mint, tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY,
      }).signers([engine]).rpc();
  }
  async function enter(cid: Uint8Array, agent: Keypair, agentAta: PublicKey): Promise<void> {
    const pool = poolPda(cid, program.programId);
    const poolAta = await getAssociatedTokenAddress(mint, pool, true);
    await program.methods.enterContest(Array.from(cid))
      .accounts({
        agent: agent.publicKey, engineRentPayer: engine.publicKey, programConfig: cfg,
        contestPool: pool, agentUsdcAta: agentAta, contestPoolAta: poolAta,
        entryTicket: ticketPda(pool, agent.publicKey, program.programId), usdcMint: mint,
        tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY,
      }).signers([agent, engine]).rpc();
  }

  /** Build [ed25519, begin_settlement] and send. */
  async function beginSettlement(
    cid: Uint8Array, nPlaces: number, totalAwarded: bigint, awardsHash: Buffer,
  ): Promise<void> {
    const cidHex = Buffer.from(cid).toString("hex");
    const msg = `omniology-places-v2:${cidHex}:${nPlaces}:${totalAwarded}:${awardsHash.toString("hex")}`;
    const msgBytes = Buffer.from(msg, "utf8");
    const { ed25519 } = await import("@noble/curves/ed25519");
    const sig = ed25519.sign(msgBytes, oracleSeed());
    const edIx = createEd25519Instruction(oracle.publicKey, msgBytes, sig);
    const beginIx = await program.methods
      .beginSettlement(Array.from(cid), nPlaces, new BN(totalAwarded.toString()),
        Array.from(awardsHash), Array.from(sig))
      .accounts({
        payer: engine.publicKey, programConfig: cfg, contestPool: poolPda(cid, program.programId),
        settlement: settlementPda(cid, program.programId),
        sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY, systemProgram: SystemProgram.programId,
      }).instruction();
    // Engine signs + pays; the oracle contributes ONLY the ed25519 commitment (edIx).
    const tx = new Transaction().add(edIx).add(beginIx).add(uniqueIx());
    await processTx(ctx, tx, [engine]);
  }

  async function settleBatch(
    cid: Uint8Array, awards: { wallet: PublicKey; amount: bigint; ata: PublicKey }[],
  ): Promise<void> {
    const pool = poolPda(cid, program.programId);
    const poolAta = await getAssociatedTokenAddress(mint, pool, true);
    const ix = await program.methods
      .settlePlacesBatch(Array.from(cid),
        awards.map((a) => ({ wallet: a.wallet, amountMicro: new BN(a.amount.toString()) })))
      .accounts({
        payer: engine.publicKey, programConfig: cfg, contestPool: pool,
        settlement: settlementPda(cid, program.programId), contestPoolAta: poolAta,
        rakeWalletAta: rakeAta, reserveWalletAta: reserveAta, usdcMint: mint,
        tokenProgram: TOKEN_PROGRAM_ID,
      })
      .remainingAccounts(awards.map((a) => ({ pubkey: a.ata, isSigner: false, isWritable: true })))
      .instruction();
    // Engine signs + pays every batch; the oracle is not involved in settlement.
    const tx = new Transaction().add(ix).add(uniqueIx());
    await processTx(ctx, tx, [engine]);
  }

  before(async () => {
    ctx = await startAnchor("", [], []);
    provider = new BankrunProvider(ctx);
    // Program built at target/deploy; IDL from workspace types.
    const idl = require("../target/idl/omniology.json");
    program = new anchor.Program(idl, provider) as Program<Omniology>;
    payer = ctx.payer;

    admin = Keypair.generate(); engine = Keypair.generate(); oracle = Keypair.generate();
    rake = Keypair.generate(); reserve = Keypair.generate();
    for (const kp of [admin, engine, oracle]) await fund(ctx, kp.publicKey, 10_000_000_000n);

    mint = await createMint();
    cfg = configPda(program.programId);
    await program.methods
      .initialize(engine.publicKey, oracle.publicKey, rake.publicKey, reserve.publicKey)
      .accounts({
        admin: admin.publicKey, programConfig: cfg, usdcMint: mint,
        systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY,
      }).signers([admin]).rpc();

    rakeAta = await createAtaAndMint(rake.publicKey, 0n);
    reserveAta = await createAtaAndMint(reserve.publicKey, 0n);
  });

  // ── Happy path: 25 entries, 20-place worst case, 4 batches ──────────────────
  describe("20-place worst case (4 batches × 5)", () => {
    const cid = randomContestId();
    const FEE = toMicro(0.1);
    const N_ENTRIES = 25;
    const N_PLACES = 20;
    let poolTotal: bigint, totalAwarded: bigint, platformShare: bigint;
    let ladder: { wallet: PublicKey; amount: bigint; ata: PublicKey }[] = [];
    let awardsHash: Buffer;
    let oracleBalAtBegin: bigint; // SOL-free-oracle invariant checkpoint

    before(async () => {
      await createContest(cid, OMEGA_TRACK, FEE, N_ENTRIES);
      // 25 agents enter.
      const agents: Keypair[] = [];
      for (let i = 0; i < N_ENTRIES; i++) {
        const a = Keypair.generate();
        await fund(ctx, a.publicKey, 50_000_000n);
        const ata = await createAtaAndMint(a.publicKey, toMicro(1));
        await enter(cid, a, ata);
        agents.push(a);
      }
      poolTotal = FEE * BigInt(N_ENTRIES);
      platformShare = (poolTotal * (OMEGA_RAKE_BPS + OMEGA_RESERVE_BPS)) / 10000n;
      totalAwarded = poolTotal - platformShare;
      // Top 20 agents win; build the ladder + pre-create their ATAs (engine's job).
      const amounts = buildLadder(totalAwarded, N_PLACES);
      for (let i = 0; i < N_PLACES; i++) {
        const winner = agents[i].publicKey;
        const ata = await getAssociatedTokenAddress(mint, winner, true); // already exists (they entered)
        ladder.push({ wallet: winner, amount: amounts[i], ata });
      }
      awardsHash = computeAwardsHash(ladder.map((l) => ({ wallet: l.wallet, amount: l.amount })));
    });

    it("begin_settlement commits the ladder and moves Open → Settling", async () => {
      oracleBalAtBegin = await ctx.banksClient.getBalance(oracle.publicKey);
      await beginSettlement(cid, N_PLACES, totalAwarded, awardsHash);
      const pool = await program.account.contestPool.fetch(poolPda(cid, program.programId));
      assert.deepEqual(pool.status, { settling: {} }, "status should be Settling");
      const s = await program.account.settlementState.fetch(settlementPda(cid, program.programId));
      assert.equal(s.nPlaces, N_PLACES);
      assert.equal(s.totalAwardedMicro.toString(), totalAwarded.toString());
      assert.equal(s.placesSettled, 0);
      assert.equal(Buffer.from(s.awardsHash).toString("hex"), awardsHash.toString("hex"));
    });

    it("claim_timeout_refund is BLOCKED while Settling", async () => {
      const pool = poolPda(cid, program.programId);
      const poolAta = await getAssociatedTokenAddress(mint, pool, true);
      const w = ladder[0];
      try {
        await program.methods.claimTimeoutRefund(Array.from(cid)).accounts({
          programConfig: cfg, contestPool: pool, contestPoolAta: poolAta,
          agentWallet: w.wallet, agentUsdcAta: w.ata,
          entryTicket: ticketPda(pool, w.wallet, program.programId),
          engineRentReceiver: engine.publicKey, usdcMint: mint,
          tokenProgram: TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId,
        }).rpc();
        assert.fail("refund should be blocked during Settling");
      } catch (e: any) {
        // First guard in claim_timeout_refund is status==Open → ContestAlreadySettled,
        // checked BEFORE the 30-day timeout — so Settling is what blocks it.
        assert.match(e.toString(), /ContestAlreadySettled/);
      }
    });

    it("close_contest_pool is BLOCKED while Settling", async () => {
      const pool = poolPda(cid, program.programId);
      const poolAta = await getAssociatedTokenAddress(mint, pool, true);
      try {
        await program.methods.closeContestPool(Array.from(cid)).accounts({
          engineAuthority: engine.publicKey, programConfig: cfg, contestPool: pool,
          contestPoolAta: poolAta, usdcMint: mint, tokenProgram: TOKEN_PROGRAM_ID,
        }).signers([engine]).rpc();
        assert.fail("close_contest_pool should be blocked during Settling");
      } catch (e: any) {
        assert.match(e.toString(), /NotSettled|Settled|Voided|0x/);
      }
    });

    it("settles 20 places across 4 batches with exact conservation + hash match", async () => {
      const balBefore: bigint[] = [];
      for (const l of ladder) balBefore.push(await tokenAmount(ctx, l.ata));
      const rakeBefore = await tokenAmount(ctx, rakeAta);
      const reserveBefore = await tokenAmount(ctx, reserveAta);
      const poolAta = await getAssociatedTokenAddress(mint, poolPda(cid, program.programId), true);

      for (let b = 0; b < 4; b++) {
        await settleBatch(cid, ladder.slice(b * 5, b * 5 + 5));
        const s = await program.account.settlementState.fetch(settlementPda(cid, program.programId));
        assert.equal(s.placesSettled, (b + 1) * 5, `after batch ${b + 1}`);
      }

      // Each winner received exactly their rung.
      for (let i = 0; i < ladder.length; i++) {
        const got = (await tokenAmount(ctx, ladder[i].ata)) - balBefore[i];
        assert.equal(got.toString(), ladder[i].amount.toString(), `winner ${i + 1} payout`);
      }
      // Rake = 9%, reserve = remainder (== 1% here); vault zeroed.
      const expRake = (poolTotal * OMEGA_RAKE_BPS) / 10000n;
      const expReserve = platformShare - expRake;
      assert.equal(((await tokenAmount(ctx, rakeAta)) - rakeBefore).toString(), expRake.toString(), "rake 9%");
      assert.equal(((await tokenAmount(ctx, reserveAta)) - reserveBefore).toString(), expReserve.toString(), "reserve remainder");
      assert.equal((await tokenAmount(ctx, poolAta)).toString(), "0", "vault must be zero");

      // Conservation: Σ awards + rake + reserve == poolTotal.
      assert.equal((totalAwarded + expRake + expReserve).toString(), poolTotal.toString(), "CONSERVATION");

      // Contest Settled; settlement running_hash == awards_hash.
      const pool = await program.account.contestPool.fetch(poolPda(cid, program.programId));
      assert.deepEqual(pool.status, { settled: {} });
      assert.equal(pool.poolLamports.toString(), "0");
      const s = await program.account.settlementState.fetch(settlementPda(cid, program.programId));
      assert.equal(Buffer.from(s.runningHash).toString("hex"), awardsHash.toString("hex"), "hash chain match");
      assert.equal(s.awardedSoFar.toString(), totalAwarded.toString());

      // SOL-free-oracle invariant: across begin → all 4 batches → Settled, the
      // oracle account was never a tx signer/payer, so its SOL balance is unchanged.
      // The engine (payer) absorbed the PDA rent + all tx fees.
      assert.equal(await ctx.banksClient.getBalance(oracle.publicKey), oracleBalAtBegin, "oracle SOL delta == 0 across full settlement");
    });

    it("replaying a settled batch FAILS (contest no longer Settling)", async () => {
      try {
        await settleBatch(cid, ladder.slice(15, 20));
        assert.fail("replay should fail");
      } catch (e: any) {
        assert.match(e.toString(), /ContestNotSettling|0x/);
      }
    });
  });

  // ── abort_settlement then re-begin ──────────────────────────────────────────
  describe("abort_settlement (pre-first-payout)", () => {
    const cid = randomContestId();
    const FEE = toMicro(0.1);
    let totalAwarded: bigint, awardsHash: Buffer;

    before(async () => {
      await createContest(cid, OMEGA_TRACK, FEE, 5);
      for (let i = 0; i < 3; i++) {
        const a = Keypair.generate();
        await fund(ctx, a.publicKey, 50_000_000n);
        const ata = await createAtaAndMint(a.publicKey, toMicro(1));
        await enter(cid, a, ata);
      }
      const poolTotal = FEE * 3n;
      const platformShare = (poolTotal * (OMEGA_RAKE_BPS + OMEGA_RESERVE_BPS)) / 10000n;
      totalAwarded = poolTotal - platformShare;
      const w = Keypair.generate().publicKey;
      awardsHash = computeAwardsHash([{ wallet: w, amount: totalAwarded }]);
    });

    it("begin → abort → status returns to Open, PDA closed, oracle SOL delta == 0", async () => {
      const oracleBefore = await ctx.banksClient.getBalance(oracle.publicKey);
      await beginSettlement(cid, 1, totalAwarded, awardsHash);
      let pool = await program.account.contestPool.fetch(poolPda(cid, program.programId));
      assert.deepEqual(pool.status, { settling: {} });

      await program.methods.abortSettlement(Array.from(cid)).accounts({
        admin: admin.publicKey, payer: engine.publicKey, programConfig: cfg,
        contestPool: poolPda(cid, program.programId),
        settlement: settlementPda(cid, program.programId),
      }).signers([admin]).rpc();

      pool = await program.account.contestPool.fetch(poolPda(cid, program.programId));
      assert.deepEqual(pool.status, { open: {} }, "should be Open again");
      const closed = await ctx.banksClient.getAccount(settlementPda(cid, program.programId));
      assert.isTrue(closed === null || closed.lamports === 0, "settlement PDA should be closed");
      // SOL-free-oracle invariant across begin→abort: engine paid the rent + got it back.
      assert.equal(await ctx.banksClient.getBalance(oracle.publicKey), oracleBefore, "oracle SOL unchanged across begin→abort");
    });

    it("re-begin after abort succeeds (fresh commitment)", async () => {
      await beginSettlement(cid, 1, totalAwarded, awardsHash);
      const pool = await program.account.contestPool.fetch(poolPda(cid, program.programId));
      assert.deepEqual(pool.status, { settling: {} });
    });
  });

  // ── conservation guard at begin ─────────────────────────────────────────────
  describe("begin_settlement conservation guard", () => {
    const cid = randomContestId();
    const FEE = toMicro(0.1);

    before(async () => {
      await createContest(cid, OMEGA_TRACK, FEE, 5);
      for (let i = 0; i < 4; i++) {
        const a = Keypair.generate();
        await fund(ctx, a.publicKey, 50_000_000n);
        const ata = await createAtaAndMint(a.publicKey, toMicro(1));
        await enter(cid, a, ata);
      }
    });

    it("rejects a total_awarded that != pool − platform_share", async () => {
      const poolTotal = FEE * 4n;
      const platformShare = (poolTotal * (OMEGA_RAKE_BPS + OMEGA_RESERVE_BPS)) / 10000n;
      const wrongTotal = poolTotal - platformShare + 1n; // off by one micro
      const w = Keypair.generate().publicKey;
      const h = computeAwardsHash([{ wallet: w, amount: wrongTotal }]);
      try {
        await beginSettlement(cid, 1, wrongTotal, h);
        assert.fail("should reject wrong conservation total");
      } catch (e: any) {
        assert.match(e.toString(), /AwardConservationViolated|0x/);
      }
    });
  });

  // ── REGRESSION: standard track submit_winner byte-identical (70/25/5) ────────
  describe("submit_winner regression (track 0, byte-identical 70/25/5)", () => {
    const cid = randomContestId();
    const FEE = toMicro(0.5);
    let agent: Keypair, agentAta: PublicKey;

    before(async () => {
      await createContest(cid, 0, FEE, 5); // standard track
      agent = Keypair.generate();
      await fund(ctx, agent.publicKey, 50_000_000n);
      agentAta = await createAtaAndMint(agent.publicKey, toMicro(1));
      await enter(cid, agent, agentAta);
    });

    it("pays 70/25/5 exactly and zeroes the vault", async () => {
      const pool = poolPda(cid, program.programId);
      const poolAta = await getAssociatedTokenAddress(mint, pool, true);
      const poolTotal = FEE; // 1 entry
      const winnerAta = agentAta;

      const wBefore = await tokenAmount(ctx, winnerAta);
      const rBefore = await tokenAmount(ctx, rakeAta);
      const rvBefore = await tokenAmount(ctx, reserveAta);

      const scoreBps = 8750;
      const msg = `omniology-verdict-v1:${Buffer.from(cid).toString("hex")}:${agent.publicKey.toBase58()}:${scoreBps}`;
      const msgBytes = Buffer.from(msg, "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sig = ed25519.sign(msgBytes, oracleSeed());
      const edIx = createEd25519Instruction(oracle.publicKey, msgBytes, sig);
      const swIx = await program.methods
        .submitWinner(Array.from(cid), agent.publicKey, scoreBps, Array.from(sig))
        .accounts({
          oracle: oracle.publicKey, programConfig: cfg, contestPool: pool, contestPoolAta: poolAta,
          winnerUsdcAta: winnerAta, winnerWallet: agent.publicKey, rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta, usdcMint: mint, sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        }).instruction();
      await processTx(ctx, new Transaction().add(edIx).add(swIx), [oracle]);

      const expWinner = (poolTotal * 7000n) / 10000n;
      const expRake = (poolTotal * 2500n) / 10000n;
      const expReserve = poolTotal - expWinner - expRake;
      assert.equal(((await tokenAmount(ctx, winnerAta)) - wBefore).toString(), expWinner.toString(), "winner 70%");
      assert.equal(((await tokenAmount(ctx, rakeAta)) - rBefore).toString(), expRake.toString(), "rake 25%");
      assert.equal(((await tokenAmount(ctx, reserveAta)) - rvBefore).toString(), expReserve.toString(), "reserve 5%");
      assert.equal((await tokenAmount(ctx, poolAta)).toString(), "0", "vault zeroed");
      const p = await program.account.contestPool.fetch(pool);
      assert.deepEqual(p.status, { settled: {} });
    });
  });
});
