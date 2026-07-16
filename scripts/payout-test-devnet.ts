#!/usr/bin/env tsx
/**
 * payout-test-devnet.ts — Full contest lifecycle E2E on devnet.
 *
 * Validates the submit_winner path with real Ed25519 oracle signature
 * verification and the on-chain 70/25/5 USDC split.
 *
 * Lifecycle:
 *   1. Load deployed addresses + admin/engine/oracle keypairs.
 *   2. Ensure rake & reserve USDC ATAs exist (destinations for submit_winner CPI).
 *   3. Generate 3 fresh agents; fund each with SOL + 5 USDC.
 *   4. create_contest (engine signs).
 *   5. 3 × enter_contest (each agent + engine sign).
 *   6. reveal_theme (engine signs).
 *   7. Oracle signs verdict for agent[0]; submit_winner with prepended Ed25519 ix.
 *   8. Assert payout math:
 *        - winner gained exactly 70%  of pool
 *        - rake   gained exactly 25%  of pool
 *        - reserve gained exactly  5% of pool
 *        - sum == pool, no dust
 *        - contest_pool_ata balance == 0 after
 *        - contest status == Settled
 *
 * Usage:
 *   ENGINE_KEYPAIR_PATH=/tmp/engine-keypair.json \
 *   ORACLE_KEYPAIR_PATH=/path/to/oracle-keypair.json \
 *   SOLANA_RPC_URL="https://devnet.helius-rpc.com/?api-key=<KEY>" \
 *   npx tsx scripts/payout-test-devnet.ts
 *
 * Idempotent: every run generates a fresh contest_id + fresh agent keypairs.
 * No teardown — contest stays settled on-chain for audit.
 */

import * as anchor from "@coral-xyz/anchor";
import { AnchorProvider, Program, BN, Wallet } from "@coral-xyz/anchor";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  Transaction,
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddress,
  getOrCreateAssociatedTokenAccount,
  mintTo,
  getAccount,
} from "@solana/spl-token";
import { createEd25519Instruction } from "../tests/helpers/ed25519";
import * as crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ── Constants ─────────────────────────────────────────────────────────────────

const SOLSCAN_BASE = "https://solscan.io/tx";
const ENTRY_FEE_USDC = 1_000_000n; // 1.00 USDC
const NUM_AGENTS = 3;
const MAX_ENTRIES = 10;
const SUBMISSION_WINDOW_SECS = 600;
const AGENT_USDC_FUND = 5_000_000n; // 5 USDC per agent
const AGENT_SOL_FUND = 0.01 * anchor.web3.LAMPORTS_PER_SOL;

// Expected payout shares (basis points)
const WINNER_BPS = 7000n;
const RAKE_BPS = 2500n;
const RESERVE_BPS = 500n;
const TOTAL_BPS = 10_000n;

// ── Result tracking ───────────────────────────────────────────────────────────

interface StepResult {
  name: string;
  passed: boolean;
  txSig?: string;
  note?: string;
}
const results: StepResult[] = [];

function pass(name: string, txSig?: string, note?: string): void {
  results.push({ name, passed: true, txSig, note });
  console.log(`\n  ✅ PASS  ${name}`);
  if (txSig) {
    console.log(`     tx:   ${txSig}`);
    console.log(`     link: ${SOLSCAN_BASE}/${txSig}?cluster=devnet`);
  }
  if (note) console.log(`     note: ${note}`);
}

function fail(name: string, error: unknown, txSig?: string): never {
  const msg = error instanceof Error ? error.message : String(error);
  results.push({ name, passed: false, txSig, note: msg });
  console.error(`\n  ❌ FAIL  ${name}`);
  console.error(`     err:  ${msg}`);
  if (txSig) console.error(`     tx:   ${SOLSCAN_BASE}/${txSig}?cluster=devnet`);
  printSummary();
  process.exit(1);
}

function printSummary(): void {
  const passed = results.filter((r) => r.passed).length;
  const failed = results.filter((r) => !r.passed).length;
  console.log("\n══════════════════════════════════════════════════════");
  console.log(`  FULL E2E PAYOUT TEST: ${passed} passed, ${failed} failed`);
  console.log("══════════════════════════════════════════════════════");
  for (const r of results) {
    const icon = r.passed ? "✅" : "❌";
    console.log(`  ${icon}  ${r.name}`);
  }
  console.log("══════════════════════════════════════════════════════\n");
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function loadKeypair(filePath: string): Keypair {
  const expanded = filePath.startsWith("~")
    ? path.join(process.env["HOME"] ?? "/root", filePath.slice(1))
    : filePath;
  const raw = fs.readFileSync(expanded, "utf8");
  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(raw) as number[]));
}

function deriveContestPoolPda(contestId: Uint8Array, programId: PublicKey): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("contest_pool"), Buffer.from(contestId)],
    programId,
  );
}

function deriveEntryTicketPda(
  contestPoolPubkey: PublicKey,
  agentWallet: PublicKey,
  programId: PublicKey,
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from("entry_ticket"),
      contestPoolPubkey.toBuffer(),
      agentWallet.toBuffer(),
    ],
    programId,
  );
}

/** Canonical oracle verdict message — must match lib.rs:submit_winner exactly. */
function buildVerdictMessage(contestId: Uint8Array, winnerWallet: PublicKey, scoreBps: number): string {
  const contestIdHex = Buffer.from(contestId).toString("hex");
  return `omniology-verdict-v1:${contestIdHex}:${winnerWallet.toBase58()}:${scoreBps}`;
}

/** SHA-256(plaintext_utf8 || salt) — matches contract's reveal_theme check. */
function buildThemeHash(plaintext: string, salt: Uint8Array): Uint8Array {
  const h = crypto.createHash("sha256");
  h.update(Buffer.from(plaintext, "utf8"));
  h.update(Buffer.from(salt));
  return new Uint8Array(h.digest());
}

function microToUsdc(amount: bigint): string {
  return (Number(amount) / 1_000_000).toFixed(6);
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log("══════════════════════════════════════════════════════");
  console.log("  Omniology Contract — Full Payout E2E (devnet)");
  console.log("══════════════════════════════════════════════════════\n");

  // ── Load deployed addresses ───────────────────────────────────────────────
  const deployedPath = path.resolve(__dirname, "../deployed-devnet.json");
  if (!fs.existsSync(deployedPath)) fail("Load deployed-devnet.json", new Error(`not found at ${deployedPath}`));
  const deployed = JSON.parse(fs.readFileSync(deployedPath, "utf8")) as {
    programId: string;
    programConfigPda: string;
  };
  const programId = new PublicKey(deployed.programId);
  const configPda = new PublicKey(deployed.programConfigPda);

  // ── Load IDL ──────────────────────────────────────────────────────────────
  const idlPath = path.resolve(__dirname, "../target/idl/omniology.json");
  if (!fs.existsSync(idlPath)) fail("Load IDL", new Error(`not found at ${idlPath} — run anchor build first`));
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));

  // ── Set up connection + admin provider ───────────────────────────────────
  const rpcUrl = process.env["SOLANA_RPC_URL"] ?? "https://api.devnet.solana.com";
  if (!rpcUrl.includes("devnet") && !rpcUrl.includes("dev.")) {
    fail("RPC URL safety check", new Error(`RPC URL does not look like devnet: ${rpcUrl}`));
  }
  const connection = new Connection(rpcUrl, "confirmed");
  console.log(`  RPC:            ${rpcUrl.split("?")[0]}...`);

  // Admin keypair (fee payer + USDC mint authority)
  const adminWalletPath =
    process.env["ANCHOR_WALLET"] ?? path.join(process.env["HOME"] ?? "/root", ".config/solana/id.json");
  if (!fs.existsSync(adminWalletPath)) fail("Load admin keypair", new Error(`not found at ${adminWalletPath}`));
  const adminKeypair = loadKeypair(adminWalletPath);
  console.log(`  Admin:          ${adminKeypair.publicKey.toBase58()}`);

  // Engine keypair
  const engineKeypairPath = process.env["ENGINE_KEYPAIR_PATH"];
  if (!engineKeypairPath) fail("Load engine keypair", new Error("ENGINE_KEYPAIR_PATH env var not set"));
  const engineKeypair = loadKeypair(engineKeypairPath!);
  console.log(`  Engine:         ${engineKeypair.publicKey.toBase58()}`);

  // Oracle keypair
  const oracleKeypairPath = process.env["ORACLE_KEYPAIR_PATH"];
  if (!oracleKeypairPath) fail("Load oracle keypair", new Error("ORACLE_KEYPAIR_PATH env var not set"));
  const oracleKeypair = loadKeypair(oracleKeypairPath!);
  console.log(`  Oracle:         ${oracleKeypair.publicKey.toBase58()}`);

  const adminWallet = new Wallet(adminKeypair);
  const provider = new AnchorProvider(connection, adminWallet, {
    commitment: "confirmed",
    preflightCommitment: "confirmed",
  });
  const program = new Program(idl, provider);

  // ── Fetch and validate ProgramConfig ─────────────────────────────────────
  console.log(`\n  Program ID:     ${programId.toBase58()}`);
  console.log(`  Config PDA:     ${configPda.toBase58()}`);

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let onChainConfig: any;
  try {
    onChainConfig = await program.account["programConfig"].fetch(configPda);
  } catch (err) {
    fail("Fetch ProgramConfig", err);
  }

  const usdcMint = new PublicKey(onChainConfig.usdcMint.toBase58());
  const expectedEngine = new PublicKey(onChainConfig.engineAuthority.toBase58());
  const expectedOracle = new PublicKey(onChainConfig.judgeOracle.toBase58());
  const rakeWallet = new PublicKey(onChainConfig.rakeWallet.toBase58());
  const reserveWallet = new PublicKey(onChainConfig.reserveWallet.toBase58());

  console.log(`  USDC mint:      ${usdcMint.toBase58()}`);
  console.log(`  Engine auth:    ${expectedEngine.toBase58()}`);
  console.log(`  Oracle:         ${expectedOracle.toBase58()}`);
  console.log(`  Rake wallet:    ${rakeWallet.toBase58()}`);
  console.log(`  Reserve wallet: ${reserveWallet.toBase58()}`);
  console.log(`  Paused:         ${String(onChainConfig.paused)}`);

  if (!engineKeypair.publicKey.equals(expectedEngine)) {
    fail("Engine keypair sanity", new Error(`mismatch: loaded ${engineKeypair.publicKey.toBase58()} vs on-chain ${expectedEngine.toBase58()}`));
  }
  if (!oracleKeypair.publicKey.equals(expectedOracle)) {
    fail("Oracle keypair sanity", new Error(`mismatch: loaded ${oracleKeypair.publicKey.toBase58()} vs on-chain ${expectedOracle.toBase58()}`));
  }
  if (onChainConfig.paused) {
    fail("Contract paused check", new Error("contract is paused — cannot run payout test"));
  }

  pass("ProgramConfig validated (engine + oracle keypairs match on-chain authorities)");

  // ═══════════════════════════════════════════════════════════════
  // STEP 1: Ensure engine has SOL
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 1: Ensure engine wallet has SOL ──");
  try {
    const engineBalance = await connection.getBalance(engineKeypair.publicKey);
    console.log(`     engine balance: ${(engineBalance / anchor.web3.LAMPORTS_PER_SOL).toFixed(4)} SOL`);
    const minBalance = 0.05 * anchor.web3.LAMPORTS_PER_SOL;
    if (engineBalance < minBalance) {
      console.log("     below 0.05 SOL — topping up 0.1 SOL from admin...");
      const fundTx = new Transaction().add(
        SystemProgram.transfer({
          fromPubkey: adminKeypair.publicKey,
          toPubkey: engineKeypair.publicKey,
          lamports: 0.1 * anchor.web3.LAMPORTS_PER_SOL,
        }),
      );
      const sig = await provider.sendAndConfirm(fundTx, [], {
        commitment: "confirmed",
        preflightCommitment: "confirmed",
      });
      pass("Fund engine wallet", sig);
    } else {
      pass("Engine wallet already funded");
    }
  } catch (err) {
    fail("Fund engine wallet", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 2: Ensure rake + reserve USDC ATAs exist (payout destinations)
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 2: Ensure rake + reserve USDC ATAs exist ──");
  let rakeAta: PublicKey;
  let reserveAta: PublicKey;
  try {
    const rakeAtaAccount = await getOrCreateAssociatedTokenAccount(
      connection,
      adminKeypair, // payer
      usdcMint,
      rakeWallet,
    );
    rakeAta = rakeAtaAccount.address;
    console.log(`     rake USDC ATA:    ${rakeAta.toBase58()}`);

    const reserveAtaAccount = await getOrCreateAssociatedTokenAccount(
      connection,
      adminKeypair, // payer
      usdcMint,
      reserveWallet,
    );
    reserveAta = reserveAtaAccount.address;
    console.log(`     reserve USDC ATA: ${reserveAta.toBase58()}`);

    pass("Rake + reserve USDC ATAs ready");
  } catch (err) {
    fail("Create rake/reserve ATAs", err);
  }

  // Capture rake + reserve balances BEFORE settlement
  const rakeBalBefore = (await getAccount(connection, rakeAta!)).amount;
  const reserveBalBefore = (await getAccount(connection, reserveAta!)).amount;

  // ═══════════════════════════════════════════════════════════════
  // STEP 3: Generate + fund 3 fresh agents
  // ═══════════════════════════════════════════════════════════════
  console.log(`\n── Step 3: Generate + fund ${NUM_AGENTS} fresh agents ──`);
  const agents: { kp: Keypair; ata: PublicKey }[] = [];
  try {
    for (let i = 0; i < NUM_AGENTS; i++) {
      const kp = Keypair.generate();

      // Fund agent with SOL
      const fundTx = new Transaction().add(
        SystemProgram.transfer({
          fromPubkey: adminKeypair.publicKey,
          toPubkey: kp.publicKey,
          lamports: AGENT_SOL_FUND,
        }),
      );
      await provider.sendAndConfirm(fundTx, [], {
        commitment: "confirmed",
        preflightCommitment: "confirmed",
      });

      // Create agent USDC ATA + mint USDC
      const ataAcc = await getOrCreateAssociatedTokenAccount(
        connection,
        adminKeypair,
        usdcMint,
        kp.publicKey,
      );
      await mintTo(
        connection,
        adminKeypair,
        usdcMint,
        ataAcc.address,
        adminKeypair.publicKey,
        AGENT_USDC_FUND,
      );
      agents.push({ kp, ata: ataAcc.address });
      console.log(`     agent[${i}]: ${kp.publicKey.toBase58()} (5 USDC)`);
    }
    pass(`${NUM_AGENTS} fresh agents funded with SOL + 5 USDC each`);
  } catch (err) {
    fail("Fund agents", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 4: create_contest
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 4: create_contest ──");
  const contestId = new Uint8Array(crypto.randomBytes(16));
  const [contestPoolPda] = deriveContestPoolPda(contestId, programId);
  const contestPoolAta = await getAssociatedTokenAddress(usdcMint, contestPoolPda, true);

  const themePlaintext = "Generate a marketing tagline for a robot painter";
  const themeSalt = new Uint8Array(crypto.randomBytes(32));
  const themeHash = buildThemeHash(themePlaintext, themeSalt);
  const submissionCloseAt = Math.floor(Date.now() / 1000) + SUBMISSION_WINDOW_SECS;

  console.log(`     contestId:       ${Buffer.from(contestId).toString("hex")}`);
  console.log(`     contestPoolPda:  ${contestPoolPda.toBase58()}`);
  console.log(`     contestPoolAta:  ${contestPoolAta.toBase58()}`);
  console.log(`     entryFee:        1.00 USDC`);
  console.log(`     maxEntries:      ${MAX_ENTRIES}`);
  console.log(`     submissionClose: ${new Date(submissionCloseAt * 1000).toISOString()}`);

  try {
    const sig = await program.methods
      .createContest(
        Array.from(contestId),
        0, // track: 0 = ART
        Array.from(themeHash),
        new BN(submissionCloseAt),
        new BN(ENTRY_FEE_USDC.toString()),
        MAX_ENTRIES,
      )
      .accounts({
        engineAuthority: engineKeypair.publicKey,
        programConfig: configPda,
        contestPool: contestPoolPda,
        contestPoolAta,
        usdcMint,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
        rent: SYSVAR_RENT_PUBKEY,
      })
      .signers([engineKeypair])
      .rpc({ commitment: "confirmed", preflightCommitment: "confirmed" });
    pass("create_contest", sig);
  } catch (err) {
    fail("create_contest", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 5: 3 × enter_contest
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 5: 3 × enter_contest ──");
  try {
    for (let i = 0; i < agents.length; i++) {
      const agent = agents[i]!;
      const [ticketPda] = deriveEntryTicketPda(contestPoolPda, agent.kp.publicKey, programId);

      const sig = await program.methods
        .enterContest(Array.from(contestId))
        .accounts({
          agent: agent.kp.publicKey,
          engineRentPayer: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          agentUsdcAta: agent.ata,
          contestPoolAta,
          entryTicket: ticketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([agent.kp, engineKeypair])
        .rpc({ commitment: "confirmed", preflightCommitment: "confirmed" });
      console.log(`     agent[${i}] entered: ${sig.slice(0, 16)}...`);
    }

    // Verify pool state
    const poolAfterEntries = await program.account["contestPool"].fetch(contestPoolPda);
    const poolAtaBalance = (await getAccount(connection, contestPoolAta)).amount;
    const expectedPool = ENTRY_FEE_USDC * BigInt(NUM_AGENTS);

    if (poolAfterEntries.entryCount !== NUM_AGENTS) {
      fail(`enter_contest entry_count check`, new Error(`expected ${NUM_AGENTS}, got ${poolAfterEntries.entryCount}`));
    }
    if (poolAtaBalance !== expectedPool) {
      fail(`enter_contest pool balance check`, new Error(`expected ${expectedPool}, got ${poolAtaBalance}`));
    }
    if (poolAfterEntries.poolLamports.toString() !== expectedPool.toString()) {
      fail(`enter_contest pool_lamports check`, new Error(`expected ${expectedPool}, got ${poolAfterEntries.poolLamports}`));
    }
    pass(`${NUM_AGENTS} entries accepted; pool = ${microToUsdc(expectedPool)} USDC`);
  } catch (err) {
    fail("enter_contest loop", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 6: reveal_theme
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 6: reveal_theme ──");
  try {
    const sig = await program.methods
      .revealTheme(Array.from(contestId), themePlaintext, Array.from(themeSalt))
      .accounts({
        engineAuthority: engineKeypair.publicKey,
        programConfig: configPda,
        contestPool: contestPoolPda,
      })
      .signers([engineKeypair])
      .rpc({ commitment: "confirmed", preflightCommitment: "confirmed" });

    const pool = await program.account["contestPool"].fetch(contestPoolPda);
    if (!pool.themeRevealed) {
      fail("reveal_theme flag check", new Error("themeRevealed is still false"), sig);
    }
    pass("reveal_theme (themeRevealed = true)", sig);
  } catch (err) {
    fail("reveal_theme", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 7: Oracle signs verdict + submit_winner
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 7: Oracle signs verdict + submit_winner ──");

  const winner = agents[0]!;
  const winnerAta = winner.ata;
  const scoreBps = 9100; // 91.00
  const verdictMsg = buildVerdictMessage(contestId, winner.kp.publicKey, scoreBps);
  const verdictBytes = Buffer.from(verdictMsg, "utf8");

  console.log(`     winner:          ${winner.kp.publicKey.toBase58()}`);
  console.log(`     scoreBps:        ${scoreBps}`);
  console.log(`     verdict msg:     "${verdictMsg}"`);

  // Sign with oracle's ed25519 seed (first 32 bytes of secretKey).
  const { ed25519 } = await import("@noble/curves/ed25519");
  const sigBytes = ed25519.sign(verdictBytes, oracleKeypair.secretKey.slice(0, 32));

  // Capture balances BEFORE settlement
  const winnerBalBefore = (await getAccount(connection, winnerAta)).amount;
  const poolBalBefore = (await getAccount(connection, contestPoolAta)).amount;
  console.log(`     pool before:     ${microToUsdc(poolBalBefore)} USDC`);
  console.log(`     winner before:   ${microToUsdc(winnerBalBefore)} USDC`);
  console.log(`     rake before:     ${microToUsdc(rakeBalBefore)} USDC`);
  console.log(`     reserve before:  ${microToUsdc(reserveBalBefore)} USDC`);

  let submitSig: string | undefined;
  try {
    const ed25519Ix = createEd25519Instruction(oracleKeypair.publicKey, verdictBytes, sigBytes);
    const submitIx = await program.methods
      .submitWinner(Array.from(contestId), winner.kp.publicKey, scoreBps, Array.from(sigBytes))
      .accounts({
        oracle: oracleKeypair.publicKey,
        programConfig: configPda,
        contestPool: contestPoolPda,
        contestPoolAta,
        winnerUsdcAta: winnerAta,
        winnerWallet: winner.kp.publicKey,
        rakeWalletAta: rakeAta!,
        reserveWalletAta: reserveAta!,
        usdcMint,
        sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .signers([oracleKeypair])
      .instruction();

    // Two-ix tx: [ed25519 verify, submit_winner]
    const tx = new Transaction().add(ed25519Ix).add(submitIx);
    submitSig = await provider.sendAndConfirm(tx, [oracleKeypair], {
      commitment: "confirmed",
      preflightCommitment: "confirmed",
    });
    pass("submit_winner (tx confirmed)", submitSig);
  } catch (err) {
    fail("submit_winner", err);
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 8: Assert payout math (70/25/5 exact split)
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 8: Assert payout math ──");

  const winnerBalAfter = (await getAccount(connection, winnerAta)).amount;
  const rakeBalAfter = (await getAccount(connection, rakeAta!)).amount;
  const reserveBalAfter = (await getAccount(connection, reserveAta!)).amount;
  const poolBalAfter = (await getAccount(connection, contestPoolAta)).amount;

  const winnerGained = winnerBalAfter - winnerBalBefore;
  const rakeGained = rakeBalAfter - rakeBalBefore;
  const reserveGained = reserveBalAfter - reserveBalBefore;

  // Compute expected amounts using integer math (matches contract)
  const expectedWinner = (poolBalBefore * WINNER_BPS) / TOTAL_BPS;
  const expectedRake = (poolBalBefore * RAKE_BPS) / TOTAL_BPS;
  const expectedReserve = poolBalBefore - expectedWinner - expectedRake; // catches rounding remainder

  console.log(`     pool was:        ${microToUsdc(poolBalBefore)} USDC (${poolBalBefore} micro)`);
  console.log(`     winner gained:   ${microToUsdc(winnerGained)} USDC (${winnerGained} micro, expected ${expectedWinner})`);
  console.log(`     rake gained:     ${microToUsdc(rakeGained)} USDC (${rakeGained} micro, expected ${expectedRake})`);
  console.log(`     reserve gained:  ${microToUsdc(reserveGained)} USDC (${reserveGained} micro, expected ${expectedReserve})`);
  console.log(`     pool after:      ${microToUsdc(poolBalAfter)} USDC (${poolBalAfter} micro)`);

  const sumGained = winnerGained + rakeGained + reserveGained;

  // Hard assertions
  const checks: Array<[string, boolean, string]> = [
    [`winner gained exactly ${expectedWinner} (70%)`, winnerGained === expectedWinner, `got ${winnerGained}`],
    [`rake gained exactly ${expectedRake} (25%)`, rakeGained === expectedRake, `got ${rakeGained}`],
    [`reserve gained exactly ${expectedReserve} (5%)`, reserveGained === expectedReserve, `got ${reserveGained}`],
    [`sum == pool (no dust)`, sumGained === poolBalBefore, `sum=${sumGained}, pool=${poolBalBefore}`],
    [`contest_pool_ata balance == 0`, poolBalAfter === 0n, `got ${poolBalAfter}`],
  ];

  // Contest status assertion
  const poolAfterSettle = await program.account["contestPool"].fetch(contestPoolPda);
  const statusObj = poolAfterSettle.status;
  const isSettled = Object.prototype.hasOwnProperty.call(statusObj, "settled");
  checks.push([`contest status == Settled`, isSettled, `got ${JSON.stringify(statusObj)}`]);

  // judge_sig stored on contest_pool matches the sig we sent
  const storedSig = poolAfterSettle.judgeSig as number[];
  const sigMatches = Buffer.from(storedSig).equals(Buffer.from(sigBytes));
  checks.push([`judge_sig stored on contest_pool matches submitted sig`, sigMatches, ""]);

  // winner_wallet matches
  const storedWinner = poolAfterSettle.winnerWallet as PublicKey | null;
  const winnerMatches = storedWinner !== null && storedWinner.equals(winner.kp.publicKey);
  checks.push([`winner_wallet on contest_pool matches agent[0]`, winnerMatches, storedWinner ? storedWinner.toBase58() : "null"]);

  let allOk = true;
  for (const [label, ok, detail] of checks) {
    if (ok) {
      console.log(`     ✅ ${label}`);
    } else {
      console.log(`     ❌ ${label}${detail ? ` — ${detail}` : ""}`);
      allOk = false;
    }
  }

  if (allOk) {
    pass("Payout math: 70/25/5 exact split, sum invariant holds, pool zeroed, status Settled");
  } else {
    fail("Payout math assertions", new Error("one or more payout assertions failed — see above"), submitSig);
  }

  // ── Headline ─────────────────────────────────────────────────────────────
  console.log("\n══════════════════════════════════════════════════════");
  console.log("  PAYOUT HEADLINE");
  console.log("══════════════════════════════════════════════════════");
  console.log(`  Winner received: ${microToUsdc(winnerGained)} USDC ${winnerGained === expectedWinner ? "✓" : "✗"}`);
  console.log(`  Rake received:   ${microToUsdc(rakeGained)} USDC ${rakeGained === expectedRake ? "✓" : "✗"}`);
  console.log(`  Reserve received: ${microToUsdc(reserveGained)} USDC ${reserveGained === expectedReserve ? "✓" : "✗"}`);
  console.log(`  Pool balance:    ${microToUsdc(poolBalAfter)} USDC ${poolBalAfter === 0n ? "✓" : "✗"}`);
  console.log("══════════════════════════════════════════════════════");

  if (submitSig) {
    console.log(`\n  submit_winner tx: ${SOLSCAN_BASE}/${submitSig}?cluster=devnet`);
  }
  console.log(`  contest PDA:      ${contestPoolPda.toBase58()}`);
  console.log(`  contest ID:       ${Buffer.from(contestId).toString("hex")}\n`);

  printSummary();
  process.exit(results.some((r) => !r.passed) ? 1 : 0);
}

main().catch((err: unknown) => {
  console.error("\n[payout-test-devnet] Fatal:", err instanceof Error ? err.stack : String(err));
  process.exit(1);
});
