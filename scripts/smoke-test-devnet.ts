#!/usr/bin/env tsx
/**
 * smoke-test-devnet.ts — Omniology contract devnet smoke test.
 *
 * Validates the deployed devnet contract end-to-end with real on-chain
 * transactions. Exercises: create_contest → enter_contest → state assertions.
 *
 * This is the Task #22 gate: if this passes, the engine refactor can proceed.
 *
 * Usage:
 *   cd /path/to/omniology/contract
 *   SOLANA_RPC_URL="https://devnet.helius-rpc.com/?api-key=<KEY>" \
 *   ENGINE_KEYPAIR_PATH="/path/to/engine-keypair.json" \
 *   npx tsx scripts/smoke-test-devnet.ts
 *
 * Required env vars:
 *   ENGINE_KEYPAIR_PATH — path to the engine authority keypair JSON file
 *                         (secretKey as number array, same format as Solana CLI)
 *
 * Optional env vars:
 *   SOLANA_RPC_URL      — defaults to https://api.devnet.solana.com
 *   ANCHOR_WALLET       — path to admin keypair JSON (defaults to ~/.config/solana/id.json)
 *
 * All program addresses are read from deployed-devnet.json — never hardcoded.
 *
 * The script is safe to run multiple times. Each run generates a fresh random
 * contest_id so there are no PDA collisions with prior runs.
 */

import * as anchor from "@coral-xyz/anchor";
import { AnchorProvider, Program, BN, Wallet } from "@coral-xyz/anchor";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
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
import * as crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ── Constants ─────────────────────────────────────────────────────────────────

const SOLSCAN_BASE = "https://solscan.io/tx";
const ENTRY_FEE_USDC = 1_000_000n;    // 1.00 USDC (6 decimals)
const MAX_ENTRIES = 10;
const SUBMISSION_WINDOW_SECS = 300;    // 5 minutes
const AGENT_USDC_FUND = 10_000_000n;  // 10 USDC — enough for multiple runs

// ── Result tracking ───────────────────────────────────────────────────────────

interface StepResult {
  name: string;
  passed: boolean;
  txSig?: string;
  note?: string;
  addresses?: Record<string, string>;
}
const results: StepResult[] = [];

function pass(name: string, txSig?: string, addresses?: Record<string, string>, note?: string): void {
  results.push({ name, passed: true, txSig, addresses, note });
  console.log(`\n  ✅ PASS  ${name}`);
  if (txSig) {
    console.log(`     tx:   ${txSig}`);
    console.log(`     link: ${SOLSCAN_BASE}/${txSig}?cluster=devnet`);
  }
  if (addresses) {
    for (const [k, v] of Object.entries(addresses)) {
      console.log(`     ${k}: ${v}`);
    }
  }
  if (note) console.log(`     note: ${note}`);
}

function fail(name: string, error: unknown, txSig?: string): void {
  const msg = error instanceof Error ? error.message : String(error);
  results.push({ name, passed: false, txSig, note: msg });
  console.error(`\n  ❌ FAIL  ${name}`);
  console.error(`     err:  ${msg}`);
  if (txSig) console.error(`     tx:   ${SOLSCAN_BASE}/${txSig}?cluster=devnet`);
}

function printSummary(): void {
  const passed = results.filter((r) => r.passed).length;
  const failed = results.filter((r) => !r.passed).length;
  console.log("\n══════════════════════════════════════════════════════");
  console.log(`  SMOKE TEST SUMMARY: ${passed} passed, ${failed} failed`);
  console.log("══════════════════════════════════════════════════════");
  for (const r of results) {
    const icon = r.passed ? "✅" : "❌";
    console.log(`  ${icon}  ${r.name}`);
  }
  console.log("══════════════════════════════════════════════════════\n");
  process.exit(failed > 0 ? 1 : 0);
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Load a keypair from a JSON file (secretKey number-array format). */
function loadKeypair(filePath: string): Keypair {
  const expanded = filePath.startsWith("~")
    ? path.join(process.env["HOME"] ?? "/root", filePath.slice(1))
    : filePath;
  const raw = fs.readFileSync(expanded, "utf8");
  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(raw) as number[]));
}

/** Derive ContestPool PDA from contest_id bytes. Seeds: ["contest_pool", contest_id]. */
function deriveContestPoolPda(contestId: Uint8Array, programId: PublicKey): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("contest_pool"), Buffer.from(contestId)],
    programId
  );
}

/** Derive EntryTicket PDA. Seeds: ["entry_ticket", contest_pool_pubkey, agent_wallet]. */
function deriveEntryTicketPda(
  contestPoolPubkey: PublicKey,
  agentWallet: PublicKey,
  programId: PublicKey
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from("entry_ticket"),
      contestPoolPubkey.toBuffer(),
      agentWallet.toBuffer(),
    ],
    programId
  );
}

/** Check whether an account exists on-chain (non-zero lamports). */
async function accountExists(connection: Connection, pubkey: PublicKey): Promise<boolean> {
  const info = await connection.getAccountInfo(pubkey);
  return info !== null && info.lamports > 0;
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log("══════════════════════════════════════════════════════");
  console.log("  Omniology Contract — Devnet Smoke Test");
  console.log("══════════════════════════════════════════════════════\n");

  // ── Load deployed addresses ───────────────────────────────────────────────
  const deployedPath = path.resolve(__dirname, "../deployed-devnet.json");
  if (!fs.existsSync(deployedPath)) {
    console.error(`  ❌ deployed-devnet.json not found at ${deployedPath}`);
    console.error("     Run deploy-devnet.ts first.");
    process.exit(1);
  }
  const deployed = JSON.parse(fs.readFileSync(deployedPath, "utf8")) as {
    programId: string;
    programConfigPda: string;
    engineAuthority?: string;
    usdcMint?: string;
    admin?: string;
  };

  const programId = new PublicKey(deployed.programId);
  const configPda = new PublicKey(deployed.programConfigPda);

  // ── Load IDL ──────────────────────────────────────────────────────────────
  const idlPath = path.resolve(__dirname, "../target/idl/omniology.json");
  if (!fs.existsSync(idlPath)) {
    console.error(`  ❌ IDL not found at ${idlPath}. Run: anchor build`);
    process.exit(1);
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));

  // ── Set up connection + admin provider ───────────────────────────────────
  const rpcUrl =
    process.env["SOLANA_RPC_URL"] ?? "https://api.devnet.solana.com";

  // Safety: only run against devnet
  if (!rpcUrl.includes("devnet") && !rpcUrl.includes("dev.")) {
    console.error(`  ❌ ABORT: RPC URL does not look like devnet: ${rpcUrl}`);
    console.error("     Set SOLANA_RPC_URL to a devnet endpoint.");
    process.exit(1);
  }

  const connection = new Connection(rpcUrl, "confirmed");
  console.log(`  RPC:            ${rpcUrl.split("?")[0]}...`);

  // Load admin keypair (fee payer + USDC mint authority)
  const adminWalletPath =
    process.env["ANCHOR_WALLET"] ??
    path.join(process.env["HOME"] ?? "/root", ".config/solana/id.json");

  if (!fs.existsSync(adminWalletPath)) {
    console.error(`  ❌ Admin keypair not found at ${adminWalletPath}`);
    console.error("     Set ANCHOR_WALLET env var to the correct path.");
    process.exit(1);
  }
  const adminKeypair = loadKeypair(adminWalletPath);
  console.log(`  Admin:          ${adminKeypair.publicKey.toBase58()}`);

  // Load engine keypair
  const engineKeypairPath = process.env["ENGINE_KEYPAIR_PATH"];
  if (!engineKeypairPath) {
    console.error("  ❌ ENGINE_KEYPAIR_PATH env var not set.");
    console.error("");
    console.error("  This script requires the engine authority keypair because:");
    console.error("  1. create_contest: engine_authority must sign");
    console.error("  2. enter_contest:  engine_rent_payer must sign (= engine_authority)");
    console.error("");
    console.error("  To set it:");
    console.error("    export ENGINE_KEYPAIR_PATH=/path/to/engine-keypair.json");
    console.error("    npx tsx scripts/smoke-test-devnet.ts");
    console.error("");
    console.error("  The keypair file should be in Solana CLI JSON format");
    console.error("  (secretKey as a number array, e.g. [12, 34, 56, ...]).");
    process.exit(1);
  }

  let engineKeypair: Keypair;
  try {
    engineKeypair = loadKeypair(engineKeypairPath);
  } catch (err) {
    console.error(`  ❌ Failed to load engine keypair from ${engineKeypairPath}`);
    console.error(`     ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
  console.log(`  Engine:         ${engineKeypair.publicKey.toBase58()}`);

  // ── Build Anchor provider (admin as default wallet/payer) ────────────────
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
    console.error("  ❌ Failed to fetch ProgramConfig — is the contract deployed?");
    console.error(`     ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }

  const usdcMint = new PublicKey(onChainConfig.usdcMint.toBase58());
  const expectedEngineAuthority = new PublicKey(onChainConfig.engineAuthority.toBase58());

  console.log(`  USDC mint:      ${usdcMint.toBase58()}`);
  console.log(`  Engine auth:    ${expectedEngineAuthority.toBase58()}`);
  console.log(`  Paused:         ${String(onChainConfig.paused)}`);

  // Validate engine keypair matches on-chain engine_authority
  if (!engineKeypair.publicKey.equals(expectedEngineAuthority)) {
    console.error("\n  ❌ Engine keypair mismatch!");
    console.error(`     Loaded keypair:         ${engineKeypair.publicKey.toBase58()}`);
    console.error(`     On-chain engine_authority: ${expectedEngineAuthority.toBase58()}`);
    console.error("     Set ENGINE_KEYPAIR_PATH to the correct engine keypair.");
    process.exit(1);
  }

  // Guard: contract must not be paused
  if (onChainConfig.paused) {
    console.error("  ❌ Contract is paused — smoke test cannot proceed.");
    console.error("     Run unpause() with the admin key first.");
    process.exit(1);
  }

  console.log("\n  ✅ ProgramConfig validated. Beginning smoke test...");

  // ═══════════════════════════════════════════════════════════════
  // STEP 1: Fund engine wallet (if needed)
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 1: Fund engine wallet ──");
  try {
    const engineBalance = await connection.getBalance(engineKeypair.publicKey);
    const minBalance = 0.05 * anchor.web3.LAMPORTS_PER_SOL;
    console.log(`     engine balance: ${(engineBalance / anchor.web3.LAMPORTS_PER_SOL).toFixed(4)} SOL`);

    if (engineBalance < minBalance) {
      console.log("     balance below 0.05 SOL — topping up 0.1 SOL from admin...");
      const fundTx = new Transaction().add(
        SystemProgram.transfer({
          fromPubkey: adminKeypair.publicKey,
          toPubkey: engineKeypair.publicKey,
          lamports: 0.1 * anchor.web3.LAMPORTS_PER_SOL,
        })
      );
      const fundSig = await provider.sendAndConfirm(fundTx, [], {
        commitment: "confirmed",
        preflightCommitment: "confirmed",
      });
      pass("Fund engine wallet", fundSig);
    } else {
      pass("Fund engine wallet (already funded — skipped transfer)");
    }
  } catch (err) {
    fail("Fund engine wallet", err);
    printSummary();
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 2: Create agent wallet and mint test USDC
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 2: Set up agent + mint test USDC ──");
  const agentKeypair = Keypair.generate();
  console.log(`     Agent (fresh):  ${agentKeypair.publicKey.toBase58()}`);

  let agentUsdcAta: PublicKey;
  try {
    // Fund agent with SOL for tx fees
    const agentFundTx = new Transaction().add(
      SystemProgram.transfer({
        fromPubkey: adminKeypair.publicKey,
        toPubkey: agentKeypair.publicKey,
        lamports: 0.05 * anchor.web3.LAMPORTS_PER_SOL,
      })
    );
    const agentFundSig = await provider.sendAndConfirm(agentFundTx, [], {
      commitment: "confirmed",
      preflightCommitment: "confirmed",
    });
    console.log(`     funded agent SOL: ${agentFundSig.slice(0, 16)}...`);

    // Create agent USDC ATA (admin pays for ATA creation)
    const agentAtaAccount = await getOrCreateAssociatedTokenAccount(
      connection,
      adminKeypair,   // payer
      usdcMint,
      agentKeypair.publicKey
    );
    agentUsdcAta = agentAtaAccount.address;
    console.log(`     agent USDC ATA: ${agentUsdcAta.toBase58()}`);

    // Mint USDC to agent (admin is mint authority)
    const mintSig = await mintTo(
      connection,
      adminKeypair,                  // payer
      usdcMint,
      agentUsdcAta,
      adminKeypair.publicKey,        // mint authority
      AGENT_USDC_FUND                // 10 USDC
    );

    const agentBalance = (await getAccount(connection, agentUsdcAta)).amount;
    pass(
      "Create agent + mint 10 USDC",
      mintSig,
      {
        agentWallet: agentKeypair.publicKey.toBase58(),
        agentUsdcAta: agentUsdcAta.toBase58(),
        usdcBalance: `${(Number(agentBalance) / 1_000_000).toFixed(6)} USDC`,
      }
    );
  } catch (err) {
    fail("Create agent + mint 10 USDC", err);
    printSummary();
    return; // TypeScript satisfaction — printSummary exits
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 3: create_contest
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 3: create_contest ──");

  // Fresh contest_id for every run — avoids PDA collisions
  const contestId = new Uint8Array(crypto.randomBytes(16));
  const [contestPoolPda] = deriveContestPoolPda(contestId, programId);
  const contestPoolAta = await getAssociatedTokenAddress(
    usdcMint,
    contestPoolPda,
    true // allowOwnerOffCurve = true for PDA
  );

  const themeHash = new Uint8Array(crypto.randomBytes(32));
  const submissionCloseAt = Math.floor(Date.now() / 1000) + SUBMISSION_WINDOW_SECS;

  console.log(`     contestId:       ${Buffer.from(contestId).toString("hex")}`);
  console.log(`     contestPoolPda:  ${contestPoolPda.toBase58()}`);
  console.log(`     contestPoolAta:  ${contestPoolAta.toBase58()}`);
  console.log(`     entryFee:        ${ENTRY_FEE_USDC} micro-USDC (= 1.00 USDC)`);
  console.log(`     maxEntries:      ${MAX_ENTRIES}`);
  console.log(`     submissionClose: ${new Date(submissionCloseAt * 1000).toISOString()}`);

  let createSig: string;
  try {
    createSig = await program.methods
      .createContest(
        Array.from(contestId),
        0,                                         // track: 0 = ART
        Array.from(themeHash),
        new BN(submissionCloseAt),
        new BN(ENTRY_FEE_USDC.toString()),
        MAX_ENTRIES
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
  } catch (err) {
    fail("create_contest", err);
    printSummary();
    return;
  }

  // Assert on-chain state
  let createAssertsPassed = true;
  const poolAfterCreate = await program.account["contestPool"].fetch(contestPoolPda);

  const assertCreate: Array<[string, boolean, string]> = [
    ["ContestPool PDA exists on-chain", await accountExists(connection, contestPoolPda), ""],
    ["ContestPool ATA exists on-chain", await accountExists(connection, contestPoolAta), ""],
    ["entry_count == 0", poolAfterCreate.entryCount === 0, `got ${poolAfterCreate.entryCount}`],
    ["pool_lamports == 0", poolAfterCreate.poolLamports.toString() === "0", `got ${poolAfterCreate.poolLamports}`],
    ["entry_fee == 1_000_000", poolAfterCreate.entryFee.toString() === ENTRY_FEE_USDC.toString(), `got ${poolAfterCreate.entryFee}`],
    ["max_entries == 10", poolAfterCreate.maxEntries === MAX_ENTRIES, `got ${poolAfterCreate.maxEntries}`],
    ["status is Open", JSON.stringify(poolAfterCreate.status) === JSON.stringify({ open: {} }), `got ${JSON.stringify(poolAfterCreate.status)}`],
    ["contest_id matches", Buffer.from(poolAfterCreate.contestId as number[]).toString("hex") === Buffer.from(contestId).toString("hex"), ""],
    ["theme_revealed is false", poolAfterCreate.themeRevealed === false, ""],
    ["timeout_refund_triggered is false", poolAfterCreate.timeoutRefundTriggered === false, ""],
  ];

  for (const [label, ok, detail] of assertCreate) {
    if (ok) {
      console.log(`     ✅ assert: ${label}`);
    } else {
      console.log(`     ❌ assert: ${label}${detail ? ` — ${detail}` : ""}`);
      createAssertsPassed = false;
    }
  }

  // Pool ATA USDC balance should be 0
  const poolAtaBalance = (await getAccount(connection, contestPoolAta)).amount;
  const poolBalanceOk = poolAtaBalance === 0n;
  console.log(`     ${poolBalanceOk ? "✅" : "❌"} assert: pool ATA balance == 0 USDC (got ${poolAtaBalance})`);
  if (!poolBalanceOk) createAssertsPassed = false;

  if (createAssertsPassed) {
    pass(
      "create_contest (all assertions pass)",
      createSig,
      {
        contestPoolPda: contestPoolPda.toBase58(),
        contestPoolAta: contestPoolAta.toBase58(),
      }
    );
  } else {
    fail("create_contest assertions", new Error("One or more state assertions failed — see above"), createSig);
    printSummary();
    return;
  }

  // ═══════════════════════════════════════════════════════════════
  // STEP 4: enter_contest
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Step 4: enter_contest ──");

  const [entryTicketPda] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, programId);
  console.log(`     agentWallet:     ${agentKeypair.publicKey.toBase58()}`);
  console.log(`     entryTicketPda:  ${entryTicketPda.toBase58()}`);

  // Capture agent USDC balance before entry
  const agentBalanceBefore = (await getAccount(connection, agentUsdcAta)).amount;
  const poolAtaBalanceBefore = (await getAccount(connection, contestPoolAta)).amount;

  let enterSig: string;
  try {
    // NOTE: enter_contest requires TWO signers:
    //   - agent: the wallet entering (pays USDC, signer for token transfer authority)
    //   - engineRentPayer: engine_authority (pays EntryTicket PDA rent, per Q2 design)
    enterSig = await program.methods
      .enterContest(Array.from(contestId))
      .accounts({
        agent: agentKeypair.publicKey,
        engineRentPayer: engineKeypair.publicKey,
        programConfig: configPda,
        contestPool: contestPoolPda,
        agentUsdcAta,
        contestPoolAta,
        entryTicket: entryTicketPda,
        usdcMint,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
        rent: SYSVAR_RENT_PUBKEY,
      })
      // Both agent AND engine must sign:
      //   agent          → authorises the SPL token transfer from agentUsdcAta
      //   engineKeypair  → satisfies engine_rent_payer authority check
      .signers([agentKeypair, engineKeypair])
      .rpc({ commitment: "confirmed", preflightCommitment: "confirmed" });
  } catch (err) {
    fail("enter_contest", err);
    printSummary();
    return;
  }

  // Assert on-chain state after entry
  const agentBalanceAfter = (await getAccount(connection, agentUsdcAta)).amount;
  const poolAtaBalanceAfter = (await getAccount(connection, contestPoolAta)).amount;
  const poolAfterEntry = await program.account["contestPool"].fetch(contestPoolPda);

  const agentPaid = agentBalanceBefore - agentBalanceAfter;
  const poolGained = poolAtaBalanceAfter - poolAtaBalanceBefore;

  let entryAssertsPassed = true;
  const assertEntry: Array<[string, boolean, string]> = [
    ["EntryTicket PDA exists on-chain", await accountExists(connection, entryTicketPda), ""],
    ["entry_count == 1", poolAfterEntry.entryCount === 1, `got ${poolAfterEntry.entryCount}`],
    ["pool_lamports == entry_fee", poolAfterEntry.poolLamports.toString() === ENTRY_FEE_USDC.toString(), `got ${poolAfterEntry.poolLamports}`],
    ["status still Open", JSON.stringify(poolAfterEntry.status) === JSON.stringify({ open: {} }), `got ${JSON.stringify(poolAfterEntry.status)}`],
    [`agent paid exactly ${ENTRY_FEE_USDC} micro-USDC`, agentPaid === ENTRY_FEE_USDC, `paid ${agentPaid}`],
    [`pool ATA received exactly ${ENTRY_FEE_USDC} micro-USDC`, poolGained === ENTRY_FEE_USDC, `received ${poolGained}`],
  ];

  // Fetch and validate EntryTicket account contents
  let ticketOk = false;
  try {
    const ticket = await program.account["entryTicket"].fetch(entryTicketPda);
    const ticketPoolMatch = (ticket.contestPool as PublicKey).equals(contestPoolPda);
    const ticketAgentMatch = (ticket.agentWallet as PublicKey).equals(agentKeypair.publicKey);
    const ticketAmountOk = ticket.amountPaid.toString() === ENTRY_FEE_USDC.toString();

    assertEntry.push(["EntryTicket.contest_pool matches ContestPool PDA", ticketPoolMatch, ""]);
    assertEntry.push(["EntryTicket.agent_wallet matches agent", ticketAgentMatch, ""]);
    assertEntry.push([`EntryTicket.amount_paid == ${ENTRY_FEE_USDC}`, ticketAmountOk, `got ${ticket.amountPaid}`]);
    ticketOk = true;
  } catch (err) {
    assertEntry.push(["EntryTicket account fetchable", false, err instanceof Error ? err.message : String(err)]);
  }

  for (const [label, ok, detail] of assertEntry) {
    if (ok) {
      console.log(`     ✅ assert: ${label}`);
    } else {
      console.log(`     ❌ assert: ${label}${detail ? ` — ${detail}` : ""}`);
      entryAssertsPassed = false;
    }
  }

  // Print balance changes
  console.log(`\n     Balance changes:`);
  console.log(`       agent USDC before: ${(Number(agentBalanceBefore) / 1_000_000).toFixed(6)} USDC`);
  console.log(`       agent USDC after:  ${(Number(agentBalanceAfter) / 1_000_000).toFixed(6)} USDC`);
  console.log(`       agent paid:        ${(Number(agentPaid) / 1_000_000).toFixed(6)} USDC`);
  console.log(`       pool ATA before:   ${(Number(poolAtaBalanceBefore) / 1_000_000).toFixed(6)} USDC`);
  console.log(`       pool ATA after:    ${(Number(poolAtaBalanceAfter) / 1_000_000).toFixed(6)} USDC`);
  console.log(`       pool received:     ${(Number(poolGained) / 1_000_000).toFixed(6)} USDC`);

  if (entryAssertsPassed) {
    pass(
      "enter_contest (all assertions pass)",
      enterSig,
      {
        entryTicketPda: entryTicketPda.toBase58(),
        agentWallet: agentKeypair.publicKey.toBase58(),
      }
    );
  } else {
    fail(
      "enter_contest assertions",
      new Error("One or more state assertions failed — see above"),
      enterSig
    );
  }

  // ═══════════════════════════════════════════════════════════════
  // FINAL SUMMARY
  // ═══════════════════════════════════════════════════════════════
  console.log("\n── Contest is now live on devnet (not cleaning up — audit log persists) ──");
  console.log(`     ContestPool PDA:  ${contestPoolPda.toBase58()}`);
  console.log(`     EntryTicket PDA:  ${entryTicketPda.toBase58()}`);
  console.log(`     Pool USDC vault:  ${contestPoolAta.toBase58()}`);
  console.log(`     Pool vault holds: ${(Number(poolAtaBalanceAfter) / 1_000_000).toFixed(6)} USDC`);
  console.log(`     submission_close: ${new Date(submissionCloseAt * 1000).toISOString()} (UTC)`);
  console.log(`     → Contest will auto-void after ${SUBMISSION_WINDOW_SECS}s with no judge verdict.`);

  printSummary();
}

// ── Entry point ───────────────────────────────────────────────────────────────

main().catch((err: unknown) => {
  console.error("\n[smoke-test-devnet] Fatal:", err instanceof Error ? err.stack : String(err));
  process.exit(1);
});
