#!/usr/bin/env tsx
/**
 * deploy-mainnet.ts — Omniology contract mainnet deployment script.
 *
 * ⚠️  WARNING: This script deploys to MAINNET. Real money is at stake.
 *
 * Pre-deployment checklist (DO NOT skip):
 * [ ] anchor build completed cleanly
 * [ ] anchor verify passed (source matches binary)
 * [ ] All tests pass: anchor test
 * [ ] 24h+ devnet soak test completed with zero disputes
 * [ ] Source code published to https://verify.anchor.so
 * [ ] Admin key secured (hardware wallet or cold storage)
 * [ ] Oracle key rotated from devnet key to fresh mainnet key
 * [ ] Rake and Reserve wallet ATAs funded with ≥0.002 SOL for ATA creation
 * [ ] Matthew has read and approved omniology_smart_contract_spec.md
 *
 * Usage:
 *   ANCHOR_WALLET=~/.config/solana/admin.json \
 *   SOLANA_RPC_URL=https://mainnet.helius-rpc.com/?api-key=... \
 *   ENGINE_PUBKEY=<base58> \
 *   ORACLE_PUBKEY=<base58> \
 *   RAKE_WALLET=<base58> \
 *   RESERVE_WALLET=<base58> \
 *   PROGRAM_ID=<base58> \
 *   USDC_MINT=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v \
 *   I_HAVE_COMPLETED_THE_CHECKLIST=yes \
 *   npx tsx scripts/deploy-mainnet.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { AnchorProvider, Program, Wallet } from "@coral-xyz/anchor";
import { Connection, Keypair, PublicKey, SystemProgram, SYSVAR_RENT_PUBKEY } from "@solana/web3.js";
import * as readline from "readline";
import fs from "fs";
import path from "path";

// ── Confirmation prompt ───────────────────────────────────────────────────────

function prompt(question: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

// ── Load environment ──────────────────────────────────────────────────────────

function requireEnv(key: string): string {
  const v = process.env[key];
  if (!v) throw new Error(`Missing required env var: ${key}`);
  return v;
}

function pubkeyFromEnv(key: string): PublicKey {
  return new PublicKey(requireEnv(key));
}

async function main() {
  console.log("\n╔═══════════════════════════════════════════════════════╗");
  console.log("║   Omniology — MAINNET Deployment Script               ║");
  console.log("║   ⚠️  THIS DEPLOYS AN IMMUTABLE CONTRACT TO MAINNET  ║");
  console.log("╚═══════════════════════════════════════════════════════╝\n");

  // ── Safety gate 1: explicit checklist confirmation ────────────────────────
  const checklistConfirmed = process.env["I_HAVE_COMPLETED_THE_CHECKLIST"];
  if (checklistConfirmed?.toLowerCase() !== "yes") {
    console.error("  ❌ ABORT: Set I_HAVE_COMPLETED_THE_CHECKLIST=yes after completing the");
    console.error("     pre-deployment checklist in the script header.");
    process.exit(1);
  }

  const walletPath = process.env["ANCHOR_WALLET"] ?? `${process.env["HOME"]}/.config/solana/id.json`;
  const adminKeypair = Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(fs.readFileSync(walletPath, "utf8")))
  );

  const enginePubkey  = pubkeyFromEnv("ENGINE_PUBKEY");
  const oraclePubkey  = pubkeyFromEnv("ORACLE_PUBKEY");
  const rakeWallet    = pubkeyFromEnv("RAKE_WALLET");
  const reserveWallet = pubkeyFromEnv("RESERVE_WALLET");
  const programId     = new PublicKey(requireEnv("PROGRAM_ID"));
  const usdcMint      = new PublicKey(requireEnv("USDC_MINT"));
  const rpcUrl        = requireEnv("SOLANA_RPC_URL");

  // Safety: confirm mainnet USDC
  if (usdcMint.toBase58() !== "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v") {
    console.error("  ❌ ABORT: USDC_MINT does not match mainnet USDC.");
    console.error(`     Expected: EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`);
    console.error(`     Got:      ${usdcMint.toBase58()}`);
    process.exit(1);
  }

  // Safety: confirm not devnet
  if (rpcUrl.includes("devnet") || rpcUrl.includes("testnet")) {
    console.error("  ❌ ABORT: RPC URL looks like devnet/testnet. Use deploy-devnet.ts instead.");
    process.exit(1);
  }

  console.log("  Configuration to deploy:");
  console.log(`    Admin:          ${adminKeypair.publicKey.toBase58()}`);
  console.log(`    Engine:         ${enginePubkey.toBase58()}`);
  console.log(`    Oracle:         ${oraclePubkey.toBase58()}`);
  console.log(`    Rake wallet:    ${rakeWallet.toBase58()}`);
  console.log(`    Reserve wallet: ${reserveWallet.toBase58()}`);
  console.log(`    Program ID:     ${programId.toBase58()}`);
  console.log(`    USDC mint:      ${usdcMint.toBase58()}`);
  console.log(`    RPC:            ${rpcUrl.substring(0, 50)}...`);
  console.log("");
  console.log("  Split percentages (IMMUTABLE after deployment):");
  console.log("    Winner:  70%  (7000 bps)");
  console.log("    Rake:    25%  (2500 bps)");
  console.log("    Reserve:  5%  (500 bps)");

  // ── Safety gate 2: interactive confirmation ───────────────────────────────
  console.log("\n  ⚠️  This program will be deployed WITHOUT an upgrade authority.");
  console.log("     The 70/25/5 split CANNOT be changed after deployment.");
  console.log("     There is NO withdraw_all or drain instruction.\n");

  const confirm1 = await prompt("  Type 'DEPLOY MAINNET' to confirm: ");
  if (confirm1 !== "DEPLOY MAINNET") {
    console.log("  Aborted.");
    process.exit(0);
  }

  const confirm2 = await prompt(`  Confirm admin pubkey (first 8 chars): `);
  const adminFirst8 = adminKeypair.publicKey.toBase58().substring(0, 8);
  if (confirm2 !== adminFirst8) {
    console.error(`  ❌ Admin key mismatch. Expected: ${adminFirst8}`);
    process.exit(1);
  }

  console.log("\n  Proceeding with mainnet deployment...\n");

  const connection = new Connection(rpcUrl, "confirmed");
  const wallet = new Wallet(adminKeypair);
  const provider = new AnchorProvider(connection, wallet, { commitment: "confirmed" });

  // Load IDL
  const idlPath = path.resolve(__dirname, "../target/idl/omniology.json");
  if (!fs.existsSync(idlPath)) {
    console.error(`  ❌ IDL not found at ${idlPath}. Run: anchor build`);
    process.exit(1);
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl, provider);

  // Derive ProgramConfig PDA
  const [configPda, configBump] = PublicKey.findProgramAddressSync(
    [Buffer.from("omniology_config")],
    programId
  );
  console.log(`  ProgramConfig PDA: ${configPda.toBase58()}`);

  // Check not already initialized
  try {
    await program.account["programConfig"].fetch(configPda);
    console.error("  ❌ ABORT: ProgramConfig already initialized on mainnet.");
    console.error("     This program has already been deployed. Do not re-initialize.");
    process.exit(1);
  } catch {
    // Expected — not yet initialized
  }

  console.log("  Calling initialize()...");
  const tx = await program.methods
    .initialize(enginePubkey, oraclePubkey, rakeWallet, reserveWallet)
    .accounts({
      admin: adminKeypair.publicKey,
      programConfig: configPda,
      usdcMint,
      systemProgram: SystemProgram.programId,
      rent: SYSVAR_RENT_PUBKEY,
    })
    .signers([adminKeypair])
    .rpc({ commitment: "confirmed" });

  console.log(`\n  ✅ initialize() confirmed!`);
  console.log(`     TX:       ${tx}`);
  console.log(`     Solscan:  https://solscan.io/tx/${tx}`);

  const config = await program.account["programConfig"].fetch(configPda);
  console.log("\n╔═══════════════════════════════════════════════════════╗");
  console.log("║   MAINNET DEPLOYMENT COMPLETE — SAVE THESE VALUES    ║");
  console.log("╚═══════════════════════════════════════════════════════╝");
  console.log(`  PROGRAM_ID:             ${programId.toBase58()}`);
  console.log(`  PROGRAM_CONFIG_PDA:     ${configPda.toBase58()}`);
  console.log(`  ADMIN:                  ${config.admin.toBase58()}`);
  console.log(`  ENGINE_AUTHORITY:       ${config.engineAuthority.toBase58()}`);
  console.log(`  JUDGE_ORACLE:           ${config.judgeOracle.toBase58()}`);
  console.log(`  RAKE_WALLET:            ${config.rakeWallet.toBase58()}`);
  console.log(`  RESERVE_WALLET:         ${config.reserveWallet.toBase58()}`);
  console.log(`  USDC_MINT:              ${config.usdcMint.toBase58()}`);
  console.log("\n  NEXT STEPS:");
  console.log("  1. Publish source to https://verify.anchor.so");
  console.log("  2. Add OMNIOLOGY_PROGRAM_ID to Fly.io secrets");
  console.log("  3. Update Anchor.toml [programs.mainnet] with the program ID");
  console.log("  4. Notify engine team to use the new contract for contest creation");
  console.log("═══════════════════════════════════════════════════════\n");

  const output = {
    network: "mainnet",
    programId: programId.toBase58(),
    programConfigPda: configPda.toBase58(),
    deployedAt: new Date().toISOString(),
    initTx: tx,
  };
  const outPath = path.resolve(__dirname, "../deployed-mainnet.json");
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2));
  console.log(`  Addresses written to: ${outPath}`);
}

main().catch((err) => {
  console.error("\nFatal:", err);
  process.exit(1);
});
