#!/usr/bin/env tsx
/**
 * deploy-devnet.ts — Omniology contract devnet deployment script.
 *
 * Run AFTER: anchor build && anchor deploy --provider.cluster devnet
 *
 * This script initializes the ProgramConfig singleton with the correct
 * authority keys and prints all important addresses for the ops runbook.
 *
 * Usage:
 *   ANCHOR_WALLET=~/.config/solana/admin.json \
 *   SOLANA_RPC_URL=https://api.devnet.solana.com \
 *   ENGINE_PUBKEY=<base58> \
 *   ORACLE_PUBKEY=<base58> \
 *   RAKE_WALLET=<base58> \
 *   RESERVE_WALLET=<base58> \
 *   PROGRAM_ID=<base58> \
 *   USDC_MINT=4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU \
 *   npx tsx scripts/deploy-devnet.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { AnchorProvider, Program, Wallet } from "@coral-xyz/anchor";
import { Connection, Keypair, PublicKey, SystemProgram, SYSVAR_RENT_PUBKEY } from "@solana/web3.js";
import { getAssociatedTokenAddress } from "@solana/spl-token";
import fs from "fs";
import path from "path";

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
  console.log("═══════════════════════════════════════════════════════");
  console.log("  Omniology — Devnet Deployment Script");
  console.log("═══════════════════════════════════════════════════════\n");

  // Load admin keypair
  const walletPath = process.env["ANCHOR_WALLET"] ?? `${process.env["HOME"]}/.config/solana/id.json`;
  const adminKeypair = Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(fs.readFileSync(walletPath, "utf8")))
  );
  console.log(`  Admin:          ${adminKeypair.publicKey.toBase58()}`);

  const enginePubkey  = pubkeyFromEnv("ENGINE_PUBKEY");
  const oraclePubkey  = pubkeyFromEnv("ORACLE_PUBKEY");
  const rakeWallet    = pubkeyFromEnv("RAKE_WALLET");
  const reserveWallet = pubkeyFromEnv("RESERVE_WALLET");
  const programId     = new PublicKey(requireEnv("PROGRAM_ID"));
  const usdcMint      = new PublicKey(requireEnv("USDC_MINT"));
  const rpcUrl        = process.env["SOLANA_RPC_URL"] ?? "https://api.devnet.solana.com";

  console.log(`  Engine:         ${enginePubkey.toBase58()}`);
  console.log(`  Oracle:         ${oraclePubkey.toBase58()}`);
  console.log(`  Rake wallet:    ${rakeWallet.toBase58()}`);
  console.log(`  Reserve wallet: ${reserveWallet.toBase58()}`);
  console.log(`  Program ID:     ${programId.toBase58()}`);
  console.log(`  USDC mint:      ${usdcMint.toBase58()}`);
  console.log(`  RPC:            ${rpcUrl}`);

  // Safety: confirm devnet
  if (!rpcUrl.includes("devnet") && !rpcUrl.includes("dev.")) {
    console.error("\n  ❌ ABORT: RPC URL does not appear to be devnet.");
    console.error("     Use deploy-mainnet.ts for mainnet deployment.");
    process.exit(1);
  }

  const connection = new Connection(rpcUrl, "confirmed");
  const wallet = new Wallet(adminKeypair);
  const provider = new AnchorProvider(connection, wallet, { commitment: "confirmed" });

  // Load IDL
  const idlPath = path.resolve(__dirname, "../target/idl/omniology.json");
  if (!fs.existsSync(idlPath)) {
    console.error(`\n  ❌ IDL not found at ${idlPath}`);
    console.error("     Run: anchor build");
    process.exit(1);
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl, provider);

  // Derive ProgramConfig PDA
  const [configPda, configBump] = PublicKey.findProgramAddressSync(
    [Buffer.from("omniology_config")],
    programId
  );
  console.log(`\n  ProgramConfig PDA: ${configPda.toBase58()} (bump=${configBump})`);

  // Check if already initialized
  let alreadyInitialized = false;
  try {
    await program.account["programConfig"].fetch(configPda);
    alreadyInitialized = true;
    console.log("  ℹ️  ProgramConfig already initialized — skipping initialize()");
  } catch {
    // Not found — proceed with initialization
  }

  if (!alreadyInitialized) {
    console.log("\n  Calling initialize()...");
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
      .rpc();
    console.log(`  ✅ initialize() confirmed: ${tx}`);
    console.log(`     Solscan: https://solscan.io/tx/${tx}?cluster=devnet`);
  }

  // Fetch and display config
  const config = await program.account["programConfig"].fetch(configPda);
  console.log("\n═══════════════════════════════════════════════════════");
  console.log("  Deployment Summary (save this to your secrets manager)");
  console.log("═══════════════════════════════════════════════════════");
  console.log(`  PROGRAM_ID:             ${programId.toBase58()}`);
  console.log(`  PROGRAM_CONFIG_PDA:     ${configPda.toBase58()}`);
  console.log(`  ADMIN:                  ${config.admin.toBase58()}`);
  console.log(`  ENGINE_AUTHORITY:       ${config.engineAuthority.toBase58()}`);
  console.log(`  JUDGE_ORACLE:           ${config.judgeOracle.toBase58()}`);
  console.log(`  RAKE_WALLET:            ${config.rakeWallet.toBase58()}`);
  console.log(`  RESERVE_WALLET:         ${config.reserveWallet.toBase58()}`);
  console.log(`  USDC_MINT:              ${config.usdcMint.toBase58()}`);
  console.log(`  WINNER_BPS:             ${config.winnerBps} (${Number(config.winnerBps) / 100}%)`);
  console.log(`  RAKE_BPS:               ${config.rakeBps} (${Number(config.rakeBps) / 100}%)`);
  console.log(`  RESERVE_BPS:            ${config.reserveBps} (${Number(config.reserveBps) / 100}%)`);
  console.log(`  PAUSED:                 ${config.paused}`);
  console.log("\n  ✅ Devnet deployment complete.");
  console.log("═══════════════════════════════════════════════════════\n");

  // Write addresses to a local file for engine consumption
  const output = {
    network: "devnet",
    programId: programId.toBase58(),
    programConfigPda: configPda.toBase58(),
    deployedAt: new Date().toISOString(),
  };
  const outPath = path.resolve(__dirname, "../deployed-devnet.json");
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2));
  console.log(`  Addresses written to: ${outPath}`);
}

main().catch((err) => {
  console.error("Fatal:", err);
  process.exit(1);
});
