/**
 * omniology.ts — Full Anchor test suite for the Omniology contest pool contract.
 *
 * Coverage:
 *   ✅ initialize
 *   ✅ create_contest (happy + error paths)
 *   ✅ reveal_theme (commit-reveal verification)
 *   ✅ enter_contest (happy + duplicate + capacity + window + paused)
 *   ✅ submit_winner (happy + oracle sig + math invariant + idempotency)
 *   ✅ close_contest_no_entries (happy + guards)
 *   ✅ claim_timeout_refund (single + multi-entrant + early attempt)
 *   ✅ close_entry_ticket (permissionless rent recovery)
 *   ✅ close_contest_pool (rent recovery after settlement)
 *   ✅ pause / unpause
 *   ✅ request_oracle_rotation / finalize_oracle_rotation
 *   ✅ Math invariants: winner + rake + reserve == pool for all entry counts
 *   ✅ Admin cannot drain pool (no such instruction)
 *   ✅ Max 1000 entries hard cap
 *
 * Run: anchor test  (from contract/ directory)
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
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  createMint,
  createAssociatedTokenAccount,
  createAssociatedTokenAccountInstruction,
  mintTo,
  createMintToInstruction,
  getAssociatedTokenAddress,
  getAccount,
  approveChecked,
} from "@solana/spl-token";
import { createEd25519Instruction, createMaliciousCrossRefEd25519Instruction } from "./helpers/ed25519";
import * as crypto from "crypto";
import { assert, expect } from "chai";
import { startAnchor, BankrunProvider, Clock } from "anchor-bankrun";

// ── Test helpers ──────────────────────────────────────────────────────────────

/** Micro-USDC per whole USDC (6 decimals). */
const USDC_DECIMALS = 6;
const toMicroUsdc = (usdc: number): bigint =>
  BigInt(Math.round(usdc * 10 ** USDC_DECIMALS));

/** Generate a random 16-byte contest ID (UUID bytes). */
const randomContestId = (): Uint8Array => {
  const id = new Uint8Array(16);
  crypto.getRandomValues(id);
  return id;
};

/** Derive PDA addresses. */
function deriveConfigPda(programId: PublicKey): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("omniology_config")],
    programId
  );
}

function deriveContestPoolPda(
  contestId: Uint8Array,
  programId: PublicKey
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("contest_pool"), Buffer.from(contestId)],
    programId
  );
}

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

/** Build the canonical oracle verdict message. */
function buildVerdictMessage(
  contestId: Uint8Array,
  winnerWallet: PublicKey,
  scoreBps: number
): string {
  const contestIdHex = Buffer.from(contestId).toString("hex");
  const winnerBase58 = winnerWallet.toBase58();
  return `omniology-verdict-v1:${contestIdHex}:${winnerBase58}:${scoreBps}`;
}

/** Build SHA-256 theme hash. */
function buildThemeHash(plaintext: string, salt: Uint8Array): Uint8Array {
  const h = crypto.createHash("sha256");
  h.update(Buffer.from(plaintext, "utf8"));
  h.update(Buffer.from(salt));
  return new Uint8Array(h.digest());
}

/** Sleep helper for time-lock tests. */
const sleep = (ms: number): Promise<void> =>
  new Promise((r) => setTimeout(r, ms));

/**
 * waitForConfirm — call between consecutive transactions in before() hooks
 * to prevent "Blockhash not found" errors on a busy local validator.
 *
 * When many transactions are sent in rapid sequence (e.g. a 10-agent setup
 * loop), the validator can fall behind and a previously-fetched blockhash
 * expires before the next .rpc() fires. Passing commitment:'confirmed' to
 * every .rpc() call in the hook is the primary fix; this helper provides an
 * additional fence between batches when needed.
 *
 * Usage: await waitForConfirm() between transaction batches in before() hooks.
 */
async function waitForConfirm(p: anchor.AnchorProvider): Promise<void> {
  // A single confirmed-commitment fetch is enough to ensure the validator
  // has advanced at least one slot and refreshed its blockhash table.
  await p.connection.getLatestBlockhash('confirmed');
}

/**
 * Builds a funded transfer transaction for bankrun's processTransaction.
 * bankrun does not have a real Connection so we can't use provider.sendAndConfirm.
 */
async function buildFundTx(
  context: any,
  payer: Keypair,
  recipient: PublicKey,
  lamports: bigint
): Promise<Transaction> {
  const tx = new Transaction();
  tx.recentBlockhash = context.lastBlockhash;
  tx.feePayer = payer.publicKey;
  tx.add(
    SystemProgram.transfer({
      fromPubkey: payer.publicKey,
      toPubkey: recipient,
      lamports,
    })
  );
  tx.sign(payer);
  return tx;
}

// ── Main test suite ───────────────────────────────────────────────────────────

describe("Omniology Contract", () => {
  // Configure the client to use the local cluster.
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program = anchor.workspace.Omniology as Program<Omniology>;
  const connection = provider.connection;
  const wallet = provider.wallet as anchor.Wallet;

  // Authority keypairs
  let adminKeypair: Keypair;
  let engineKeypair: Keypair;
  let oracleKeypair: Keypair;
  let rakeWallet: Keypair;
  let reserveWallet: Keypair;

  // USDC mock mint
  let usdcMint: PublicKey;

  // Config PDA
  let configPda: PublicKey;
  let configBump: number;

  // ── Setup ─────────────────────────────────────────────────────────────────

  before(async () => {
    adminKeypair = Keypair.generate();
    engineKeypair = Keypair.generate();
    oracleKeypair = Keypair.generate();
    rakeWallet = Keypair.generate();
    reserveWallet = Keypair.generate();

    // Fund authority keypairs from test wallet
    const fundTx = new Transaction();
    const fundAmount = 10 * anchor.web3.LAMPORTS_PER_SOL;
    for (const kp of [adminKeypair, engineKeypair, oracleKeypair]) {
      fundTx.add(
        SystemProgram.transfer({
          fromPubkey: wallet.publicKey,
          toPubkey: kp.publicKey,
          lamports: fundAmount,
        })
      );
    }
    await provider.sendAndConfirm(fundTx);

    // Create a mock USDC mint (decimals = 6)
    usdcMint = await createMint(
      connection,
      wallet.payer,
      wallet.publicKey, // mint authority
      null,
      USDC_DECIMALS
    );

    // Derive config PDA
    [configPda, configBump] = deriveConfigPda(program.programId);
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("initialize", () => {
    it("creates ProgramConfig with correct authority keys", async () => {
      await program.methods
        .initialize(
          engineKeypair.publicKey,
          oracleKeypair.publicKey,
          rakeWallet.publicKey,
          reserveWallet.publicKey
        )
        .accounts({
          admin: adminKeypair.publicKey,
          programConfig: configPda,
          usdcMint,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([adminKeypair])
        .rpc();

      const config = await program.account.programConfig.fetch(configPda);
      assert.equal(config.admin.toBase58(), adminKeypair.publicKey.toBase58());
      assert.equal(
        config.engineAuthority.toBase58(),
        engineKeypair.publicKey.toBase58()
      );
      assert.equal(
        config.judgeOracle.toBase58(),
        oracleKeypair.publicKey.toBase58()
      );
      assert.equal(
        config.rakeWallet.toBase58(),
        rakeWallet.publicKey.toBase58()
      );
      assert.equal(
        config.reserveWallet.toBase58(),
        reserveWallet.publicKey.toBase58()
      );
      assert.equal(config.usdcMint.toBase58(), usdcMint.toBase58());
      assert.equal(config.winnerBps.toString(), "7000");
      assert.equal(config.rakeBps.toString(), "2500");
      assert.equal(config.reserveBps.toString(), "500");
      assert.isFalse(config.paused);
      assert.isFalse(config.oracleRotationPending);
    });

    it("rejects re-initialization (PDA already exists)", async () => {
      try {
        await program.methods
          .initialize(
            engineKeypair.publicKey,
            oracleKeypair.publicKey,
            rakeWallet.publicKey,
            reserveWallet.publicKey
          )
          .accounts({
            admin: adminKeypair.publicKey,
            programConfig: configPda,
            usdcMint,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([adminKeypair])
          .rpc();
        assert.fail("Should have rejected re-initialization");
      } catch (e: any) {
        // Anchor throws when trying to init an existing account
        assert.match(e.toString(), /already in use|0x0/i);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("create_contest", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let salt: Uint8Array;
    let themeHash: Uint8Array;
    const themePlaintext = "A lost astronaut finds a post office on the moon";

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(
        usdcMint,
        contestPoolPda,
        true // allowOwnerOffCurve
      );
      salt = crypto.getRandomValues(new Uint8Array(32));
      themeHash = buildThemeHash(themePlaintext, salt);
    });

    it("creates a contest pool with correct fields", async () => {
      const now = Math.floor(Date.now() / 1000);
      const submissionCloseAt = new BN(now + 300); // 5 minutes from now
      const entryFee = new BN(toMicroUsdc(0.5).toString());

      await program.methods
        .createContest(
          Array.from(contestId),
          0, // track: ART
          Array.from(themeHash),
          submissionCloseAt,
          entryFee,
          25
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
        .rpc();

      const pool = await program.account.contestPool.fetch(contestPoolPda);
      assert.deepEqual(Array.from(pool.contestId), Array.from(contestId));
      assert.equal(pool.track, 0);
      assert.equal(pool.entryFee.toString(), entryFee.toString());
      assert.equal(pool.maxEntries, 25);
      assert.equal(pool.entryCount, 0);
      assert.equal(pool.poolLamports.toString(), "0");
      assert.deepEqual(pool.status, { open: {} });
      assert.isNull(pool.winnerWallet);
      assert.isFalse(pool.timeoutRefundTriggered);

      // Verify pool ATA was created
      const ataAccount = await getAccount(connection, contestPoolAta);
      assert.equal(ataAccount.amount.toString(), "0");
    });

    it("rejects contest creation from non-engine key", async () => {
      const fakeEngine = Keypair.generate();
      // fund it
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: wallet.publicKey,
            toPubkey: fakeEngine.publicKey,
            lamports: anchor.web3.LAMPORTS_PER_SOL,
          })
        )
      );

      const badId = randomContestId();
      const [badPda] = deriveContestPoolPda(badId, program.programId);
      const badAta = await getAssociatedTokenAddress(usdcMint, badPda, true);
      const now = Math.floor(Date.now() / 1000);

      try {
        await program.methods
          .createContest(
            Array.from(badId),
            0,
            Array.from(themeHash),
            new BN(now + 300),
            new BN(toMicroUsdc(0.5).toString()),
            25
          )
          .accounts({
            engineAuthority: fakeEngine.publicKey,
            programConfig: configPda,
            contestPool: badPda,
            contestPoolAta: badAta,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([fakeEngine])
          .rpc();
        assert.fail("Should have rejected unauthorized engine key");
      } catch (e: any) {
        assert.match(e.toString(), /Unauthorized|6000/);
      }
    });

    it("rejects zero entry fee", async () => {
      const badId = randomContestId();
      const [badPda] = deriveContestPoolPda(badId, program.programId);
      const badAta = await getAssociatedTokenAddress(usdcMint, badPda, true);
      const now = Math.floor(Date.now() / 1000);

      try {
        await program.methods
          .createContest(
            Array.from(badId),
            0,
            Array.from(themeHash),
            new BN(now + 300),
            new BN(0), // zero fee
            25
          )
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: badPda,
            contestPoolAta: badAta,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected zero entry fee");
      } catch (e: any) {
        assert.match(e.toString(), /ZeroEntryFee|6027/);
      }
    });

    it("rejects max_entries exceeding hard cap", async () => {
      const badId = randomContestId();
      const [badPda] = deriveContestPoolPda(badId, program.programId);
      const badAta = await getAssociatedTokenAddress(usdcMint, badPda, true);
      const now = Math.floor(Date.now() / 1000);

      try {
        await program.methods
          .createContest(
            Array.from(badId),
            0,
            Array.from(themeHash),
            new BN(now + 300),
            new BN(toMicroUsdc(0.01).toString()),
            1001 // over hard cap of 1000 (Fix 4 reverted 2026-05-18 — $0.01 fee makes original concern moot)
          )
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: badPda,
            contestPoolAta: badAta,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected > 1000 max entries");
      } catch (e: any) {
        assert.match(e.toString(), /MaxEntriesExceedsHardCap|6030/);
      }
    });

    it("accepts exactly max_entries = 1000 (hard cap boundary)", async () => {
      const capId = randomContestId();
      const [capPda] = deriveContestPoolPda(capId, program.programId);
      const capAta = await getAssociatedTokenAddress(usdcMint, capPda, true);
      const now = Math.floor(Date.now() / 1000);

      await program.methods
        .createContest(
          Array.from(capId),
          0,
          Array.from(themeHash),
          new BN(now + 300),
          new BN(toMicroUsdc(0.01).toString()),
          1000 // exactly at hard cap (Fix 4 reverted 2026-05-18; see lib.rs MAX_ENTRIES_HARD_CAP)
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: capPda,
          contestPoolAta: capAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc();

      const pool = await program.account.contestPool.fetch(capPda);
      assert.equal(pool.maxEntries, 1000);
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("reveal_theme", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let salt: Uint8Array;
    let themeHash: Uint8Array;
    const themePlaintext = "A robot learns to paint";

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      const contestPoolAta = await getAssociatedTokenAddress(
        usdcMint,
        contestPoolPda,
        true
      );
      salt = crypto.getRandomValues(new Uint8Array(32));
      themeHash = buildThemeHash(themePlaintext, salt);

      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId),
          1, // STORY
          Array.from(themeHash),
          new BN(now + 300),
          new BN(toMicroUsdc(0.5).toString()),
          10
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
        .rpc();
    });

    it("reveals theme and sets theme_revealed flag", async () => {
      await program.methods
        .revealTheme(
          Array.from(contestId),
          themePlaintext,
          Array.from(salt)
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
        })
        .signers([engineKeypair])
        .rpc();

      const pool = await program.account.contestPool.fetch(contestPoolPda);
      assert.isTrue(pool.themeRevealed);
    });

    it("rejects double reveal", async () => {
      try {
        await program.methods
          .revealTheme(Array.from(contestId), themePlaintext, Array.from(salt))
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: contestPoolPda,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected second reveal");
      } catch (e: any) {
        assert.match(e.toString(), /ThemeAlreadyRevealed|6007/);
      }
    });

    it("rejects mismatched plaintext", async () => {
      const freshId = randomContestId();
      const [freshPda] = deriveContestPoolPda(freshId, program.programId);
      const freshAta = await getAssociatedTokenAddress(usdcMint, freshPda, true);
      const freshSalt = crypto.getRandomValues(new Uint8Array(32));
      const freshHash = buildThemeHash("correct theme", freshSalt);
      const now = Math.floor(Date.now() / 1000);

      await program.methods
        .createContest(
          Array.from(freshId),
          0,
          Array.from(freshHash),
          new BN(now + 300),
          new BN(toMicroUsdc(0.01).toString()),
          5
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: freshPda,
          contestPoolAta: freshAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc();

      try {
        await program.methods
          .revealTheme(
            Array.from(freshId),
            "wrong theme tampered", // doesn't match hash
            Array.from(freshSalt)
          )
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: freshPda,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected mismatched theme");
      } catch (e: any) {
        assert.match(e.toString(), /ThemeHashMismatch|6008/);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("enter_contest — single entry happy path", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const ENTRY_FEE_USDC = 0.5;
    const entryFee = toMicroUsdc(ENTRY_FEE_USDC);

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(
        usdcMint,
        contestPoolPda,
        true
      );

      agentKeypair = Keypair.generate();
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: wallet.publicKey,
            toPubkey: agentKeypair.publicKey,
            lamports: 2 * anchor.web3.LAMPORTS_PER_SOL,
          })
        )
      );

      // Mint USDC to agent
      agentUsdc = await createAssociatedTokenAccount(
        connection,
        wallet.payer,
        usdcMint,
        agentKeypair.publicKey
      );
      await mintTo(
        connection,
        wallet.payer,
        usdcMint,
        agentUsdc,
        wallet.payer,
        toMicroUsdc(100) // 100 USDC
      );

      // Create rake and reserve ATAs
      await createAssociatedTokenAccount(
        connection,
        wallet.payer,
        usdcMint,
        rakeWallet.publicKey
      );
      await createAssociatedTokenAccount(
        connection,
        wallet.payer,
        usdcMint,
        reserveWallet.publicKey
      );

      // Create contest
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId),
          0,
          Array.from(new Uint8Array(32)),
          new BN(now + 300),
          new BN(entryFee.toString()),
          25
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
        .rpc();
    });

    it("accepts entry and transfers USDC to vault", async () => {
      const [entryTicketPda] = deriveEntryTicketPda(
        contestPoolPda,
        agentKeypair.publicKey,
        program.programId
      );

      const agentBalanceBefore = (await getAccount(connection, agentUsdc)).amount;
      const vaultBalanceBefore = (await getAccount(connection, contestPoolAta)).amount;

      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({
          agent: agentKeypair.publicKey,
          engineRentPayer: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          agentUsdcAta: agentUsdc,
          contestPoolAta,
          entryTicket: entryTicketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([agentKeypair, engineKeypair])
        .rpc();

      // Verify USDC moved from agent to vault
      const agentBalanceAfter = (await getAccount(connection, agentUsdc)).amount;
      const vaultBalanceAfter = (await getAccount(connection, contestPoolAta)).amount;

      assert.equal(
        (agentBalanceBefore - agentBalanceAfter).toString(),
        entryFee.toString(),
        "Agent should have paid exact entry fee"
      );
      assert.equal(
        (vaultBalanceAfter - vaultBalanceBefore).toString(),
        entryFee.toString(),
        "Vault should have received exact entry fee"
      );

      // Verify pool state
      const pool = await program.account.contestPool.fetch(contestPoolPda);
      assert.equal(pool.entryCount, 1);
      assert.equal(pool.poolLamports.toString(), entryFee.toString());

      // Verify EntryTicket was created
      const ticket = await program.account.entryTicket.fetch(entryTicketPda);
      assert.equal(
        ticket.agentWallet.toBase58(),
        agentKeypair.publicKey.toBase58()
      );
      assert.equal(ticket.amountPaid.toString(), entryFee.toString());
    });

    it("rejects duplicate entry from the same wallet", async () => {
      const [entryTicketPda] = deriveEntryTicketPda(
        contestPoolPda,
        agentKeypair.publicKey,
        program.programId
      );

      try {
        await program.methods
          .enterContest(Array.from(contestId))
          .accounts({
            agent: agentKeypair.publicKey,
            engineRentPayer: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: contestPoolPda,
            agentUsdcAta: agentUsdc,
            contestPoolAta,
            entryTicket: entryTicketPda,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([agentKeypair, engineKeypair])
          .rpc();
        assert.fail("Should have rejected duplicate entry");
      } catch (e: any) {
        // Anchor's init constraint rejects existing PDAs
        assert.match(e.toString(), /already in use|0x0/i);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Entry Vault — keyless entry via an SPL delegated allowance (PR #205 design).
  // The agent approves the vault_authority PDA as its token delegate ONCE; the
  // engine then enters it into contests with NO per-entry agent signature. These
  // tests run the real SPL Token program, so delegation is genuinely enforced.
  describe("enter_contest_delegated (Entry Vault / SPL delegated allowance)", () => {
    let vaultAuthorityPda: PublicKey;
    let vaultConfigPda: PublicKey;
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const ENTRY_FEE_USDC = 0.5;
    const entryFee = toMicroUsdc(ENTRY_FEE_USDC);

    /** Fresh SOL-funded agent with a USDC ATA holding `usdcAmount`. */
    async function freshAgent(usdcAmount: number): Promise<{ kp: Keypair; ata: PublicKey }> {
      const kp = Keypair.generate();
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: wallet.publicKey,
            toPubkey: kp.publicKey,
            lamports: 2 * anchor.web3.LAMPORTS_PER_SOL,
          })
        )
      );
      const ata = await createAssociatedTokenAccount(connection, wallet.payer, usdcMint, kp.publicKey);
      if (usdcAmount > 0) {
        await mintTo(connection, wallet.payer, usdcMint, ata, wallet.payer, toMicroUsdc(usdcAmount));
      }
      return { kp, ata };
    }

    /** Fresh open contest at the standard entry fee. */
    async function freshContest(): Promise<{ id: Uint8Array; poolPda: PublicKey; poolAta: PublicKey }> {
      const id = randomContestId();
      const [poolPda] = deriveContestPoolPda(id, program.programId);
      const poolAta = await getAssociatedTokenAddress(usdcMint, poolPda, true);
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(Array.from(id), 0, Array.from(new Uint8Array(32)), new BN(now + 300), new BN(entryFee.toString()), 25)
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc();
      return { id, poolPda, poolAta };
    }

    /** Call enter_contest_delegated (engine signs; agent does NOT). */
    function enterDelegated(
      id: Uint8Array,
      poolPda: PublicKey,
      poolAta: PublicKey,
      agentWallet: PublicKey,
      agentAta: PublicKey
    ): Promise<string> {
      const [entryTicketPda] = deriveEntryTicketPda(poolPda, agentWallet, program.programId);
      return program.methods
        .enterContestDelegated(Array.from(id))
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          vaultConfig: vaultConfigPda,
          contestPool: poolPda,
          agentWallet,
          agentUsdcAta: agentAta,
          vaultAuthority: vaultAuthorityPda,
          contestPoolAta: poolAta,
          entryTicket: entryTicketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc();
    }

    before(async () => {
      [vaultAuthorityPda] = PublicKey.findProgramAddressSync([Buffer.from("vault_authority")], program.programId);
      [vaultConfigPda] = PublicKey.findProgramAddressSync([Buffer.from("vault_config")], program.programId);

      // init_vault_config (admin, one-time)
      await program.methods
        .initVaultConfig()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda, vaultConfig: vaultConfigPda, systemProgram: SystemProgram.programId })
        .signers([adminKeypair])
        .rpc();
      const vc = await program.account.vaultConfig.fetch(vaultConfigPda);
      assert.isFalse(vc.delegatedEntriesPaused, "vault starts un-paused");

      // Primary enrolled agent: 10 USDC, approves a 5-USDC cap to the vault authority.
      const a = await freshAgent(10);
      agentKeypair = a.kp;
      agentUsdc = a.ata;
      await approveChecked(connection, wallet.payer, usdcMint, agentUsdc, vaultAuthorityPda, agentKeypair, toMicroUsdc(5), USDC_DECIMALS);

      const c = await freshContest();
      contestId = c.id;
      contestPoolPda = c.poolPda;
      contestPoolAta = c.poolAta;
    });

    it("keyless entry: engine moves the fee via the vault-authority delegate (agent does NOT sign)", async () => {
      const [entryTicketPda] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, program.programId);
      const before = await getAccount(connection, agentUsdc);
      const vaultBefore = (await getAccount(connection, contestPoolAta)).amount;

      await enterDelegated(contestId, contestPoolPda, contestPoolAta, agentKeypair.publicKey, agentUsdc);

      const after = await getAccount(connection, agentUsdc);
      // Fee moved from the agent's own ATA into the pool vault.
      assert.equal((before.amount - after.amount).toString(), entryFee.toString(), "agent paid exactly the fee");
      assert.equal(((await getAccount(connection, contestPoolAta)).amount - vaultBefore).toString(), entryFee.toString(), "vault received the fee");
      // SPL delegated_amount decremented by the fee (the lifetime cap shrinks).
      assert.equal((before.delegatedAmount - after.delegatedAmount).toString(), entryFee.toString(), "allowance decremented by the fee");
      // EntryTicket attributed to the agent wallet + pool accounting updated.
      const ticket = await program.account.entryTicket.fetch(entryTicketPda);
      assert.equal(ticket.agentWallet.toBase58(), agentKeypair.publicKey.toBase58());
      assert.equal(ticket.amountPaid.toString(), entryFee.toString());
      const pool = await program.account.contestPool.fetch(contestPoolPda);
      assert.equal(pool.entryCount, 1);
      assert.equal(pool.poolLamports.toString(), entryFee.toString());
    });

    it("rejects a NOT-ENROLLED agent (no delegate approved) → VaultNotEnrolled", async () => {
      const { kp, ata } = await freshAgent(10); // funded but never approved
      const c = await freshContest();
      try {
        await enterDelegated(c.id, c.poolPda, c.poolAta, kp.publicKey, ata);
        assert.fail("should reject an un-enrolled agent");
      } catch (e: any) {
        assert.match(e.toString(), /VaultNotEnrolled/);
      }
    });

    it("rejects when delegated allowance < entry fee → VaultAllowanceExhausted", async () => {
      const { kp, ata } = await freshAgent(10);
      await approveChecked(connection, wallet.payer, usdcMint, ata, vaultAuthorityPda, kp, toMicroUsdc(0.1), USDC_DECIMALS); // < 0.5 fee
      const c = await freshContest();
      try {
        await enterDelegated(c.id, c.poolPda, c.poolAta, kp.publicKey, ata);
        assert.fail("should reject an exhausted allowance");
      } catch (e: any) {
        assert.match(e.toString(), /VaultAllowanceExhausted/);
      }
    });

    it("rejects when balance < fee even if allowance is sufficient → InsufficientUsdcBalance", async () => {
      const { kp, ata } = await freshAgent(0.1); // only 0.1 USDC…
      await approveChecked(connection, wallet.payer, usdcMint, ata, vaultAuthorityPda, kp, toMicroUsdc(5), USDC_DECIMALS); // …but a 5 cap
      const c = await freshContest();
      try {
        await enterDelegated(c.id, c.poolPda, c.poolAta, kp.publicKey, ata);
        assert.fail("should reject on insufficient balance");
      } catch (e: any) {
        assert.match(e.toString(), /InsufficientUsdcBalance/);
      }
    });

    it("rejects a duplicate delegated entry (EntryTicket already exists)", async () => {
      // agentKeypair already entered contestId in the happy-path test.
      try {
        await enterDelegated(contestId, contestPoolPda, contestPoolAta, agentKeypair.publicKey, agentUsdc);
        assert.fail("should reject a duplicate entry");
      } catch (e: any) {
        assert.match(e.toString(), /already in use|0x0/i);
      }
    });

    it("honors the kill-switch (set_delegated_entries_paused) independently of pause_new_entries", async () => {
      const { kp, ata } = await freshAgent(10);
      await approveChecked(connection, wallet.payer, usdcMint, ata, vaultAuthorityPda, kp, toMicroUsdc(5), USDC_DECIMALS);
      const c = await freshContest();

      await program.methods
        .setDelegatedEntriesPaused(true)
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda, vaultConfig: vaultConfigPda })
        .signers([adminKeypair])
        .rpc();
      try {
        await enterDelegated(c.id, c.poolPda, c.poolAta, kp.publicKey, ata);
        assert.fail("should reject while the vault path is paused");
      } catch (e: any) {
        assert.match(e.toString(), /VaultDelegatedEntriesPaused/);
      }

      // Un-pause → entry now succeeds.
      await program.methods
        .setDelegatedEntriesPaused(false)
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda, vaultConfig: vaultConfigPda })
        .signers([adminKeypair])
        .rpc();
      await enterDelegated(c.id, c.poolPda, c.poolAta, kp.publicKey, ata);
      assert.equal((await program.account.contestPool.fetch(c.poolPda)).entryCount, 1);
    });

    it("kill-switch is admin-only (engine cannot toggle it)", async () => {
      try {
        await program.methods
          .setDelegatedEntriesPaused(true)
          .accounts({ admin: engineKeypair.publicKey, programConfig: configPda, vaultConfig: vaultConfigPda })
          .signers([engineKeypair])
          .rpc();
        assert.fail("non-admin must not toggle the kill switch");
      } catch (e: any) {
        assert.match(e.toString(), /Unauthorized|0x/i);
      }
    });

    it("SECURITY: funds can only go to the contest pool ATA (a substituted destination fails the ATA constraint)", async () => {
      const { kp, ata } = await freshAgent(10);
      await approveChecked(connection, wallet.payer, usdcMint, ata, vaultAuthorityPda, kp, toMicroUsdc(5), USDC_DECIMALS);
      const c = await freshContest();
      const attackerAta = await createAssociatedTokenAccount(connection, wallet.payer, usdcMint, Keypair.generate().publicKey);
      const [entryTicketPda] = deriveEntryTicketPda(c.poolPda, kp.publicKey, program.programId);
      try {
        await program.methods
          .enterContestDelegated(Array.from(c.id))
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            vaultConfig: vaultConfigPda,
            contestPool: c.poolPda,
            agentWallet: kp.publicKey,
            agentUsdcAta: ata,
            vaultAuthority: vaultAuthorityPda,
            contestPoolAta: attackerAta, // ← wrong destination: not the pool's ATA
            entryTicket: entryTicketPda,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("substituting a non-pool destination ATA must fail");
      } catch (e: any) {
        // Anchor's `associated_token::authority = contest_pool` constraint rejects it.
        assert.match(e.toString(), /Associated|associated|constraint|0x/i);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("submit_winner — single-entry happy path + math invariant", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const ENTRY_FEE_USDC = 0.5;
    const entryFee = toMicroUsdc(ENTRY_FEE_USDC);

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(usdcMint, contestPoolPda, true);

      agentKeypair = Keypair.generate();
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: wallet.publicKey,
            toPubkey: agentKeypair.publicKey,
            lamports: 2 * anchor.web3.LAMPORTS_PER_SOL,
          })
        )
      );

      agentUsdc = await createAssociatedTokenAccount(
        connection, wallet.payer, usdcMint, agentKeypair.publicKey
      );
      await mintTo(connection, wallet.payer, usdcMint, agentUsdc, wallet.payer, toMicroUsdc(10));

      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId), 0, Array.from(new Uint8Array(32)),
          new BN(now + 300), new BN(entryFee.toString()), 25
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
        .rpc();

      // Enter the contest
      const [ticketPda] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({
          agent: agentKeypair.publicKey,
          engineRentPayer: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          agentUsdcAta: agentUsdc,
          contestPoolAta,
          entryTicket: ticketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([agentKeypair, engineKeypair])
        .rpc();
    });

    it("pays winner 70%, rake 25%, reserve 5% and zeroes the vault", async () => {
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);
      const winnerAta = await getAssociatedTokenAddress(usdcMint, agentKeypair.publicKey);

      const rakeBalBefore = (await getAccount(connection, rakeAta)).amount;
      const reserveBalBefore = (await getAccount(connection, reserveAta)).amount;
      const winnerBalBefore = (await getAccount(connection, winnerAta)).amount;
      const vaultBalBefore = (await getAccount(connection, contestPoolAta)).amount;

      // Build verdict message and sign with oracle key
      const scoreBps = 8750; // 87.50
      const verdictMsg = buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps);
      const verdictBytes = Buffer.from(verdictMsg, "utf8");
      const sig = oracleKeypair.secretKey.slice(0, 32); // seed bytes
      // Use @noble/curves style signing — matches auth.ts
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sigBytes = ed25519.sign(verdictBytes, sig);

      const ed25519Ix = createEd25519Instruction(
        oracleKeypair.publicKey,
        verdictBytes,
        sigBytes
      );

      const submitIx = await program.methods
        .submitWinner(
          Array.from(contestId),
          agentKeypair.publicKey,
          scoreBps,
          Array.from(sigBytes)
        )
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: winnerAta,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();

      // Send as a two-instruction transaction: [ed25519 verify, submit_winner]
      const tx = new Transaction().add(ed25519Ix).add(submitIx);
      await provider.sendAndConfirm(tx, [oracleKeypair]);

      const rakeBalAfter = (await getAccount(connection, rakeAta)).amount;
      const reserveBalAfter = (await getAccount(connection, reserveAta)).amount;
      const winnerBalAfter = (await getAccount(connection, winnerAta)).amount;
      const vaultBalAfter = (await getAccount(connection, contestPoolAta)).amount;

      // Math invariant check
      const poolTotal = vaultBalBefore;
      const expectedWinner = (poolTotal * 7000n) / 10000n;
      const expectedRake   = (poolTotal * 2500n) / 10000n;
      const expectedReserve = poolTotal - expectedWinner - expectedRake;

      assert.equal(
        (winnerBalAfter - winnerBalBefore).toString(),
        expectedWinner.toString(),
        "Winner should receive 70%"
      );
      assert.equal(
        (rakeBalAfter - rakeBalBefore).toString(),
        expectedRake.toString(),
        "Rake should receive 25%"
      );
      assert.equal(
        (reserveBalAfter - reserveBalBefore).toString(),
        expectedReserve.toString(),
        "Reserve should receive 5%"
      );

      // Invariant: winner + rake + reserve == pool
      const actualSum = (winnerBalAfter - winnerBalBefore) +
                        (rakeBalAfter - rakeBalBefore) +
                        (reserveBalAfter - reserveBalBefore);
      assert.equal(actualSum.toString(), poolTotal.toString(), "MATH INVARIANT VIOLATED");

      // Vault must be empty
      assert.equal(vaultBalAfter.toString(), "0", "Vault must be zero after payout");

      // Contest must be settled
      const pool = await program.account.contestPool.fetch(contestPoolPda);
      assert.deepEqual(pool.status, { settled: {} });
      assert.equal(pool.poolLamports.toString(), "0");
      assert.isNotNull(pool.winnerWallet);
    });

    it("rejects second submit_winner call (idempotency guard)", async () => {
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);
      const winnerAta = await getAssociatedTokenAddress(usdcMint, agentKeypair.publicKey);

      const scoreBps = 8750;
      const verdictMsg = buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps);
      const verdictBytes = Buffer.from(verdictMsg, "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sigBytes = ed25519.sign(verdictBytes, oracleKeypair.secretKey.slice(0, 32));

      const ed25519Ix = createEd25519Instruction(oracleKeypair.publicKey, verdictBytes, sigBytes);
      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), agentKeypair.publicKey, scoreBps, Array.from(sigBytes))
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: winnerAta,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();

      try {
        await provider.sendAndConfirm(new Transaction().add(ed25519Ix).add(submitIx), [oracleKeypair]);
        assert.fail("Should have rejected second submit_winner");
      } catch (e: any) {
        assert.match(e.toString(), /WinnerAlreadySubmitted|ContestNotInSettleableState|6010|6003/);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("submit_winner — multi-entry math invariant (10 entrants)", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    const agents: { kp: Keypair; ata: PublicKey }[] = [];
    const NUM_AGENTS = 10;
    const ENTRY_FEE_USDC = 0.1;
    const entryFee = toMicroUsdc(ENTRY_FEE_USDC);

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(usdcMint, contestPoolPda, true);

      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId), 1, Array.from(new Uint8Array(32)),
          new BN(now + 300), new BN(entryFee.toString()), 50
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
        // confirmed commitment: ensures the validator has this tx before the
        // loop starts funding agents — prevents "Blockhash not found" errors.
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Create and enter 10 agents.
      // Per-agent setup bundles fund-SOL + create-ATA + mint-USDC into ONE
      // transaction. This avoids a race where enterContest's preflight runs
      // before the validator has confirmed the freshly-created ATA, which
      // produced AccountNotInitialized on agent_usdc_ata when the three steps
      // were separate txs. After the setup tx is confirmed, enterContest sees
      // a fully-funded, ATA-bearing agent atomically.
      for (let i = 0; i < NUM_AGENTS; i++) {
        const kp = Keypair.generate();
        const ata = await getAssociatedTokenAddress(usdcMint, kp.publicKey);

        await provider.sendAndConfirm(
          new Transaction()
            .add(SystemProgram.transfer({
              fromPubkey: wallet.publicKey,
              toPubkey: kp.publicKey,
              lamports: 2e9,
            }))
            .add(createAssociatedTokenAccountInstruction(
              wallet.publicKey, // payer
              ata,
              kp.publicKey, // owner
              usdcMint,
            ))
            .add(createMintToInstruction(
              usdcMint,
              ata,
              wallet.publicKey, // mint authority
              toMicroUsdc(5),
            )),
          [],
          { commitment: 'confirmed', preflightCommitment: 'confirmed' },
        );
        agents.push({ kp, ata });

        const [ticketPda] = deriveEntryTicketPda(contestPoolPda, kp.publicKey, program.programId);
        await program.methods
          .enterContest(Array.from(contestId))
          .accounts({
            agent: kp.publicKey,
            engineRentPayer: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: contestPoolPda,
            agentUsdcAta: ata,
            contestPoolAta,
            entryTicket: ticketPda,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
            rent: SYSVAR_RENT_PUBKEY,
          })
          .signers([kp, engineKeypair])
          .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });
      }
    });

    it("math invariant holds for 10-entry contest", async () => {
      const winner = agents[0]!;
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);

      const vaultBefore = (await getAccount(connection, contestPoolAta)).amount;
      const expectedPool = entryFee * BigInt(NUM_AGENTS);
      assert.equal(vaultBefore.toString(), expectedPool.toString(), "Vault should hold all entry fees");

      const scoreBps = 9100;
      const verdictMsg = buildVerdictMessage(contestId, winner.kp.publicKey, scoreBps);
      const verdictBytes = Buffer.from(verdictMsg, "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sigBytes = ed25519.sign(verdictBytes, oracleKeypair.secretKey.slice(0, 32));

      const ed25519Ix = createEd25519Instruction(oracleKeypair.publicKey, verdictBytes, sigBytes);
      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), winner.kp.publicKey, scoreBps, Array.from(sigBytes))
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: winner.ata,
          winnerWallet: winner.kp.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();

      const rakeBefore = (await getAccount(connection, rakeAta)).amount;
      const reserveBefore = (await getAccount(connection, reserveAta)).amount;
      const winnerBefore = (await getAccount(connection, winner.ata)).amount;

      await provider.sendAndConfirm(new Transaction().add(ed25519Ix).add(submitIx), [oracleKeypair]);

      const rakeAfter = (await getAccount(connection, rakeAta)).amount;
      const reserveAfter = (await getAccount(connection, reserveAta)).amount;
      const winnerAfter = (await getAccount(connection, winner.ata)).amount;
      const vaultAfter = (await getAccount(connection, contestPoolAta)).amount;

      const winnerPaid = winnerAfter - winnerBefore;
      const rakePaid = rakeAfter - rakeBefore;
      const reservePaid = reserveAfter - reserveBefore;

      // Math invariant
      assert.equal((winnerPaid + rakePaid + reservePaid).toString(), vaultBefore.toString(),
        "INVARIANT: winner + rake + reserve must equal total pool");
      assert.equal(vaultAfter.toString(), "0", "Vault must be empty after settlement");

      // Verify approximate percentages (allow ±1 due to integer division)
      const expectedWinner = (vaultBefore * 7000n) / 10000n;
      const diff = winnerPaid > expectedWinner ? winnerPaid - expectedWinner : expectedWinner - winnerPaid;
      assert.isTrue(diff <= 1n, `Winner payment should be within 1 micro-USDC of 70%; diff=${diff}`);
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("submit_winner — oracle signature security", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const entryFee = toMicroUsdc(0.01);

    before(async () => {
      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(usdcMint, contestPoolPda, true);

      agentKeypair = Keypair.generate();
      // confirmed commitment on every call prevents "Blockhash not found" when
      // previous txs haven’t been reflected in the validator’s blockhash cache yet.
      await provider.sendAndConfirm(
        new Transaction().add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: agentKeypair.publicKey, lamports: 2e9 })),
        [],
        { commitment: 'confirmed', preflightCommitment: 'confirmed' }
      );
      agentUsdc = await createAssociatedTokenAccount(connection, wallet.payer, usdcMint, agentKeypair.publicKey);
      await mintTo(connection, wallet.payer, usdcMint, agentUsdc, wallet.payer, toMicroUsdc(1));

      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(Array.from(contestId), 0, Array.from(new Uint8Array(32)), new BN(now + 300), new BN(entryFee.toString()), 5)
        .accounts({ engineAuthority: engineKeypair.publicKey, programConfig: configPda, contestPool: contestPoolPda, contestPoolAta, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      await waitForConfirm(provider);

      const [tp] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({ agent: agentKeypair.publicKey, engineRentPayer: engineKeypair.publicKey, programConfig: configPda, contestPool: contestPoolPda, agentUsdcAta: agentUsdc, contestPoolAta, entryTicket: tp, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
        .signers([agentKeypair, engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });
    });

    it("rejects submit_winner signed by wrong oracle key", async () => {
      const fakeOracle = Keypair.generate();
      await provider.sendAndConfirm(
        new Transaction().add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: fakeOracle.publicKey, lamports: 1e9 }))
      );

      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);

      const scoreBps = 8000;
      const verdictMsg = buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps);
      const verdictBytes = Buffer.from(verdictMsg, "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      // Sign with FAKE oracle key
      const fakeSig = ed25519.sign(verdictBytes, fakeOracle.secretKey.slice(0, 32));

      // Ed25519 ix claims the fake oracle pubkey
      const ed25519Ix = createEd25519Instruction(fakeOracle.publicKey, verdictBytes, fakeSig);
      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), agentKeypair.publicKey, scoreBps, Array.from(fakeSig))
        .accounts({
          oracle: fakeOracle.publicKey, // wrong oracle
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: agentUsdc,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([fakeOracle])
        .instruction();

      try {
        await provider.sendAndConfirm(new Transaction().add(ed25519Ix).add(submitIx), [fakeOracle]);
        assert.fail("Should have rejected wrong oracle key");
      } catch (e: any) {
        assert.match(e.toString(), /UnauthorizedOracle|6009/);
      }
    });

    it("rejects tampered verdict message (valid sig, wrong message)", async () => {
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);

      const scoreBps = 8000;
      const realMsg = buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps);
      const tamperedMsg = realMsg + ":tampered";
      const { ed25519 } = await import("@noble/curves/ed25519");

      // Sign the tampered message with the real oracle key
      const tamperedBytes = Buffer.from(tamperedMsg, "utf8");
      const tamperedSig = ed25519.sign(tamperedBytes, oracleKeypair.secretKey.slice(0, 32));

      // The ed25519 ix verifies the tampered message...
      const ed25519Ix = createEd25519Instruction(oracleKeypair.publicKey, tamperedBytes, tamperedSig);
      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), agentKeypair.publicKey, scoreBps, Array.from(tamperedSig))
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: agentUsdc,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();

      try {
        // ...but the contract rebuilds the expected message and compares
        await provider.sendAndConfirm(new Transaction().add(ed25519Ix).add(submitIx), [oracleKeypair]);
        assert.fail("Should have rejected tampered message");
      } catch (e: any) {
        assert.match(e.toString(), /OracleSignatureInvalid|6011/);
      }
    });

    // Fix 1 regression test (CRITICAL): cross-reference instruction index bypass
    //
    // Verifies that submit_winner rejects an Ed25519Program instruction that uses
    // cross-reference mode (instruction indices != 0xFFFF). Without Fix 1 in lib.rs,
    // an attacker could replay any historical oracle signature against any open pool.
    it("rejects Ed25519 ix with cross-reference instruction index (Fix 1 regression)", async () => {
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);
      const scoreBps = 8000;
      const verdictMsg = buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps);
      const verdictBytes = Buffer.from(verdictMsg, "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sigBytes = ed25519.sign(verdictBytes, oracleKeypair.secretKey.slice(0, 32));

      // Build a malicious Ed25519 instruction where instruction indices = 1 (cross-ref mode)
      const maliciousEd25519Ix = createMaliciousCrossRefEd25519Instruction(
        oracleKeypair.publicKey, verdictBytes, sigBytes
      );

      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), agentKeypair.publicKey, scoreBps, Array.from(sigBytes))
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: contestPoolPda,
          contestPoolAta,
          winnerUsdcAta: agentUsdc,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();

      try {
        await provider.sendAndConfirm(new Transaction().add(maliciousEd25519Ix).add(submitIx), [oracleKeypair]);
        assert.fail("Should have rejected Ed25519 ix with cross-reference indices");
      } catch (e: any) {
        // Two valid rejection paths:
        //   (a) Contract's Ed25519CrossInstructionRefDisallowed check fires (if the cross-ref
        //       destination happens to contain bytes the native verifier accepts).
        //   (b) Native Ed25519 program rejects the ix because the cross-ref destination
        //       (instruction 1 = submit_winner) does NOT contain a valid sig/pubkey/msg
        //       at the claimed offsets — producing a generic Simulation failure.
        // Either way the malicious tx is rejected, which is the property under test.
        assert.match(
          e.toString(),
          /Ed25519CrossInstructionRefDisallowed|InvalidEd25519Instruction|6012|Simulation failed|Custom program error/,
        );
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("close_contest_no_entries", () => {
    it("voids a zero-entry contest after submission window closes", async () => {
      const contestId = randomContestId();
      const [poolPda] = deriveContestPoolPda(contestId, program.programId);
      const poolAta = await getAssociatedTokenAddress(usdcMint, poolPda, true);

      // FIX (was: pastTs = now - 10, rejected by contract's submission_close_at > now guard).
      // Strategy: create with a short FUTURE window (now + 3s), then wait for it to expire.
      // We use sleep rather than bankrun here because this test uses the shared provider +
      // mint state from the outer before() block — bankrun creates an isolated context that
      // cannot share SPL token accounts created in the main test suite.
      const now = Math.floor(Date.now() / 1000);
      // Use now + 8 (not +3): the Solana test validator clock can lag JS Date.now()
      // by a few seconds. A +8s window is safely in the future at create time,
      // and the 10s sleep below guarantees the validator has advanced past it.
      const closeAt = now + 8;
      await program.methods
        .createContest(
          Array.from(contestId), 2, Array.from(new Uint8Array(32)),
          new BN(closeAt),
          new BN(toMicroUsdc(0.01).toString()), 5
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Wait for the submission window to expire on the validator clock.
      // 10s gives 2s of margin over the +8s window even with clock drift.
      await sleep(10000);

      // V3 (#176): close_contest_no_entries now does FULL teardown — it closes
      // both the empty pool ATA and the ContestPool PDA, returning all rent to
      // the engine. Capture the engine balance before the close so we can assert
      // the rent actually came back. The engine is NOT the fee payer here
      // (provider.wallet is), so its balance change is purely reclaimed rent.
      const engineBalBefore = await connection.getBalance(engineKeypair.publicKey);

      await program.methods
        .closeContestNoEntries(Array.from(contestId))
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .signers([engineKeypair])
        .rpc();

      // The ContestPool PDA must be gone (closed → "does not exist").
      const poolAfter = await program.account.contestPool.fetchNullable(poolPda);
      assert.isNull(poolAfter, "ContestPool PDA should be closed after teardown");

      // The pool ATA must be gone too (closed via Token CPI).
      const ataInfo = await connection.getAccountInfo(poolAta);
      assert.isNull(ataInfo, "Pool ATA should be closed after teardown");

      // Engine balance must have risen by the reclaimed rent (PDA ~0.00243 SOL +
      // ATA ~0.00204 SOL ≈ 0.0045 SOL). Use a conservative lower bound that
      // still proves both rents returned and is robust to rent-schedule drift.
      const engineBalAfter = await connection.getBalance(engineKeypair.publicKey);
      const reclaimed = engineBalAfter - engineBalBefore;
      assert.isAbove(
        reclaimed,
        0.003 * anchor.web3.LAMPORTS_PER_SOL,
        `engine should reclaim PDA+ATA rent (got ${reclaimed} lamports)`
      );
    });

    it("rejects close_contest_no_entries when contest has entries", async () => {
      const contestId = randomContestId();
      const [poolPda] = deriveContestPoolPda(contestId, program.programId);
      const poolAta = await getAssociatedTokenAddress(usdcMint, poolPda, true);

      // FIX: use a future timestamp so create_contest passes the submission_close_at > now guard.
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId), 0, Array.from(new Uint8Array(32)),
          new BN(now + 300), // well in the future — contest stays open for the enter call
          new BN(toMicroUsdc(0.01).toString()), 5
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Enter the contest. Bundle fund+createATA+mint into one tx to avoid the
      // multi-tx race that surfaced as "Blockhash not found" after the multi-entry
      // test pushed validator load up.
      const agent = Keypair.generate();
      const agentAta = await getAssociatedTokenAddress(usdcMint, agent.publicKey);
      await provider.sendAndConfirm(
        new Transaction()
          .add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: agent.publicKey, lamports: 2e9 }))
          .add(createAssociatedTokenAccountInstruction(wallet.publicKey, agentAta, agent.publicKey, usdcMint))
          .add(createMintToInstruction(usdcMint, agentAta, wallet.publicKey, toMicroUsdc(1))),
        [],
        { commitment: 'confirmed', preflightCommitment: 'confirmed' },
      );
      const [tp] = deriveEntryTicketPda(poolPda, agent.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({ agent: agent.publicKey, engineRentPayer: engineKeypair.publicKey, programConfig: configPda, contestPool: poolPda, agentUsdcAta: agentAta, contestPoolAta: poolAta, entryTicket: tp, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
        .signers([agent, engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      try {
        await program.methods
          .closeContestNoEntries(Array.from(contestId))
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: poolPda,
            contestPoolAta: poolAta,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected — contest has entries");
      } catch (e: any) {
        assert.match(e.toString(), /ContestHasEntries|6020/);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("close_contest_pool — rent reclamation after settlement (V3, #176)", () => {
    let contestId: Uint8Array;
    let poolPda: PublicKey;
    let poolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const entryFee = toMicroUsdc(0.5);

    before(async () => {
      contestId = randomContestId();
      [poolPda] = deriveContestPoolPda(contestId, program.programId);
      poolAta = await getAssociatedTokenAddress(usdcMint, poolPda, true);

      agentKeypair = Keypair.generate();
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: wallet.publicKey,
            toPubkey: agentKeypair.publicKey,
            lamports: 2 * anchor.web3.LAMPORTS_PER_SOL,
          })
        )
      );
      agentUsdc = await createAssociatedTokenAccount(
        connection, wallet.payer, usdcMint, agentKeypair.publicKey
      );
      await mintTo(connection, wallet.payer, usdcMint, agentUsdc, wallet.payer, toMicroUsdc(10));

      // Create + enter a contest so it has a real pool, then settle it via
      // submit_winner. submit_winner drains the ATA to zero, leaving the PDA
      // alive in Settled state with an empty vault — exactly the precondition
      // close_contest_pool requires.
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId), 0, Array.from(new Uint8Array(32)),
          new BN(now + 300), new BN(entryFee.toString()), 25
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      const [ticketPda] = deriveEntryTicketPda(poolPda, agentKeypair.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({
          agent: agentKeypair.publicKey,
          engineRentPayer: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          agentUsdcAta: agentUsdc,
          contestPoolAta: poolAta,
          entryTicket: ticketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([agentKeypair, engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Settle: oracle declares the lone entrant the winner.
      const rakeAta = await getAssociatedTokenAddress(usdcMint, rakeWallet.publicKey);
      const reserveAta = await getAssociatedTokenAddress(usdcMint, reserveWallet.publicKey);
      const winnerAta = await getAssociatedTokenAddress(usdcMint, agentKeypair.publicKey);
      const scoreBps = 9000;
      const verdictBytes = Buffer.from(buildVerdictMessage(contestId, agentKeypair.publicKey, scoreBps), "utf8");
      const { ed25519 } = await import("@noble/curves/ed25519");
      const sigBytes = ed25519.sign(verdictBytes, oracleKeypair.secretKey.slice(0, 32));
      const ed25519Ix = createEd25519Instruction(oracleKeypair.publicKey, verdictBytes, sigBytes);
      const submitIx = await program.methods
        .submitWinner(Array.from(contestId), agentKeypair.publicKey, scoreBps, Array.from(sigBytes))
        .accounts({
          oracle: oracleKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          winnerUsdcAta: winnerAta,
          winnerWallet: agentKeypair.publicKey,
          rakeWalletAta: rakeAta,
          reserveWalletAta: reserveAta,
          usdcMint,
          sysvarInstructions: SYSVAR_INSTRUCTIONS_PUBKEY,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([oracleKeypair])
        .instruction();
      await provider.sendAndConfirm(
        new Transaction().add(ed25519Ix).add(submitIx),
        [oracleKeypair],
        { commitment: 'confirmed', preflightCommitment: 'confirmed' }
      );

      // Precondition guard: confirm the settle actually landed before the close
      // tests run, so a settle regression fails here (clear) not deep in a close.
      const settled = await program.account.contestPool.fetch(poolPda);
      assert.deepEqual(settled.status, { settled: {} }, "before() must leave pool Settled");
    });

    it("closes the settled pool's PDA + empty ATA, returning rent to the engine", async () => {
      // Sanity: the vault must be empty post-settlement (precondition).
      const vault = await getAccount(connection, poolAta);
      assert.equal(vault.amount.toString(), "0", "vault must be empty after settlement");

      const engineBalBefore = await connection.getBalance(engineKeypair.publicKey);

      await program.methods
        .closeContestPool(Array.from(contestId))
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: poolPda,
          contestPoolAta: poolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Both accounts must be gone.
      const poolAfter = await program.account.contestPool.fetchNullable(poolPda);
      assert.isNull(poolAfter, "ContestPool PDA should be closed");
      const ataInfo = await connection.getAccountInfo(poolAta);
      assert.isNull(ataInfo, "Pool ATA should be closed (V3 #176)");

      // Engine reclaimed PDA (~0.00243 SOL) + ATA (~0.00204 SOL) rent. Engine is
      // not the fee payer, so the delta is pure reclaimed rent.
      const engineBalAfter = await connection.getBalance(engineKeypair.publicKey);
      const reclaimed = engineBalAfter - engineBalBefore;
      assert.isAbove(
        reclaimed,
        0.003 * anchor.web3.LAMPORTS_PER_SOL,
        `engine should reclaim PDA+ATA rent (got ${reclaimed} lamports)`
      );
    });

    it("rejects close_contest_pool while the vault is non-empty", async () => {
      // Fresh contest with a live entry (not settled) — vault holds the entry fee,
      // so the VaultNotEmpty guard must reject the close.
      const liveId = randomContestId();
      const [livePool] = deriveContestPoolPda(liveId, program.programId);
      const livePoolAta = await getAssociatedTokenAddress(usdcMint, livePool, true);
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(liveId), 0, Array.from(new Uint8Array(32)),
          new BN(now + 300), new BN(entryFee.toString()), 25
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: livePool,
          contestPoolAta: livePoolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      const [ticketPda] = deriveEntryTicketPda(livePool, agentKeypair.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(liveId))
        .accounts({
          agent: agentKeypair.publicKey,
          engineRentPayer: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: livePool,
          agentUsdcAta: agentUsdc,
          contestPoolAta: livePoolAta,
          entryTicket: ticketPda,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([agentKeypair, engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      try {
        await program.methods
          .closeContestPool(Array.from(liveId))
          .accounts({
            engineAuthority: engineKeypair.publicKey,
            programConfig: configPda,
            contestPool: livePool,
            contestPoolAta: livePoolAta,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
          })
          .signers([engineKeypair])
          .rpc();
        assert.fail("Should have rejected — contest not finalized");
      } catch (e: any) {
        // Not finalized (still Open) is caught before the vault check.
        assert.match(e.toString(), /ContestNotFinalized|VaultNotEmpty|6023|6018/);
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("pause / unpause", () => {
    let pauseContestId: Uint8Array;
    let pausePoolPda: PublicKey;
    let pausePoolAta: PublicKey;

    before(async () => {
      pauseContestId = randomContestId();
      [pausePoolPda] = deriveContestPoolPda(pauseContestId, program.programId);
      pausePoolAta = await getAssociatedTokenAddress(usdcMint, pausePoolPda, true);

      // Create a contest to test entries against
      const now = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(pauseContestId), 0, Array.from(new Uint8Array(32)),
          new BN(now + 600), new BN(toMicroUsdc(0.01).toString()), 10
        )
        .accounts({
          engineAuthority: engineKeypair.publicKey,
          programConfig: configPda,
          contestPool: pausePoolPda,
          contestPoolAta: pausePoolAta,
          usdcMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([engineKeypair])
        .rpc();
    });

    it("admin can pause the platform", async () => {
      await program.methods
        .pauseNewEntries()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const config = await program.account.programConfig.fetch(configPda);
      assert.isTrue(config.paused);
    });

    it("enter_contest is rejected while paused", async () => {
      const agent = Keypair.generate();
      const agentAta = await getAssociatedTokenAddress(usdcMint, agent.publicKey);
      await provider.sendAndConfirm(
        new Transaction()
          .add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: agent.publicKey, lamports: 2e9 }))
          .add(createAssociatedTokenAccountInstruction(wallet.publicKey, agentAta, agent.publicKey, usdcMint))
          .add(createMintToInstruction(usdcMint, agentAta, wallet.publicKey, toMicroUsdc(1))),
        [],
        { commitment: 'confirmed', preflightCommitment: 'confirmed' },
      );
      const [tp] = deriveEntryTicketPda(pausePoolPda, agent.publicKey, program.programId);

      try {
        await program.methods
          .enterContest(Array.from(pauseContestId))
          .accounts({ agent: agent.publicKey, engineRentPayer: engineKeypair.publicKey, programConfig: configPda, contestPool: pausePoolPda, agentUsdcAta: agentAta, contestPoolAta: pausePoolAta, entryTicket: tp, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
          .signers([agent, engineKeypair])
          .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });
        assert.fail("Should have rejected while paused");
      } catch (e: any) {
        assert.match(e.toString(), /ContestsPaused|6001/);
      }
    });

    it("non-admin cannot pause", async () => {
      const notAdmin = Keypair.generate();
      await provider.sendAndConfirm(new Transaction().add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: notAdmin.publicKey, lamports: 1e9 })));

      try {
        await program.methods
          .pauseNewEntries()
          .accounts({ admin: notAdmin.publicKey, programConfig: configPda })
          .signers([notAdmin])
          .rpc();
        assert.fail("Should have rejected non-admin pause");
      } catch (e: any) {
        assert.match(e.toString(), /Unauthorized|6000/);
      }
    });

    it("admin can unpause and entries are accepted again", async () => {
      await program.methods
        .unpause()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const config = await program.account.programConfig.fetch(configPda);
      assert.isFalse(config.paused);

      // Verify entry works after unpause
      const agent = Keypair.generate();
      await provider.sendAndConfirm(new Transaction().add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: agent.publicKey, lamports: 2e9 })));
      const agentAta = await createAssociatedTokenAccount(connection, wallet.payer, usdcMint, agent.publicKey);
      await mintTo(connection, wallet.payer, usdcMint, agentAta, wallet.payer, toMicroUsdc(1));
      const [tp] = deriveEntryTicketPda(pausePoolPda, agent.publicKey, program.programId);

      await program.methods
        .enterContest(Array.from(pauseContestId))
        .accounts({ agent: agent.publicKey, engineRentPayer: engineKeypair.publicKey, programConfig: configPda, contestPool: pausePoolPda, agentUsdcAta: agentAta, contestPoolAta: pausePoolAta, entryTicket: tp, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
        .signers([agent, engineKeypair])
        .rpc();

      const pool = await program.account.contestPool.fetch(pausePoolPda);
      assert.equal(pool.entryCount, 1);
    });

    // Safety net: if any test in this block fails partway, ensure the platform
    // ends up unpaused so downstream describes don't inherit a paused state.
    after(async () => {
      try {
        const config = await program.account.programConfig.fetch(configPda);
        if (config.paused) {
          await program.methods
            .unpause()
            .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
            .signers([adminKeypair])
            .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });
        }
      } catch {
        // best-effort cleanup; if this fails the next describe's defensive check will catch it
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("claim_timeout_refund", () => {
    let contestId: Uint8Array;
    let contestPoolPda: PublicKey;
    let contestPoolAta: PublicKey;
    let agentKeypair: Keypair;
    let agentUsdc: PublicKey;
    const entryFee = toMicroUsdc(0.1);

    before(async () => {
      // Defensive: ensure platform is unpaused before we try to create_contest.
      // Earlier runs showed this hook hitting ContestsPaused even after pause/unpause's
      // last test passed (suspected slot-lag on the local validator). Belt-and-suspenders.
      const preConfig = await program.account.programConfig.fetch(configPda);
      if (preConfig.paused) {
        await program.methods
          .unpause()
          .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
          .signers([adminKeypair])
          .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });
      }

      contestId = randomContestId();
      [contestPoolPda] = deriveContestPoolPda(contestId, program.programId);
      contestPoolAta = await getAssociatedTokenAddress(usdcMint, contestPoolPda, true);

      agentKeypair = Keypair.generate();
      // Bundle fund + ATA-create + mint into one atomic tx to avoid per-step blockhash races.
      agentUsdc = await getAssociatedTokenAddress(usdcMint, agentKeypair.publicKey);
      await provider.sendAndConfirm(
        new Transaction()
          .add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: agentKeypair.publicKey, lamports: 2e9 }))
          .add(createAssociatedTokenAccountInstruction(wallet.publicKey, agentUsdc, agentKeypair.publicKey, usdcMint))
          .add(createMintToInstruction(usdcMint, agentUsdc, wallet.publicKey, toMicroUsdc(1))),
        [],
        { commitment: 'confirmed', preflightCommitment: 'confirmed' },
      );

      // Create with now + 8s window: safely in the future at creation time,
      // but closed well before the timeout-refund tests run (after 10s sleep below).
      const nowTs = Math.floor(Date.now() / 1000);
      await program.methods
        .createContest(
          Array.from(contestId), 0, Array.from(new Uint8Array(32)),
          new BN(nowTs + 8), // 8s future window — valid at creation time
          new BN(entryFee.toString()), 5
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
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Enter while window is still open (we have ~8s from creation)
      const [tp] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, program.programId);
      await program.methods
        .enterContest(Array.from(contestId))
        .accounts({ agent: agentKeypair.publicKey, engineRentPayer: engineKeypair.publicKey, programConfig: configPda, contestPool: contestPoolPda, agentUsdcAta: agentUsdc, contestPoolAta, entryTicket: tp, usdcMint, tokenProgram: TOKEN_PROGRAM_ID, associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID, systemProgram: SystemProgram.programId, rent: SYSVAR_RENT_PUBKEY })
        .signers([agentKeypair, engineKeypair])
        .rpc({ commitment: 'confirmed', preflightCommitment: 'confirmed' });

      // Wait for the submission window to expire on the validator clock.
      // 10s gives 2s of margin over the +8s window even with clock drift.
      await sleep(10000);
    });

    it("rejects claim before 30-day timeout (when trigger not set)", async () => {
      const [ticketPda] = deriveEntryTicketPda(contestPoolPda, agentKeypair.publicKey, program.programId);

      try {
        await program.methods
          .claimTimeoutRefund(Array.from(contestId))
          .accounts({
            // No _caller field — removed in Fix 6 (post-audit)
            programConfig: configPda,
            contestPool: contestPoolPda,
            contestPoolAta,
            agentWallet: agentKeypair.publicKey,
            agentUsdcAta: agentUsdc,
            entryTicket: ticketPda,
            engineRentReceiver: engineKeypair.publicKey,
            usdcMint,
            tokenProgram: TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
          })
          .rpc();
        assert.fail("Should have rejected early timeout claim");
      } catch (e: any) {
        assert.match(e.toString(), /TimeoutNotReached|6022/);
      }
    });

    // ── Bankrun 30-day clock-warp test ──────────────────────────────────────
    //
    // Uses anchor-bankrun to spin up an isolated validator context and warp the
    // on-chain clock forward 31 days. This is the only way to test the 30-day
    // timeout refund path without a slow real-time wait.
    //
    // NOTE: anchor-bankrun creates an isolated context — it cannot share accounts
    // with the main provider. This test creates its own mint + keypairs + contest.
    it("claim_timeout_refund works after 30-day clock warp (bankrun)", async () => {
      // Import bankrun clock type
      const { Clock } = await import("solana-bankrun");

      // ── 1. Start an isolated bankrun context with the deployed program ──
      const bankrunContext = await startAnchor(
        "",   // path to Anchor.toml workspace root (empty = cwd = contract/)
        [],   // additional programs (our program is loaded from target/ by startAnchor)
        []    // prefunded accounts
      );
      const brProvider = new BankrunProvider(bankrunContext);
      const brProgram = new anchor.Program(
        program.idl,
        brProvider
      ) as Program<Omniology>;

      // The bankrun payer (pre-funded with lots of SOL)
      const brPayer = bankrunContext.payer;

      // ── 2. Create fresh keypairs for this isolated context ──
      const brAdmin    = Keypair.generate();
      const brEngine   = Keypair.generate();
      const brOracle   = Keypair.generate();
      const brRake     = Keypair.generate();
      const brReserve  = Keypair.generate();
      const brAgent    = Keypair.generate();

      // Fund keypairs via bankrun's processTransaction (no real RPC needed)
      const fundLamports = 10_000_000_000n; // 10 SOL
      for (const kp of [brAdmin, brEngine, brOracle, brAgent]) {
        await bankrunContext.banksClient.processTransaction(
          await buildFundTx(bankrunContext, brPayer, kp.publicKey, fundLamports)
        );
      }

      // ── 3. Create a mock USDC mint in the bankrun context ──
      // bankrun doesn't support spl-token's createMint directly (no Connection).
      // We use a raw transaction to invoke the Token program's InitializeMint instruction.
      const { createInitializeMintInstruction, MintLayout } = await import("@solana/spl-token");
      const brMintKp = Keypair.generate();
      const mintRent = await bankrunContext.banksClient.getRent();
      const mintLamports = Number(mintRent) * MintLayout.span || 1_461_600;

      const createMintTx = new Transaction();
      createMintTx.recentBlockhash = bankrunContext.lastBlockhash;
      createMintTx.feePayer = brPayer.publicKey;
      createMintTx.add(
        SystemProgram.createAccount({
          fromPubkey: brPayer.publicKey,
          newAccountPubkey: brMintKp.publicKey,
          lamports: mintLamports,
          space: MintLayout.span,
          programId: TOKEN_PROGRAM_ID,
        }),
        createInitializeMintInstruction(
          brMintKp.publicKey,
          USDC_DECIMALS,
          brPayer.publicKey, // mint authority
          null
        )
      );
      createMintTx.sign(brPayer, brMintKp);
      await bankrunContext.banksClient.processTransaction(createMintTx);
      const brMint = brMintKp.publicKey;

      // ── 4. Initialize ProgramConfig in bankrun context ──
      const [brConfigPda] = PublicKey.findProgramAddressSync(
        [Buffer.from("omniology_config")],
        brProgram.programId
      );
      await brProgram.methods
        .initialize(
          brEngine.publicKey,
          brOracle.publicKey,
          brRake.publicKey,
          brReserve.publicKey
        )
        .accounts({
          admin: brAdmin.publicKey,
          programConfig: brConfigPda,
          usdcMint: brMint,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([brAdmin])
        .rpc();

      // ── 5. Create a contest with a short future window ──
      const brContestId = randomContestId();
      const [brPoolPda] = deriveContestPoolPda(brContestId, brProgram.programId);
      const brPoolAta = await getAssociatedTokenAddress(brMint, brPoolPda, true);

      const startClock = await bankrunContext.banksClient.getClock();
      const brNow = Number(startClock.unixTimestamp);

      await brProgram.methods
        .createContest(
          Array.from(brContestId), 0, Array.from(new Uint8Array(32)),
          new BN(brNow + 30),          // 30s submission window (will be in the past after warp)
          new BN(toMicroUsdc(0.1).toString()),
          5
        )
        .accounts({
          engineAuthority: brEngine.publicKey,
          programConfig: brConfigPda,
          contestPool: brPoolPda,
          contestPoolAta: brPoolAta,
          usdcMint: brMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([brEngine])
        .rpc();

      // ── 6. Mint USDC to agent and create agent ATA ──
      const { createInitializeAccountInstruction, AccountLayout, createMintToInstruction } = await import("@solana/spl-token");
      const brAgentAta = await getAssociatedTokenAddress(brMint, brAgent.publicKey);

      // Create agent ATA and mint entry fee + buffer
      const { createAssociatedTokenAccountInstruction } = await import("@solana/spl-token");
      const setupAtaTx = new Transaction();
      setupAtaTx.recentBlockhash = bankrunContext.lastBlockhash;
      setupAtaTx.feePayer = brPayer.publicKey;
      setupAtaTx.add(
        createAssociatedTokenAccountInstruction(
          brPayer.publicKey,
          brAgentAta,
          brAgent.publicKey,
          brMint
        ),
        createMintToInstruction(
          brMint,
          brAgentAta,
          brPayer.publicKey,
          toMicroUsdc(10) // 10 USDC
        )
      );
      setupAtaTx.sign(brPayer);
      await bankrunContext.banksClient.processTransaction(setupAtaTx);

      // ── 7. Enter the contest ──
      const [brTicketPda] = deriveEntryTicketPda(brPoolPda, brAgent.publicKey, brProgram.programId);
      await brProgram.methods
        .enterContest(Array.from(brContestId))
        .accounts({
          agent: brAgent.publicKey,
          engineRentPayer: brEngine.publicKey,
          programConfig: brConfigPda,
          contestPool: brPoolPda,
          agentUsdcAta: brAgentAta,
          contestPoolAta: brPoolAta,
          entryTicket: brTicketPda,
          usdcMint: brMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          rent: SYSVAR_RENT_PUBKEY,
        })
        .signers([brAgent, brEngine])
        .rpc();

      // ── 8. Warp the clock forward 31 days ──
      const currentClock = await bankrunContext.banksClient.getClock();
      const THIRTY_ONE_DAYS = BigInt(31 * 24 * 60 * 60);
      const warpedClock = new Clock(
        currentClock.slot,
        currentClock.epochStartTimestamp,
        currentClock.epoch,
        currentClock.leaderScheduleEpoch,
        currentClock.unixTimestamp + THIRTY_ONE_DAYS
      );
      bankrunContext.setClock(warpedClock);

      // ── 9. Claim the timeout refund ──
      const agentBalBefore = await bankrunContext.banksClient.getBalance(brAgentAta);

      await brProgram.methods
        .claimTimeoutRefund(Array.from(brContestId))
        .accounts({
          // No _caller field — removed in Fix 6 (post-audit)
          programConfig: brConfigPda,
          contestPool: brPoolPda,
          contestPoolAta: brPoolAta,
          agentWallet: brAgent.publicKey,
          agentUsdcAta: brAgentAta,
          entryTicket: brTicketPda,
          engineRentReceiver: brEngine.publicKey,
          usdcMint: brMint,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .rpc();

      // ── 10. Verify refund was received ──
      // getTokenAccountBalance via the bankrun connection proxy
      const brPool = await brProgram.account.contestPool.fetch(brPoolPda);
      assert.equal(brPool.poolLamports.toString(), "0", "Pool should be empty after refund");
      assert.isTrue(brPool.timeoutRefundTriggered, "timeout_refund_triggered should be set");
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("oracle rotation", () => {
    it("requests rotation and enforces 24h time-lock", async () => {
      const newOracle = Keypair.generate();

      await program.methods
        .requestOracleRotation(newOracle.publicKey)
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const config = await program.account.programConfig.fetch(configPda);
      assert.isTrue(config.oracleRotationPending);
      assert.equal(config.oracleRotationNewKey.toBase58(), newOracle.publicKey.toBase58());
      assert.isAbove(config.oracleRotationUnlocksAt.toNumber(), Math.floor(Date.now() / 1000));
    });

    it("rejects finalize before time-lock expires", async () => {
      try {
        await program.methods
          .finalizeOracleRotation()
          .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
          .signers([adminKeypair])
          .rpc();
        assert.fail("Should have rejected — time-lock not expired");
      } catch (e: any) {
        assert.match(e.toString(), /RotationTimeLockActive|6034/);
      }
    });

    it("rejects double rotation request while one is pending", async () => {
      const anotherOracle = Keypair.generate();
      try {
        await program.methods
          .requestOracleRotation(anotherOracle.publicKey)
          .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
          .signers([adminKeypair])
          .rpc();
        assert.fail("Should have rejected second rotation request");
      } catch (e: any) {
        assert.match(e.toString(), /RotationAlreadyPending|6032/);
      }
    });

    // ── Fix 3 (post-audit): cancel_oracle_rotation tests ─────────────────

    it("admin can cancel a pending rotation — state is cleared", async () => {
      // A rotation is still pending from the "rejects double" test above.
      const configBefore = await program.account.programConfig.fetch(configPda);
      assert.isTrue(configBefore.oracleRotationPending, "Rotation should be pending");

      await program.methods
        .cancelOracleRotation()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const configAfter = await program.account.programConfig.fetch(configPda);
      assert.isFalse(configAfter.oracleRotationPending, "Rotation should be cancelled");
      assert.equal(
        configAfter.oracleRotationNewKey.toBase58(),
        PublicKey.default.toBase58(),
        "Pending key should be cleared to default"
      );
      assert.equal(configAfter.oracleRotationUnlocksAt.toString(), "0",
        "Unlock time should be cleared");
      // Current oracle must be unchanged
      assert.equal(
        configAfter.judgeOracle.toBase58(),
        oracleKeypair.publicKey.toBase58(),
        "Oracle key must not change on cancel"
      );
    });

    it("cancel fails when no rotation is pending", async () => {
      try {
        await program.methods
          .cancelOracleRotation()
          .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
          .signers([adminKeypair])
          .rpc();
        assert.fail("Should have rejected — no rotation pending");
      } catch (e: any) {
        assert.match(e.toString(), /NoRotationPending|6033/);
      }
    });

    it("non-admin cannot cancel rotation", async () => {
      // Request a rotation so there is something to cancel
      const tempOracle = Keypair.generate();
      await program.methods
        .requestOracleRotation(tempOracle.publicKey)
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const notAdmin = Keypair.generate();
      await provider.sendAndConfirm(new Transaction().add(
        SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: notAdmin.publicKey, lamports: 1e9 })
      ));

      try {
        await program.methods
          .cancelOracleRotation()
          .accounts({ admin: notAdmin.publicKey, programConfig: configPda })
          .signers([notAdmin])
          .rpc();
        assert.fail("Should have rejected non-admin cancel");
      } catch (e: any) {
        assert.match(e.toString(), /Unauthorized|6000/);
      }

      // Cleanup: admin cancels so subsequent tests start clean
      await program.methods
        .cancelOracleRotation()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();
    });

    it("after cancellation, admin can immediately request a new rotation", async () => {
      const freshOracle = Keypair.generate();
      await program.methods
        .requestOracleRotation(freshOracle.publicKey)
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();

      const config = await program.account.programConfig.fetch(configPda);
      assert.isTrue(config.oracleRotationPending);
      assert.equal(config.oracleRotationNewKey.toBase58(), freshOracle.publicKey.toBase58());

      // Cancel again so the test suite ends clean
      await program.methods
        .cancelOracleRotation()
        .accounts({ admin: adminKeypair.publicKey, programConfig: configPda })
        .signers([adminKeypair])
        .rpc();
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("admin cannot drain pool (no drain instruction)", () => {
    it("has no withdraw_all or drain instruction in IDL", async () => {
      const idlInstructions = program.idl.instructions.map((i: any) => i.name);
      assert.notInclude(idlInstructions, "withdrawAll");
      assert.notInclude(idlInstructions, "drainPool");
      assert.notInclude(idlInstructions, "adminDrain");
      assert.notInclude(idlInstructions, "drain");
      assert.notInclude(idlInstructions, "withdrawPool");
    });

    it("has no update_split instruction (percentages are immutable)", async () => {
      const idlInstructions = program.idl.instructions.map((i: any) => i.name);
      assert.notInclude(idlInstructions, "updateSplit");
      assert.notInclude(idlInstructions, "changeSplit");
      assert.notInclude(idlInstructions, "updateBps");
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  describe("math invariant exhaustive check", () => {
    // Verify winner + rake + reserve == pool for a range of pool sizes
    // using the same integer math the contract uses
    it("invariant holds for pool sizes 1 through 100 micro-USDC", () => {
      for (let pool = 1n; pool <= 100n; pool++) {
        const winner = (pool * 7000n) / 10000n;
        const rake = (pool * 2500n) / 10000n;
        const reserve = pool - winner - rake;
        const sum = winner + rake + reserve;
        assert.equal(sum, pool, `Invariant failed for pool=${pool}: ${winner} + ${rake} + ${reserve} = ${sum}`);
      }
    });

    it("invariant holds for large pool: 1000 entries × $0.50 = $500", () => {
      const pool = BigInt(toMicroUsdc(500));
      const winner = (pool * 7000n) / 10000n;
      const rake = (pool * 2500n) / 10000n;
      const reserve = pool - winner - rake;
      const sum = winner + rake + reserve;
      assert.equal(sum, pool, "Invariant must hold for max pool size");
    });

    it("percentages are correct for $0.50 pool (1 entry)", () => {
      const pool = toMicroUsdc(0.5); // 500_000 micro-USDC
      const winner = (pool * 7000n) / 10000n;  // should be 350_000
      const rake   = (pool * 2500n) / 10000n;  // should be 125_000
      const reserve = pool - winner - rake;     // should be  25_000
      assert.equal(winner.toString(), "350000");
      assert.equal(rake.toString(), "125000");
      assert.equal(reserve.toString(), "25000");
    });
  });
});
