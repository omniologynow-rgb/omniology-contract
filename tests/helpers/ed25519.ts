/**
 * ed25519.ts — Helper to build Solana Ed25519Program verify instructions.
 *
 * The Omniology submit_winner instruction requires a preceding Ed25519Program
 * instruction in the same transaction (sysvar introspection pattern).
 *
 * Reference: https://docs.solana.com/developing/runtime-facilities/programs#ed25519-program
 *
 * Ed25519Program instruction data layout:
 *   Offset  0:  num_signatures (u8) — always 1 for our use
 *   Offset  1:  padding (u8) = 0
 *   Offset  2:  sig_offset (u16 LE) — byte offset of signature in data array
 *   Offset  4:  sig_ix_index (u16 LE) — instruction index (0xFFFF = current ix)
 *   Offset  6:  pubkey_offset (u16 LE) — byte offset of pubkey in data array
 *   Offset  8:  pubkey_ix_index (u16 LE)
 *   Offset 10:  msg_offset (u16 LE) — byte offset of message in data array
 *   Offset 12:  msg_size (u16 LE) — message length in bytes
 *   Offset 14:  msg_ix_index (u16 LE)
 *   Offset 16:  signature (64 bytes)
 *   Offset 80:  pubkey (32 bytes)
 *   Offset 112: message (variable)
 */

import {
  PublicKey,
  TransactionInstruction,
} from "@solana/web3.js";

/** The Ed25519 native program ID. */
export const ED25519_PROGRAM_ID = new PublicKey(
  "Ed25519SigVerify111111111111111111111111111"
);

/**
 * Creates a MALICIOUS Ed25519Program instruction that uses cross-reference
 * instruction indices (index=1 instead of 0xFFFF=inline mode).
 *
 * Used ONLY in the Fix 1 regression test to verify the contract rejects
 * cross-reference mode. Do NOT use this in production code.
 *
 * With cross-reference indices, the native Ed25519 verifier reads sig/pubkey/
 * message from a *different* instruction in the transaction instead of from
 * this instruction's own data. Fix 1 in lib.rs closes this attack vector.
 */
export function createMaliciousCrossRefEd25519Instruction(
  publicKey: PublicKey,
  message: Uint8Array,
  signature: Uint8Array
): TransactionInstruction {
  if (signature.length !== 64) throw new Error(`signature must be 64 bytes`);

  const numSignatures = 1;
  const publicKeyOffset = 16 + 64;
  const signatureOffset = 16;
  const messageDataOffset = publicKeyOffset + 32;
  const CROSS_REF_INDEX = 1; // Non-0xFFFF: triggers cross-reference mode

  const messageSize = message.length;
  const totalSize = messageDataOffset + messageSize;
  const data = Buffer.alloc(totalSize);

  data.writeUInt8(numSignatures, 0);
  data.writeUInt8(0, 1);
  data.writeUInt16LE(signatureOffset, 2);
  data.writeUInt16LE(CROSS_REF_INDEX, 4); // <-- Attack: cross-reference, not 0xFFFF
  data.writeUInt16LE(publicKeyOffset, 6);
  data.writeUInt16LE(CROSS_REF_INDEX, 8); // <-- Attack: cross-reference, not 0xFFFF
  data.writeUInt16LE(messageDataOffset, 10);
  data.writeUInt16LE(messageSize, 12);
  data.writeUInt16LE(CROSS_REF_INDEX, 14); // <-- Attack: cross-reference, not 0xFFFF

  Buffer.from(signature).copy(data, signatureOffset);
  Buffer.from(publicKey.toBytes()).copy(data, publicKeyOffset);
  Buffer.from(message).copy(data, messageDataOffset);

  return new TransactionInstruction({
    keys: [],
    programId: ED25519_PROGRAM_ID,
    data,
  });
}

/**
 * Creates an Ed25519Program instruction that verifies one signature.
 *
 * @param publicKey  The public key whose private key signed the message.
 * @param message    The message bytes that were signed.
 * @param signature  The 64-byte ed25519 signature.
 */
export function createEd25519Instruction(
  publicKey: PublicKey,
  message: Uint8Array,
  signature: Uint8Array
): TransactionInstruction {
  if (signature.length !== 64) {
    throw new Error(`signature must be 64 bytes, got ${signature.length}`);
  }
  if (publicKey.toBytes().length !== 32) {
    throw new Error("publicKey must be 32 bytes");
  }

  const numSignatures = 1;
  const publicKeyOffset = 16 + 64;      // after header + signature
  const signatureOffset = 16;           // immediately after header
  const messageDataOffset = publicKeyOffset + 32;  // after pubkey
  const instructionIndex = 0xffff;      // 0xFFFF = "use data from this instruction"

  const messageSize = message.length;
  const totalSize = messageDataOffset + messageSize;
  const data = Buffer.alloc(totalSize);

  // Header
  data.writeUInt8(numSignatures, 0);      // num_signatures
  data.writeUInt8(0, 1);                  // padding
  data.writeUInt16LE(signatureOffset, 2); // sig_offset
  data.writeUInt16LE(instructionIndex, 4);// sig_ix_index (0xFFFF)
  data.writeUInt16LE(publicKeyOffset, 6); // pubkey_offset
  data.writeUInt16LE(instructionIndex, 8);// pubkey_ix_index
  data.writeUInt16LE(messageDataOffset, 10); // msg_offset
  data.writeUInt16LE(messageSize, 12);   // msg_size
  data.writeUInt16LE(instructionIndex, 14); // msg_ix_index

  // Payload
  Buffer.from(signature).copy(data, signatureOffset);
  Buffer.from(publicKey.toBytes()).copy(data, publicKeyOffset);
  Buffer.from(message).copy(data, messageDataOffset);

  return new TransactionInstruction({
    keys: [],
    programId: ED25519_PROGRAM_ID,
    data,
  });
}
