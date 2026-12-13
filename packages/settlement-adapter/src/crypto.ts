import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { bech32m } from "@scure/base";
import type { TaktWallet } from "./types.js";

// Exact integer consensus constants matching MASTER_SPEC v1.3 (zero floats!)
export const PULSE_PER_TAKT = 1_000_000_000_000n; // 10^12 (12 decimals)
export const MAX_EMISSION_TAKT = 100_000_000n;
export const TESTNET_CHAIN_ID = 71401n;
export const MAINNET_CHAIN_ID = 71400n;
export const BLOCK_TIME_SEC = 20n;
export const HALVING_INTERVAL_BLOCKS = 6_307_200n;
export const INITIAL_REWARD_PULSE = 8_000_000_000_000n; // 8 TAKT
export const TAIL_EMISSION_PULSE = 300_000_000_000n; // 0.3 TAKT
export const BASE_TX_FEE_PULSE = 100_000_000n; // 0.0001 TAKT
export const FEE_BURN_BPS = 5_000n; // 50.00% of base fee burned
export const CLOSE_SAFETY_WINDOW_SEC = 300;

export const TX_TYPE = {
  TRANSFER: 0x01,
  OPEN_CHANNEL: 0x02,
  CLOSE_CHANNEL: 0x03,
  REFUND_CHANNEL: 0x04,
} as const;

const PROTOCOL_MAGIC = new TextEncoder().encode("TAKT1"); // 5 bytes
const CHANNEL_ID_DOMAIN = new TextEncoder().encode("TAKT_CH"); // 7 bytes

export function computeBlockRewardPulse(blockHeight: bigint): bigint {
  if (blockHeight < 0n) throw new RangeError("blockHeight must be non-negative");
  const era = blockHeight / HALVING_INTERVAL_BLOCKS;
  const halved = era >= 128n ? 0n : INITIAL_REWARD_PULSE >> era;
  return halved > TAIL_EMISSION_PULSE ? halved : TAIL_EMISSION_PULSE;
}

export function computeFeeSplit(feePulse: bigint): { burned: bigint; miner: bigint } {
  const burned = (feePulse * FEE_BURN_BPS) / 10_000n;
  return { burned, miner: feePulse - burned };
}

/**
 * Derives a full 256-bit (32-byte) quantum-safe Takt address:
 *   "takt1" + Bech32m(SHA3-256(publicKey))
 */
export function deriveAddressFromPublicKey(publicKey: Uint8Array): string {
  const digest32 = sha3_256(publicKey);
  const words = bech32m.toWords(digest32);
  return bech32m.encode("takt", words);
}

/**
 * Decodes a Bech32m takt1... address into its canonical 32-byte raw hash.
 * Binary wire payloads ALWAYS carry the 32-byte hash (never case-insensitive ASCII).
 */
export function addressToHash32(address: string): Uint8Array {
  const decoded = bech32m.decode(address as `${string}1${string}`);
  if (decoded.prefix !== "takt") {
    throw new Error(`Invalid Takt prefix: expected 'takt', got '${decoded.prefix}'`);
  }
  const data = bech32m.fromWords(decoded.words);
  if (data.length !== 32) {
    throw new Error(`Invalid Takt address byte length: expected 32, got ${data.length}`);
  }
  return new Uint8Array(data);
}

export function isValidTaktAddress(address: string): boolean {
  try {
    addressToHash32(address);
    return true;
  } catch {
    return false;
  }
}

export function createMlDsaWallet(): TaktWallet {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const address = deriveAddressFromPublicKey(publicKey);
  return { address, publicKey, secretKey };
}

class BinaryWriter {
  private parts: Uint8Array[] = [];

  writeRaw(b: Uint8Array): this {
    this.parts.push(b);
    return this;
  }

  writeU8(v: number): this {
    this.parts.push(new Uint8Array([v & 0xff]));
    return this;
  }

  writeU32BE(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, false);
    this.parts.push(b);
    return this;
  }

  writeU64BE(v: number | bigint): this {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(v), false);
    this.parts.push(b);
    return this;
  }

  writeU128BE(v: bigint): this {
    if (v < 0n || v >= 1n << 128n) throw new RangeError("u128 out of range");
    const b = new Uint8Array(16);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, v >> 64n, false);
    dv.setBigUint64(8, v & 0xffff_ffff_ffff_ffffn, false);
    this.parts.push(b);
    return this;
  }

  writeBytes32(b: Uint8Array): this {
    if (b.length !== 32) throw new Error(`Expected 32 bytes, got ${b.length}`);
    this.parts.push(b);
    return this;
  }

  finish(): Uint8Array {
    const total = this.parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
}

function headerWriter(chainId: bigint, txType: number, nonce: bigint): BinaryWriter {
  return new BinaryWriter()
    .writeRaw(PROTOCOL_MAGIC)
    .writeU64BE(chainId)
    .writeU8(txType)
    .writeU64BE(nonce);
}

export function encodeTransferBinary(p: {
  chainId?: bigint;
  nonce: bigint;
  sender: string;
  recipient: string;
  amount: bigint;
  fee?: bigint;
}): Uint8Array {
  return headerWriter(p.chainId ?? TESTNET_CHAIN_ID, TX_TYPE.TRANSFER, p.nonce)
    .writeBytes32(addressToHash32(p.sender))
    .writeBytes32(addressToHash32(p.recipient))
    .writeU128BE(p.amount)
    .writeU128BE(p.fee ?? BASE_TX_FEE_PULSE)
    .finish();
}

export function encodeOpenChannelBinary(p: {
  chainId?: bigint;
  nonce: bigint;
  sender: string;
  recipient: string;
  deposit: bigint;
  rootHash: Uint8Array;
  maxSteps: number;
  unitPrice: bigint;
  expiresAt: number;
  fee?: bigint;
}): Uint8Array {
  return headerWriter(p.chainId ?? TESTNET_CHAIN_ID, TX_TYPE.OPEN_CHANNEL, p.nonce)
    .writeBytes32(addressToHash32(p.sender))
    .writeBytes32(addressToHash32(p.recipient))
    .writeU128BE(p.deposit)
    .writeBytes32(p.rootHash)
    .writeU32BE(p.maxSteps)
    .writeU128BE(p.unitPrice)
    .writeU64BE(p.expiresAt)
    .writeU128BE(p.fee ?? BASE_TX_FEE_PULSE)
    .finish();
}

export function encodeCloseChannelBinary(p: {
  chainId?: bigint;
  nonce: bigint;
  channelId: Uint8Array;
  finalPreimage: Uint8Array;
  steps: number;
  fee?: bigint;
}): Uint8Array {
  return headerWriter(p.chainId ?? TESTNET_CHAIN_ID, TX_TYPE.CLOSE_CHANNEL, p.nonce)
    .writeBytes32(p.channelId)
    .writeBytes32(p.finalPreimage)
    .writeU32BE(p.steps)
    .writeU128BE(p.fee ?? BASE_TX_FEE_PULSE)
    .finish();
}

export function encodeRefundChannelBinary(p: {
  chainId?: bigint;
  nonce: bigint;
  channelId: Uint8Array;
  fee?: bigint;
}): Uint8Array {
  return headerWriter(p.chainId ?? TESTNET_CHAIN_ID, TX_TYPE.REFUND_CHANNEL, p.nonce)
    .writeBytes32(p.channelId)
    .writeU128BE(p.fee ?? BASE_TX_FEE_PULSE)
    .finish();
}

/**
 * Deterministic Channel ID matching MASTER_SPEC v1.3 section 4.3:
 *   SHA3-256("TAKT_CH" || chain_id_BE || sender_32B || recipient_32B || nonce_BE || root_hash_32B)
 */
export function deriveChannelId(p: {
  chainId?: bigint;
  sender: string;
  recipient: string;
  nonce: bigint;
  rootHash: Uint8Array;
}): Uint8Array {
  const bytes = new BinaryWriter()
    .writeRaw(CHANNEL_ID_DOMAIN)
    .writeU64BE(p.chainId ?? TESTNET_CHAIN_ID)
    .writeBytes32(addressToHash32(p.sender))
    .writeBytes32(addressToHash32(p.recipient))
    .writeU64BE(p.nonce)
    .writeBytes32(p.rootHash)
    .finish();
  return sha3_256(bytes);
}

export function signMessage(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_dsa65.sign(message, secretKey);
}

export function verifySignature(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

export function hashTxId(payload: Uint8Array): string {
  return bytesToHex(sha3_256(payload));
}
