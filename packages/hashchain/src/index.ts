import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

/**
 * Generates 32 cryptographically secure random bytes using CSPRNG.
 */
export function randomSeed32(): Uint8Array {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

/**
 * Constant-time equality check for equal-length byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Applies keccak_256 `rounds` times starting from `input`.
 * Uses keccak_256 (EVM native + 256-bit quantum preimage security) so both
 * Base USDC (Solidity) and Takt PQ-L1 verify the exact same hash chain.
 */
export function hashNTimes(input: Uint8Array, rounds: number): Uint8Array {
  if (!Number.isInteger(rounds) || rounds < 0) {
    throw new RangeError(`rounds must be a non-negative integer, got ${rounds}`);
  }
  let cur = new Uint8Array(input);
  for (let i = 0; i < rounds; i++) {
    cur = keccak_256(cur);
  }
  return cur;
}

/**
 * Verifies a single step (or bounded delta jump) against expectedHash:
 *   keccak_256^delta(preimage) === expectedHash
 */
export function verifyStep(
  expectedHash: Uint8Array,
  preimage: Uint8Array,
  delta = 1
): boolean {
  if (expectedHash.length !== 32 || preimage.length !== 32) return false;
  if (!Number.isInteger(delta) || delta < 1) return false;
  return constantTimeEqual(hashNTimes(preimage, delta), expectedHash);
}

/**
 * Quantum-safe keccak_256 hash chain for pay-per-chunk streaming payments.
 *   h_N = secret seed
 *   h_{i-1} = keccak_256(h_i)
 *   rootHash = h_0
 */
export class HashChain {
  public readonly maxSteps: number;
  public readonly rootHash: Uint8Array;
  private readonly nodes: Uint8Array[];

  private constructor(maxSteps: number, nodes: Uint8Array[]) {
    this.maxSteps = maxSteps;
    this.nodes = nodes;
    this.rootHash = nodes[0];
  }

  static generate(maxSteps: number, seed?: Uint8Array): HashChain {
    if (!Number.isInteger(maxSteps) || maxSteps < 1 || maxSteps > 1_000_000) {
      throw new RangeError("maxSteps must be between 1 and 1,000,000");
    }
    const secret = seed ? new Uint8Array(seed) : randomSeed32();
    if (secret.length !== 32) {
      throw new Error("Seed must be exactly 32 bytes");
    }
    const nodes = new Array<Uint8Array>(maxSteps + 1);
    nodes[maxSteps] = secret;
    for (let i = maxSteps; i >= 1; i--) {
      nodes[i - 1] = keccak_256(nodes[i]);
    }
    return new HashChain(maxSteps, nodes);
  }

  getPreimage(step: number): Uint8Array {
    if (!Number.isInteger(step) || step < 1 || step > this.maxSteps) {
      throw new RangeError(`step must be in [1, ${this.maxSteps}], got ${step}`);
    }
    return new Uint8Array(this.nodes[step]);
  }

  getRootHex(): string {
    return bytesToHex(this.rootHash);
  }

  getPreimageHex(step: number): string {
    return bytesToHex(this.getPreimage(step));
  }

  exportSeedHex(): string {
    return bytesToHex(this.nodes[this.maxSteps]);
  }
}

export { bytesToHex, hexToBytes };
