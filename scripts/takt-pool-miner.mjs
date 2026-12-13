#!/usr/bin/env node
/**
 * Takt Protocol (TAKT) — Zero-Dependency Shared CPU Pool Miner (Node.js 20+)
 * Usage:
 *   node takt-pool-miner.mjs <YOUR_takt1_ADDRESS> [workerName] [poolApiUrl]
 *
 * Example:
 *   node takt-pool-miner.mjs takt1xak855r74m0pa4jrqqr9m08eu0q7jtl5nnmahzzpwy79ql7cl30seadrq8 ev-pc
 */
import crypto from "node:crypto";

const ADDRESS = (process.argv[2] || "").trim().toLowerCase();
const WORKER = (process.argv[3] || "pc-1").trim();
const POOL_API = (process.argv[4] || "https://labs.aifast.com.tr/mining-pool-api.php").replace(/\/+$/, "");

if (!ADDRESS.startsWith("takt1") || ADDRESS.length < 55) {
  console.error("Kullanim: node takt-pool-miner.mjs <takt1_ADRESINIZ> [isciAdi]");
  console.error("Adresiniz yoksa: https://labs.aifast.com.tr/wallet.php adresinden 1 tikla uretin.");
  process.exit(1);
}

const MASK64 = (1n << 64n) - 1n;
const rotl64 = (x, r) => {
  const s = BigInt(r & 63);
  return s === 0n ? x : (((x << s) | (x >> (64n - s))) & MASK64);
};
const rotr64 = (x, r) => {
  const s = BigInt(r & 63);
  return s === 0n ? x : (((x >> s) | (x << (64n - s))) & MASK64);
};
const sha3_256 = (buf) => crypto.createHash("sha3-256").update(buf).digest();
const u64LE = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n) & MASK64);
  return b;
};

function evalTaktRxPow(headerPowInput, nonce) {
  const seedBuf = Buffer.concat([headerPowInput, u64LE(nonce)]);
  const init = sha3_256(seedBuf);
  const scratch = new BigUint64Array(32768);
  const state = [
    init.readBigUInt64LE(0),
    init.readBigUInt64LE(8),
    init.readBigUInt64LE(16),
    init.readBigUInt64LE(24),
  ];

  for (let i = 0; i < 32768; i++) {
    let x = (state[i & 3] + ((BigInt(i) * 0x9e3779b97f4a7c15n) & MASK64)) & MASK64;
    x = rotl64(x, (i & 31) + 1);
    x ^= x >> 30n;
    x = (x * 0xbf58476d1ce4e5b9n) & MASK64;
    x ^= x >> 27n;
    x = (x * 0x94d049bb133111ebn) & MASK64;
    x ^= x >> 31n;
    scratch[i] = x;
    state[i & 3] = (state[i & 3] + x) & MASK64;
  }

  let r0 = state[0] ^ state[2];
  let r1 = state[1] ^ state[3];
  for (let step = 0; step < 2048; step++) {
    const idx = Number((r0 ^ BigInt(step)) & 32767n);
    const loaded = scratch[idx];
    r0 = rotl64((((r0 * 0x9e3779b97f4a7c15n) & MASK64) + loaded) & MASK64, 13);
    r1 ^= (loaded + BigInt(step)) & MASK64;
    const writeIdx = Number(r1 & 32767n);
    scratch[writeIdx] = r0 ^ r1;
    r0 ^= rotr64(r1, 7);
  }

  const outInput = Buffer.concat([
    init,
    u64LE(r0),
    u64LE(r1),
    u64LE(state[0] ^ state[1]),
    u64LE(state[2] ^ state[3]),
  ]);
  return sha3_256(outInput);
}

function difficultyToTarget(diff) {
  const d = diff < 1n ? 1n : diff;
  const maxHi = (1n << 128n) - 1n;
  const qHi = maxHi / d;
  const rem = maxHi % d;
  const qLo = ((rem << 64n) / d) << 64n;
  const out = Buffer.alloc(32);
  out.writeBigUInt64BE(qHi >> 64n, 0);
  out.writeBigUInt64BE(qHi & MASK64, 8);
  out.writeBigUInt64BE(qLo >> 64n, 16);
  out.writeBigUInt64BE(qLo & MASK64, 24);
  return out;
}

async function fetchJob() {
  const sep = POOL_API.includes("?") ? "&" : "?";
  const r = await fetch(`${POOL_API}${sep}action=job`, { cache: "no-store" });
  const j = await r.json();
  if (!j.ok) throw new Error(j.error || "Job alinamadi");
  return j;
}

async function submitShare(jobId, nonce) {
  const sep = POOL_API.includes("?") ? "&" : "?";
  const r = await fetch(`${POOL_API}${sep}action=submit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ address: ADDRESS, worker: WORKER, jobId, nonce: nonce.toString() }),
  });
  return r.json();
}

console.log("==============================================================");
console.log("  Takt (TAKT) Paylasimli CPU Havuz Madencisi (TaktRxPoW)");
console.log(`  Adres  : ${ADDRESS}`);
console.log(`  Isci   : ${WORKER}`);
console.log(`  Havuz  : ${POOL_API}`);
console.log("==============================================================");

let acceptedShares = 0;
let hashes = 0;
let startedAt = Date.now();

while (true) {
  try {
    const job = await fetchJob();
    const powInput = Buffer.from(job.powInputHex, "hex");
    const shareTarget = difficultyToTarget(BigInt(job.shareDifficulty));
    let nonce = BigInt(job.nonceStart);
    const jobDeadline = Date.now() + 10_000;

    while (Date.now() < jobDeadline) {
      const h = evalTaktRxPow(powInput, nonce);
      hashes += 1;
      if (Buffer.compare(h, shareTarget) <= 0) {
        const res = await submitShare(job.jobId, nonce);
        if (res.ok && res.accepted) {
          acceptedShares += 1;
          const secs = Math.max(1, (Date.now() - startedAt) / 1000);
          const hs = (hashes / secs).toFixed(2);
          console.log(
            `[PAY KABUL #${acceptedShares}] Blok #${job.height} | Hiz: ${hs} H/s${res.blockFound ? " | *** BLOK BULUNDU! ***" : ""}`
          );
          if (res.blockFound) break;
        }
      }
      nonce += 1n;
    }
  } catch (e) {
    console.error("[UYARI]", e.message || e);
    await new Promise((r) => setTimeout(r, 3000));
  }
}
