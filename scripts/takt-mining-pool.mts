import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  BASE_TX_FEE_PULSE,
  MAINNET_CHAIN_ID,
  RealTaktL1Adapter,
  browserWallet,
} from "../packages/settlement-adapter/src/index.js";

const PORT = Number(process.env.TAKT_POOL_PORT ?? "19470");
const TAKT_RPC_URL = process.env.TAKT_RPC_URL ?? "http://127.0.0.1:19400/rpc";
const DATA_DIR = process.env.TAKT_POOL_DATA_DIR ?? "C:\\tools\\takt-pool";
const POOL_FEE_BPS = 300n; // 3.00%
const MIN_PAYOUT_PULSE = 5_000_000_000_000n; // 5 TAKT
const SHARE_DIFFICULTY = BigInt(process.env.TAKT_SHARE_DIFFICULTY ?? "6");
const PPLNS_WINDOW = 200;

const MASK64 = (1n << 64n) - 1n;
const rotl64 = (x: bigint, r: number): bigint => {
  const s = BigInt(r & 63);
  return s === 0n ? x : (((x << s) | (x >> (64n - s))) & MASK64);
};
const rotr64 = (x: bigint, r: number): bigint => {
  const s = BigInt(r & 63);
  return s === 0n ? x : (((x >> s) | (x << (64n - s))) & MASK64);
};

function sha3_256(buf: Buffer): Buffer {
  return crypto.createHash("sha3-256").update(buf).digest();
}

function u64BE(n: number | bigint | string): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

function u64LE(n: number | bigint | string): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n) & MASK64);
  return b;
}

interface BlockHeader {
  height: number;
  chain_id: number;
  prev_hash: string;
  tx_root: string;
  state_root: string;
  timestamp: number;
  difficulty: number;
  nonce: number;
  miner_address: string;
  reward_pulse: string;
  burned_pulse: string;
}

interface BlockTemplate {
  header: BlockHeader;
  hash: string;
  pow_hash: string;
  txs: unknown[];
}

function powInputBytes(h: BlockHeader): Buffer {
  return Buffer.concat([
    u64BE(h.chain_id),
    u64BE(h.height),
    Buffer.from(h.prev_hash, "utf8"),
    Buffer.from(h.tx_root, "utf8"),
    u64BE(h.timestamp),
    u64BE(h.difficulty),
    Buffer.from(h.miner_address, "utf8"),
  ]);
}

function blockHashHex(h: BlockHeader, nonce: bigint): string {
  const buf = Buffer.concat([
    powInputBytes(h),
    Buffer.from(h.state_root, "utf8"),
    u64BE(nonce),
    Buffer.from(h.reward_pulse, "utf8"),
    Buffer.from(h.burned_pulse, "utf8"),
  ]);
  return sha3_256(buf).toString("hex");
}

function evalTaktRxPow(headerPowInput: Buffer, nonce: bigint): Buffer {
  const seedBuf = Buffer.concat([headerPowInput, u64LE(nonce)]);
  const init = sha3_256(seedBuf);
  const scratch = new BigUint64Array(32768);
  const state: [bigint, bigint, bigint, bigint] = [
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

function difficultyToTarget(diff: bigint): Buffer {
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

function hashMeetsDifficulty(powHash: Buffer, diff: bigint): boolean {
  const target = difficultyToTarget(diff);
  return Buffer.compare(powHash, target) <= 0;
}

function pulseToTakt(pulse: bigint): string {
  const s = (pulse < 0n ? 0n : pulse).toString().padStart(13, "0");
  const w = s.slice(0, -12);
  const f = s.slice(-12).replace(/0+$/, "");
  return f ? `${w}.${f}` : w;
}

async function runPoolServer() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const seedFile = path.join(DATA_DIR, "pool.seed");
  if (!fs.existsSync(seedFile)) {
    fs.writeFileSync(seedFile, crypto.randomBytes(32).toString("hex"), "utf8");
  }
  const poolSeedHex = fs.readFileSync(seedFile, "utf8").trim();
  const poolWallet = browserWallet.walletFromSeedHex(poolSeedHex);

  const l1 = new RealTaktL1Adapter({ rpcUrl: TAKT_RPC_URL, chainId: MAINNET_CHAIN_ID });
  const db = new DatabaseSync(path.join(DATA_DIR, "pool.sqlite"));
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS miners (
      address TEXT PRIMARY KEY,
      pending_pulse TEXT NOT NULL DEFAULT '0',
      paid_pulse TEXT NOT NULL DEFAULT '0',
      total_shares INTEGER NOT NULL DEFAULT 0,
      last_seen INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS shares (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      address TEXT NOT NULL,
      worker TEXT NOT NULL,
      difficulty INTEGER NOT NULL,
      job_id TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_shares_time ON shares(created_at);
    CREATE INDEX IF NOT EXISTS idx_shares_addr ON shares(address, created_at);
    CREATE TABLE IF NOT EXISTS pool_blocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      height INTEGER NOT NULL,
      block_hash TEXT NOT NULL,
      finder_address TEXT NOT NULL,
      reward_pulse TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS payouts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      address TEXT NOT NULL,
      amount_pulse TEXT NOT NULL,
      tx_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);

  interface ActiveJob {
    jobId: string;
    template: BlockTemplate;
    powInput: Buffer;
    powInputHex: string;
    createdAt: number;
    seenNonces: Set<string>;
  }

  const jobs = new Map<string, ActiveJob>();
  let currentJob: ActiveJob | null = null;
  let lastChainHeight = 0;
  let lastNetworkDiff = 30;
  // Blok üretimini 20 sn hedefe kilitle: düşük ağ zorluğunda her share blok olunca
  // zorluk her blokta 2x artıp zincir kilitleniyordu (14.12 olayı).
  const BLOCK_PACE_MS = 20_000;
  let lastAcceptedBlockAt = 0;

  async function refreshTemplate() {
    try {
      const tpl = await l1.rpc<BlockTemplate>("takt_getBlockTemplate", {
        minerAddress: poolWallet.address,
      });
      if (!tpl || !tpl.header) return;
      lastChainHeight = Math.max(0, tpl.header.height - 1);
      lastNetworkDiff = tpl.header.difficulty;

      if (
        !currentJob ||
        currentJob.template.header.height !== tpl.header.height ||
        currentJob.template.header.prev_hash !== tpl.header.prev_hash ||
        Date.now() - currentJob.createdAt > 12_000
      ) {
        const powInput = powInputBytes(tpl.header);
        const jobId = `${tpl.header.height}-${crypto.randomBytes(4).toString("hex")}`;
        const job: ActiveJob = {
          jobId,
          template: tpl,
          powInput,
          powInputHex: powInput.toString("hex"),
          createdAt: Date.now(),
          seenNonces: new Set<string>(),
        };
        jobs.set(jobId, job);
        currentJob = job;

        // Keep only the latest 12 jobs in memory
        if (jobs.size > 12) {
          const oldest = jobs.keys().next().value;
          if (oldest) jobs.delete(oldest);
        }
      }
    } catch (e) {
      console.error("[pool] template refresh err:", (e as Error).message);
    }
  }

  function creditPplns(rewardPulse: bigint) {
    const distributable = (rewardPulse * (10_000n - POOL_FEE_BPS)) / 10_000n;
    const recent = db
      .prepare("SELECT address, difficulty FROM shares ORDER BY id DESC LIMIT ?")
      .all(PPLNS_WINDOW) as Array<{ address: string; difficulty: number }>;
    if (recent.length === 0) return;

    const weights = new Map<string, bigint>();
    let totalWeight = 0n;
    for (const row of recent) {
      const w = BigInt(Math.max(1, row.difficulty));
      weights.set(row.address, (weights.get(row.address) ?? 0n) + w);
      totalWeight += w;
    }
    if (totalWeight <= 0n) return;

    for (const [addr, w] of weights.entries()) {
      const shareReward = (distributable * w) / totalWeight;
      if (shareReward <= 0n) continue;
      const existing = db
        .prepare("SELECT pending_pulse FROM miners WHERE address = ?")
        .get(addr) as { pending_pulse: string } | undefined;
      const nextPending = BigInt(existing?.pending_pulse ?? "0") + shareReward;
      db.prepare("UPDATE miners SET pending_pulse = ? WHERE address = ?").run(nextPending.toString(), addr);
    }
  }

  async function processPayouts() {
    try {
      let poolBal = await l1.getBalance(poolWallet.address);
      if (poolBal < MIN_PAYOUT_PULSE + BASE_TX_FEE_PULSE) return;

      const eligible = db
        .prepare("SELECT address, pending_pulse, paid_pulse FROM miners")
        .all() as Array<{ address: string; pending_pulse: string; paid_pulse: string }>;

      for (const m of eligible) {
        const pending = BigInt(m.pending_pulse);
        if (pending < MIN_PAYOUT_PULSE) continue;
        if (poolBal < pending + BASE_TX_FEE_PULSE) break;

        let nonce = await l1.getNonce(poolWallet.address);
        const submitWithNonce = async (txNonce: bigint) => {
          const signed = browserWallet.signTransfer({
            seedHex: poolWallet.seedHex,
            chainId: MAINNET_CHAIN_ID,
            nonce: txNonce,
            recipient: m.address,
            amountPulse: pending,
          });
          return l1.rpc<{ txHash: string }>("takt_submitTx", { tx: signed.signedTx });
        };
        let res: { txHash: string };
        try {
          res = await submitWithNonce(nonce);
        } catch (err) {
          const msg = (err as Error).message || "";
          const match = msg.match(/expected\s+(\d+)/i);
          if (!match) throw err;
          nonce = BigInt(match[1]);
          res = await submitWithNonce(nonce);
        }
        const now = Math.floor(Date.now() / 1000);
        const newPaid = BigInt(m.paid_pulse) + pending;
        db.prepare("UPDATE miners SET pending_pulse = '0', paid_pulse = ? WHERE address = ?").run(
          newPaid.toString(),
          m.address
        );
        db.prepare(
          "INSERT INTO payouts(address, amount_pulse, tx_hash, created_at) VALUES(?, ?, ?, ?)"
        ).run(m.address, pending.toString(), res.txHash, now);
        poolBal -= pending + BASE_TX_FEE_PULSE;
        console.log(`[pool] Paid ${pulseToTakt(pending)} TAKT -> ${m.address} (tx=${res.txHash})`);
      }
    } catch (e) {
      console.error("[pool] payout err:", (e as Error).message);
    }
  }

  const server = http.createServer(async (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Content-Type", "application/json; charset=utf-8");

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      const u = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);

      if (u.pathname === "/job") {
        if (!currentJob) await refreshTemplate();
        if (!currentJob) {
          res.writeHead(503);
          res.end(JSON.stringify({ ok: false, error: "Blok şablonu henüz hazır değil" }));
          return;
        }
        const nonceStart = BigInt("0x" + crypto.randomBytes(6).toString("hex"));
        res.writeHead(200);
        res.end(
          JSON.stringify({
            ok: true,
            jobId: currentJob.jobId,
            height: currentJob.template.header.height,
            chainId: currentJob.template.header.chain_id,
            networkDifficulty: currentJob.template.header.difficulty,
            shareDifficulty: Number(SHARE_DIFFICULTY),
            powInputHex: currentJob.powInputHex,
            nonceStart: nonceStart.toString(),
            poolAddress: poolWallet.address,
          })
        );
        return;
      }

      if (u.pathname === "/submit" && req.method === "POST") {
        let body = "";
        for await (const c of req) body += c;
        const parsed = JSON.parse(body || "{}") as {
          address?: string;
          worker?: string;
          jobId?: string;
          nonce?: string | number;
        };
        const address = String(parsed.address ?? "").trim().toLowerCase();
        const worker = String(parsed.worker ?? "worker-1").trim().slice(0, 32) || "worker-1";
        const jobId = String(parsed.jobId ?? "").trim();
        const nonceStr = String(parsed.nonce ?? "").trim();

        if (!browserWallet.isValidAddress(address)) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "Geçersiz takt1... madenci adresi" }));
          return;
        }
        if (!/^\d+$/.test(nonceStr)) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "Geçersiz nonce" }));
          return;
        }
        const job = jobs.get(jobId);
        if (!job) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "İş süresi doldu (stale job), yeni iş alın" }));
          return;
        }
        if (job.seenNonces.has(nonceStr)) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "Tekrarlanan pay (duplicate share)" }));
          return;
        }

        const nonce = BigInt(nonceStr);
        const powHash = evalTaktRxPow(job.powInput, nonce);
        if (!hashMeetsDifficulty(powHash, SHARE_DIFFICULTY)) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "Düşük zorluklu pay reddedildi" }));
          return;
        }

        job.seenNonces.add(nonceStr);
        const now = Math.floor(Date.now() / 1000);
        db.prepare(
          `INSERT INTO miners(address, pending_pulse, paid_pulse, total_shares, last_seen)
           VALUES(?, '0', '0', 1, ?)
           ON CONFLICT(address) DO UPDATE SET total_shares = total_shares + 1, last_seen = excluded.last_seen`
        ).run(address, now);
        db.prepare(
          "INSERT INTO shares(address, worker, difficulty, job_id, created_at) VALUES(?, ?, ?, ?, ?)"
        ).run(address, worker, Number(SHARE_DIFFICULTY), jobId, now);

        let blockFound = false;
        let blockHash = "";
        const blockEligible = hashMeetsDifficulty(powHash, BigInt(job.template.header.difficulty));
        const nowMs = Date.now();
        if (blockEligible && nowMs - lastAcceptedBlockAt < BLOCK_PACE_MS) {
          // Pay olarak sayilir; blok olarak gonderilmez (zorluk kacisini engeller).
          console.log(
            `[pool] pace: block skipped (${Math.round((nowMs - lastAcceptedBlockAt) / 1000)}s since last block)`
          );
        } else if (blockEligible) {
          const solved: BlockTemplate = {
            ...job.template,
            header: { ...job.template.header, nonce: Number(nonce) },
            pow_hash: powHash.toString("hex"),
            hash: blockHashHex(job.template.header, nonce),
          };
          try {
            const subRes = await l1.rpc<{ accepted: boolean }>("takt_submitBlock", solved as unknown as Record<string, unknown>);
            if (subRes && subRes.accepted) {
              blockFound = true;
              blockHash = solved.hash;
              lastAcceptedBlockAt = nowMs;
              db.prepare(
                "INSERT INTO pool_blocks(height, block_hash, finder_address, reward_pulse, created_at) VALUES(?, ?, ?, ?, ?)"
              ).run(solved.header.height, solved.hash, address, solved.header.reward_pulse, now);
              creditPplns(BigInt(solved.header.reward_pulse));
              console.log(`[pool] BLOCK FOUND #${solved.header.height} by ${address} (${solved.hash})`);
              await refreshTemplate();
            }
          } catch (e) {
            console.error("[pool] block submit rejected (stale):", (e as Error).message);
            // Reddedilen denemede de pace uygula ve sablonu tazele: aksi halde her paylasim
            // yeniden blok gonderir, dugum yanit veremeyince sablon bayat kalir -> RPC firtinasi.
            lastAcceptedBlockAt = nowMs;
            await refreshTemplate();
          }
        }

        res.writeHead(200);
        res.end(
          JSON.stringify({
            ok: true,
            accepted: true,
            shareDifficulty: Number(SHARE_DIFFICULTY),
            blockFound,
            blockHash: blockHash || null,
          })
        );
        return;
      }

      if (u.pathname === "/miner") {
        const addr = (u.searchParams.get("address") ?? "").trim().toLowerCase();
        if (!browserWallet.isValidAddress(addr)) {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: "Geçersiz takt1... adresi" }));
          return;
        }
        const m = db
          .prepare("SELECT address, pending_pulse, paid_pulse, total_shares, last_seen FROM miners WHERE address = ?")
          .get(addr) as
          | { address: string; pending_pulse: string; paid_pulse: string; total_shares: number; last_seen: number }
          | undefined;
        const since = Math.floor(Date.now() / 1000) - 600;
        const recentShares = db
          .prepare("SELECT COALESCE(SUM(difficulty), 0) AS w, COUNT(*) AS cnt FROM shares WHERE address = ? AND created_at >= ?")
          .get(addr, since) as { w: number; cnt: number };
        const workers = db
          .prepare("SELECT worker, COUNT(*) AS shares, MAX(created_at) AS lastSeen FROM shares WHERE address = ? AND created_at >= ? GROUP BY worker")
          .all(addr, since) as Array<{ worker: string; shares: number; lastSeen: number }>;
        const payouts = db
          .prepare("SELECT amount_pulse, tx_hash, created_at FROM payouts WHERE address = ? ORDER BY id DESC LIMIT 15")
          .all(addr) as Array<{ amount_pulse: string; tx_hash: string; created_at: number }>;

        res.writeHead(200);
        res.end(
          JSON.stringify({
            ok: true,
            address: addr,
            pendingTakt: pulseToTakt(BigInt(m?.pending_pulse ?? "0")),
            paidTakt: pulseToTakt(BigInt(m?.paid_pulse ?? "0")),
            totalShares: m?.total_shares ?? 0,
            sharesLast10m: recentShares.cnt,
            hashrateHs: Number((recentShares.w / 600).toFixed(2)),
            lastSeen: m?.last_seen ?? 0,
            workers,
            payouts: payouts.map((p) => ({
              amountTakt: pulseToTakt(BigInt(p.amount_pulse)),
              txHash: p.tx_hash,
              createdAt: p.created_at,
            })),
          })
        );
        return;
      }

      // Default: GET /stats (MiningPoolStats.stream compatible JSON)
      const since = Math.floor(Date.now() / 1000) - 600;
      const sum10m = db
        .prepare("SELECT COALESCE(SUM(difficulty), 0) AS w, COUNT(*) AS cnt, COUNT(DISTINCT address) AS miners, COUNT(DISTINCT address || ':' || worker) AS workers FROM shares WHERE created_at >= ?")
        .get(since) as { w: number; cnt: number; miners: number; workers: number };
      const blocksCount = (db.prepare("SELECT COUNT(*) AS c FROM pool_blocks").get() as { c: number }).c;
      const recentBlocks = db
        .prepare("SELECT height, block_hash, finder_address, reward_pulse, created_at FROM pool_blocks ORDER BY id DESC LIMIT 10")
        .all() as Array<{ height: number; block_hash: string; finder_address: string; reward_pulse: string; created_at: number }>;
      const topMiners = db
        .prepare("SELECT address, total_shares, pending_pulse, paid_pulse, last_seen FROM miners ORDER BY total_shares DESC LIMIT 15")
        .all() as Array<{ address: string; total_shares: number; pending_pulse: string; paid_pulse: string; last_seen: number }>;
      const totalPaidRows = db.prepare("SELECT paid_pulse FROM miners").all() as Array<{ paid_pulse: string }>;
      let totalPaidPulse = 0n;
      for (const r of totalPaidRows) totalPaidPulse += BigInt(r.paid_pulse);

      res.writeHead(200);
      res.end(
        JSON.stringify({
          ok: true,
          poolName: "Takt Official Community CPU Pool",
          url: "https://labs.aifast.com.tr/mining-pool.php",
          coin: "TAKT",
          algorithm: "TaktRxPoW",
          payoutScheme: "PPLNS",
          feePercent: Number(POOL_FEE_BPS) / 100,
          minPayoutTakt: Number(MIN_PAYOUT_PULSE) / 1e12,
          poolAddress: poolWallet.address,
          height: lastChainHeight,
          networkDifficulty: lastNetworkDiff,
          shareDifficulty: Number(SHARE_DIFFICULTY),
          poolHashrateHs: Number((sum10m.w / 600).toFixed(2)),
          sharesLast10m: sum10m.cnt,
          activeMiners: sum10m.miners,
          activeWorkers: sum10m.workers,
          blocksFound: blocksCount,
          totalPaidTakt: pulseToTakt(totalPaidPulse),
          recentBlocks: recentBlocks.map((b) => ({
            height: b.height,
            hash: b.block_hash,
            finder: b.finder_address,
            rewardTakt: pulseToTakt(BigInt(b.reward_pulse)),
            createdAt: b.created_at,
          })),
          topMiners: topMiners.map((m) => ({
            address: m.address,
            totalShares: m.total_shares,
            pendingTakt: pulseToTakt(BigInt(m.pending_pulse)),
            paidTakt: pulseToTakt(BigInt(m.paid_pulse)),
            lastSeen: m.last_seen,
          })),
        })
      );
    } catch (e) {
      res.writeHead(400);
      res.end(JSON.stringify({ ok: false, error: (e as Error).message }));
    }
  });

  server.listen(PORT, "127.0.0.1", () => {
    console.log(`Takt Shared CPU Mining Pool active on http://127.0.0.1:${PORT}`);
    console.log(`  Pool Address     : ${poolWallet.address}`);
    console.log(`  Share Difficulty : ${SHARE_DIFFICULTY}`);
  });

  await refreshTemplate();
  setInterval(refreshTemplate, 3000);
  setInterval(processPayouts, 60_000);
}

runPoolServer().catch((e) => {
  console.error(e);
  process.exit(1);
});
