import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeAbiParameters,
  encodeFunctionData,
  fallback,
  hexToBytes,
  http as viemHttp,
  keccak256,
  parseAbiItem,
  parseAbiParameters,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  BASE_TX_FEE_PULSE,
  MAINNET_CHAIN_ID,
  RealTaktL1Adapter,
  browserWallet,
} from "@takt/settlement-adapter";
import { WRAPPED_TAKT_ARTIFACT } from "@takt/contracts";

/**
 * Computes the canonical EIP-191 payload hash signed by bridge relayers for WrappedTakt.mintFromTaktL1:
 *   keccak256(abi.encode("TAKT_BRIDGE_MINT_V1", evmChainId, wTaktContract, recipientEvm, amountPulse, taktL1TxHash))
 */
export function buildBridgeMintPayloadHash(params: {
  evmChainId: bigint;
  wTaktAddress: Address;
  recipientEvm: Address;
  amountPulse: bigint;
  taktL1TxHash: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      parseAbiParameters("string, uint256, address, address, uint256, bytes32"),
      [
        "TAKT_BRIDGE_MINT_V1",
        params.evmChainId,
        params.wTaktAddress,
        params.recipientEvm,
        params.amountPulse,
        params.taktL1TxHash,
      ]
    )
  );
}

function pulseToTaktStr(pulse: bigint): string {
  const neg = pulse < 0n;
  const abs = neg ? -pulse : pulse;
  const s = abs.toString().padStart(13, "0");
  const whole = s.slice(0, -12);
  const frac = s.slice(-12).replace(/0+$/, "");
  const out = frac ? `${whole}.${frac}` : whole;
  return neg ? `-${out}` : out;
}

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function decodeBech32mToHash32Hex(addr: string): Hex | null {
  const lower = addr.trim().toLowerCase();
  if (!lower.startsWith("takt1") || lower !== addr.trim() && addr.trim().toUpperCase() !== addr.trim()) {
    // mixed case check
  }
  if (!browserWallet.isValidAddress(lower)) return null;
  const dataPart = lower.slice(5, -6); // strip "takt1" and 6-char checksum
  const values: number[] = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) return null;
    values.push(idx);
  }
  let acc = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (const v of values) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  if (bytes.length !== 32) return null;
  return (`0x${Buffer.from(bytes).toString("hex")}`) as Hex;
}

async function fetchJsonRpc<T>(url: string, method: string, params: unknown = []): Promise<T> {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = (await r.json()) as { result?: T; error?: { message?: string } };
  if (j.error) throw new Error(j.error.message ?? `RPC error calling ${method}`);
  return j.result as T;
}

async function runRelayerDaemon() {
  const bridgePort = Number(process.env.TAKT_BRIDGE_PORT ?? "19455");
  const dataDir = process.env.TAKT_BRIDGE_DATA_DIR ?? "C:\\tools\\takt-bridge";
  const taktRpc = process.env.TAKT_RPC_URL ?? "http://127.0.0.1:19400/rpc";
  const evmRpc = process.env.BASE_RPC_URL ?? "http://127.0.0.1:19450";

  fs.mkdirSync(dataDir, { recursive: true });

  const vaultSeedFile = path.join(dataDir, "vault.seed");
  if (!fs.existsSync(vaultSeedFile)) {
    fs.writeFileSync(vaultSeedFile, crypto.randomBytes(32).toString("hex"), "utf8");
  }
  const vaultSeedHex = (process.env.TAKT_VAULT_SEED_HEX ?? fs.readFileSync(vaultSeedFile, "utf8")).trim();

  const hmacFile = path.join(dataDir, "deposit_hmac.key");
  if (!fs.existsSync(hmacFile)) {
    fs.writeFileSync(hmacFile, crypto.randomBytes(32).toString("hex"), "utf8");
  }
  const depositHmacKey = Buffer.from(fs.readFileSync(hmacFile, "utf8").trim(), "hex");

  let evmChainId = Number(process.env.BASE_CHAIN_ID ?? "0");
  let wTaktAddress = process.env.WTAKT_ADDRESS as Address | undefined;
  let evmChainName = process.env.BASE_CHAIN_NAME ?? "Takt EVM Testnet";

  if (!evmChainId || !wTaktAddress) {
    const info = await fetchJsonRpc<{
      chainId: number;
      chainName: string;
      wrappedTaktAddress: Address;
    }>(evmRpc, "takt_evmInfo", []);
    evmChainId = info.chainId;
    evmChainName = info.chainName;
    wTaktAddress = info.wrappedTaktAddress;
  }

  let relayerEvmPk = process.env.RELAYER_EVM_PRIVATE_KEY as Hex | undefined;
  if (!relayerEvmPk && evmChainId === 71402) {
    const testnetKeyFile = "C:\\tools\\takt-evm-testnet\\relayer.key";
    if (fs.existsSync(testnetKeyFile)) {
      relayerEvmPk = fs.readFileSync(testnetKeyFile, "utf8").trim() as Hex;
    }
  }
  const relayerMode: "auto" | "cosign" =
    process.env.RELAYER_MODE === "cosign" || (!relayerEvmPk && evmChainId === 8453)
      ? "cosign"
      : "auto";
  if (relayerMode === "auto" && !relayerEvmPk) {
    throw new Error("Missing RELAYER_EVM_PRIVATE_KEY for auto relayer mode.");
  }

  const customChain = defineChain({
    id: evmChainId,
    name: evmChainName,
    nativeCurrency: { name: "ETH", symbol: evmChainId === 71402 ? "tETH" : "ETH", decimals: 18 },
    rpcUrls: { default: { http: [evmRpc] } },
  });

  const vault = browserWallet.walletFromSeedHex(vaultSeedHex);
  const l1 = new RealTaktL1Adapter({ rpcUrl: taktRpc, chainId: MAINNET_CHAIN_ID });
  const evmAccount = relayerEvmPk ? privateKeyToAccount(relayerEvmPk) : null;
  const relayerAddress: Address = evmAccount
    ? evmAccount.address
    : ((process.env.RELAYER_SIGNER_ADDRESS ?? "0xfB11e6DCdC84E73d4a32293d2585c51c45C6fF85") as Address);
  const transport = evmChainId === 8453
    ? fallback([
        viemHttp("https://base-rpc.publicnode.com", { timeout: 2500, retryCount: 1 }),
        viemHttp("https://1rpc.io/base", { timeout: 2500, retryCount: 1 }),
        viemHttp("https://base.llamarpc.com", { timeout: 2500, retryCount: 0 }),
        viemHttp(evmRpc, { timeout: 2500, retryCount: 0 }),
      ])
    : viemHttp(evmRpc, { timeout: 3000, retryCount: 1 });
  const pubClient = createPublicClient({ chain: customChain, transport });
  const walClient = evmAccount
    ? createWalletClient({ account: evmAccount, chain: customChain, transport })
    : null;
  const wtArt = WRAPPED_TAKT_ARTIFACT();

  const db = new DatabaseSync(path.join(dataDir, "bridge.sqlite"));
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS deposit_accounts (
      evm_address TEXT PRIMARY KEY,
      deposit_takt_address TEXT UNIQUE NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS bridge_transfers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      direction TEXT NOT NULL,
      evm_address TEXT NOT NULL,
      takt_address TEXT NOT NULL,
      amount_pulse TEXT NOT NULL,
      l1_tx_hash TEXT,
      evm_tx_hash TEXT,
      payload_hash TEXT,
      status TEXT NOT NULL,
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS meta (
      k TEXT PRIMARY KEY,
      v TEXT NOT NULL
    );
  `);
  try {
    db.exec("ALTER TABLE bridge_transfers ADD COLUMN payload_hash TEXT");
  } catch {
    // column already exists
  }

  function deriveDepositWallet(evmAddressLower: string) {
    const subSeedHex = crypto
      .createHmac("sha256", depositHmacKey)
      .update(`TAKT_DEPOSIT_SUBKEY_V1:${evmAddressLower}`)
      .digest("hex");
    return browserWallet.walletFromSeedHex(subSeedHex);
  }

  function getOrCreateDepositAccount(rawEvmAddr: string) {
    const clean = rawEvmAddr.trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(clean)) {
      throw new Error("Geçerli bir 0x... MetaMask adresi girin.");
    }
    const existing = db
      .prepare("SELECT evm_address, deposit_takt_address, created_at FROM deposit_accounts WHERE evm_address = ?")
      .get(clean) as { evm_address: string; deposit_takt_address: string; created_at: number } | undefined;
    if (existing) return existing;

    const w = deriveDepositWallet(clean);
    const now = Math.floor(Date.now() / 1000);
    db.prepare(
      "INSERT INTO deposit_accounts(evm_address, deposit_takt_address, created_at) VALUES(?, ?, ?)"
    ).run(clean, w.address, now);
    return { evm_address: clean, deposit_takt_address: w.address, created_at: now };
  }

  const MIN_SWEEP_PULSE = 10_000_000_000n; // 0.01 TAKT minimum bridge deposit
  const VIP_WTAKT_THRESHOLD_PULSE = 5_000_000_000_000n; // 5 wTAKT on Base unlocks 1% VIP bridge fee
  const STANDARD_FEE_BPS = 1000n; // 10% standard fee (L1 -> Base)
  const VIP_FEE_BPS = 100n; // 1% VIP fee (90% discount for >= 5 wTAKT holders)
  const feeWallet = deriveDepositWallet("0x000000000000000000000000000000000000f3e1");

  const feeTierCache = new Map<string, { wTaktBal: bigint; at: number }>();

  async function getBridgeFeeTier(evmAddr: string) {
    let wTaktBal = 0n;
    const key = evmAddr.toLowerCase();
    if (wTaktAddress && /^0x[0-9a-f]{40}$/.test(key)) {
      const cached = feeTierCache.get(key);
      if (cached && Date.now() - cached.at < 30_000) {
        wTaktBal = cached.wTaktBal;
      } else {
        wTaktBal = await Promise.race([
          pubClient
            .readContract({
              address: wTaktAddress,
              abi: wtArt.abi,
              functionName: "balanceOf",
              args: [key as Address],
            })
            .then((v) => v as bigint)
            .catch(() => cached?.wTaktBal ?? 0n),
          new Promise<bigint>((resolve) => setTimeout(() => resolve(cached?.wTaktBal ?? 0n), 1500)),
        ]);
        feeTierCache.set(key, { wTaktBal, at: Date.now() });
      }
    }
    const isVip = wTaktBal >= VIP_WTAKT_THRESHOLD_PULSE;
    const feeBps = isVip ? VIP_FEE_BPS : STANDARD_FEE_BPS;
    return { isVip, feeBps, wTaktBal };
  }
  const burnEvent = parseAbiItem(
    "event BurnedToTaktL1(address indexed from, uint256 amountPulse, bytes32 indexed taktRecipientHash32, string taktBech32)"
  );

  let isTickRunning = false;
  let lastEvmScanAt = 0;

  async function bridgeTick() {
    if (isTickRunning) return;
    isTickRunning = true;
    try {
      const now = Math.floor(Date.now() / 1000);

      // 1) Scan registered L1 deposit addresses for new TAKT balance to sweep into Reserve Vault
      const accounts = db
        .prepare("SELECT evm_address, deposit_takt_address FROM deposit_accounts")
        .all() as Array<{ evm_address: string; deposit_takt_address: string }>;

      for (const acc of accounts) {
        const inflight = db
          .prepare(
            "SELECT id FROM bridge_transfers WHERE evm_address = ? AND direction = 'L1_TO_EVM' AND status IN ('WAIT_L1_CONFIRM', 'WAIT_EVM_MINT') LIMIT 1"
          )
          .get(acc.evm_address);
        if (inflight) continue;

        const balPulse = await l1.getBalance(acc.deposit_takt_address);
        if (balPulse >= MIN_SWEEP_PULSE) {
          const depWallet = deriveDepositWallet(acc.evm_address);
          let nonce = await l1.getNonce(depWallet.address);
          const tier = await getBridgeFeeTier(acc.evm_address);
          const netAvailable = balPulse - BASE_TX_FEE_PULSE;
          const rawFeePulse = (netAvailable * tier.feeBps) / 10_000n;
          const hasSplitFee = rawFeePulse > BASE_TX_FEE_PULSE && netAvailable - rawFeePulse > 0n;
          const mintPulse = hasSplitFee ? netAvailable - rawFeePulse : netAvailable;
          const feeSendPulse = hasSplitFee ? rawFeePulse - BASE_TX_FEE_PULSE : 0n;

          const signed = browserWallet.signTransfer({
            seedHex: depWallet.seedHex,
            chainId: MAINNET_CHAIN_ID,
            nonce,
            recipient: vault.address,
            amountPulse: mintPulse,
          });
          const submitted = await l1.rpc<{ txHash: string }>("takt_submitTx", { tx: signed.signedTx });
          if (feeSendPulse > 0n) {
            nonce += 1n;
            const feeSigned = browserWallet.signTransfer({
              seedHex: depWallet.seedHex,
              chainId: MAINNET_CHAIN_ID,
              nonce,
              recipient: feeWallet.address,
              amountPulse: feeSendPulse,
            });
            await l1.rpc<{ txHash: string }>("takt_submitTx", { tx: feeSigned.signedTx }).catch(() => null);
          }
          const feeLabel = tier.isVip ? "%1 VIP" : "%10 Standart";
          db.prepare(
            `INSERT INTO bridge_transfers
             (direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, status, note, created_at, updated_at)
             VALUES ('L1_TO_EVM', ?, ?, ?, ?, NULL, 'WAIT_L1_CONFIRM', ?, ?, ?)`
          ).run(
            acc.evm_address,
            acc.deposit_takt_address,
            mintPulse.toString(),
            submitted.txHash,
            `L1 rezerv kasasına aktarım onayı bekleniyor (${feeLabel} köprü ücreti)`,
            now,
            now
          );
          console.log(`[bridge] Sweeping ${pulseToTaktStr(mintPulse)} TAKT (${feeLabel}) from ${acc.deposit_takt_address} -> Vault (tx=${submitted.txHash})`);
        }
      }

      // 2) Check WAIT_L1_CONFIRM transfers on Takt Mainnet
      const waitingL1 = db
        .prepare("SELECT id, l1_tx_hash, created_at FROM bridge_transfers WHERE status = 'WAIT_L1_CONFIRM'")
        .all() as Array<{ id: number; l1_tx_hash: string; created_at: number }>;

      for (const row of waitingL1) {
        const txInfo = await l1.rpc<{ found: boolean; confirmed?: boolean; blockHeight?: number }>("takt_getTx", {
          txHash: row.l1_tx_hash,
        });
        if (txInfo.found && txInfo.confirmed) {
          db.prepare("UPDATE bridge_transfers SET status = 'WAIT_EVM_MINT', note = ?, updated_at = ? WHERE id = ?").run(
            `L1 Blok #${txInfo.blockHeight ?? "?"} onaylandı, wTAKT basılıyor`,
            now,
            row.id
          );
        } else if (!txInfo.found && now - row.created_at > 180) {
          db.prepare("UPDATE bridge_transfers SET status = 'DROPPED_RETRY', note = 'L1 mempool zaman aşımı, yeniden denenecek', updated_at = ? WHERE id = ?").run(
            now,
            row.id
          );
        }
      }

      // 3) Execute EVM mintFromTaktL1 for WAIT_EVM_MINT rows
      const waitingMint = db
        .prepare("SELECT id, evm_address, amount_pulse, l1_tx_hash FROM bridge_transfers WHERE status = 'WAIT_EVM_MINT'")
        .all() as Array<{ id: number; evm_address: string; amount_pulse: string; l1_tx_hash: string }>;

      for (const row of waitingMint) {
        const recipientEvm = row.evm_address as Address;
        const amountPulse = BigInt(row.amount_pulse);
        const l1HashHex = (`0x${row.l1_tx_hash.replace(/^0x/, "")}`) as Hex;

        if (evmChainId === 71402) {
          await fetchJsonRpc(evmRpc, "takt_ensureGas", [recipientEvm]).catch(() => null);
        }

        const payloadHash = buildBridgeMintPayloadHash({
          evmChainId: BigInt(evmChainId),
          wTaktAddress: wTaktAddress!,
          recipientEvm,
          amountPulse,
          taktL1TxHash: l1HashHex,
        });

        if (!walClient || !evmAccount) {
          db.prepare(
            "UPDATE bridge_transfers SET status = 'READY_FOR_METAMASK_MINT', payload_hash = ?, note = 'L1 yatırımı onaylandı — Relayer MetaMask imzası bekleniyor', updated_at = ? WHERE id = ?"
          ).run(payloadHash, now, row.id);
          continue;
        }

        const sig = await evmAccount.signMessage({ message: { raw: hexToBytes(payloadHash) } });
        const data = encodeFunctionData({
          abi: wtArt.abi,
          functionName: "mintFromTaktL1",
          args: [recipientEvm, amountPulse, l1HashHex, [sig]],
        });

        const evmTxHash = await walClient.sendTransaction({
          to: wTaktAddress!,
          data,
          gas: 300_000n,
          gasPrice: 1_000_000_000n,
        });
        await pubClient.waitForTransactionReceipt({ hash: evmTxHash });

        db.prepare(
          "UPDATE bridge_transfers SET status = 'COMPLETED', payload_hash = ?, evm_tx_hash = ?, note = '1:1 wTAKT MetaMask cüzdanına basıldı', updated_at = ? WHERE id = ?"
        ).run(payloadHash, evmTxHash, now, row.id);
        console.log(`[bridge] Minted ${pulseToTaktStr(amountPulse)} wTAKT -> ${recipientEvm} (evmTx=${evmTxHash})`);
      }

      // 4) Scan EVM BurnedToTaktL1 events -> release native TAKT on Takt L1 Mainnet
      const evmScanInterval = evmChainId === 8453 ? 20_000 : 4_000;
      if (Date.now() - lastEvmScanAt < evmScanInterval) {
        return;
      }
      lastEvmScanAt = Date.now();
      const metaRow = db.prepare("SELECT v FROM meta WHERE k = 'last_evm_block'").get() as { v: string } | undefined;
      const latestBlock = await pubClient.getBlockNumber();
      let lastBlock: bigint;
      if (!metaRow) {
        lastBlock = evmChainId === 8453
          ? (latestBlock > 500n ? latestBlock - 500n : 0n)
          : 0n;
        db.prepare("INSERT INTO meta(k, v) VALUES('last_evm_block', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(
          lastBlock.toString()
        );
      } else {
        lastBlock = BigInt(metaRow.v);
        if (latestBlock < lastBlock || (evmChainId === 8453 && latestBlock - lastBlock > 10_000n)) {
          lastBlock = evmChainId === 8453 && latestBlock > 500n ? latestBlock - 500n : 0n;
          db.prepare("INSERT INTO meta(k, v) VALUES('last_evm_block', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(
            lastBlock.toString()
          );
        }
      }

      while (latestBlock > lastBlock) {
        const chunkEnd = lastBlock + 1000n < latestBlock ? lastBlock + 1000n : latestBlock;
        const logs = await pubClient.getLogs({
          address: wTaktAddress!,
          event: burnEvent,
          fromBlock: lastBlock + 1n,
          toBlock: chunkEnd,
        });

        for (const log of logs) {
          const evmRef = `${log.transactionHash}`;
          const already = db
            .prepare("SELECT id FROM bridge_transfers WHERE direction = 'EVM_TO_L1' AND evm_tx_hash = ? LIMIT 1")
            .get(evmRef);
          if (already) continue;

          const fromEvm = String(log.args.from ?? "").toLowerCase();
          const amountPulse = BigInt(log.args.amountPulse ?? 0n);
          const taktDest = String(log.args.taktBech32 ?? "").trim().toLowerCase();

          if (amountPulse <= BASE_TX_FEE_PULSE || !browserWallet.isValidAddress(taktDest)) {
            db.prepare(
              `INSERT INTO bridge_transfers
               (direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, status, note, created_at, updated_at)
               VALUES ('EVM_TO_L1', ?, ?, ?, NULL, ?, 'REJECTED', 'Geçersiz hedef takt1... adresi veya çok düşük miktar', ?, ?)`
            ).run(fromEvm, taktDest || "invalid", amountPulse.toString(), evmRef, now, now);
            continue;
          }

          const vaultBalance = await l1.getBalance(vault.address);
          if (vaultBalance < amountPulse) {
            db.prepare(
              `INSERT INTO bridge_transfers
               (direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, status, note, created_at, updated_at)
               VALUES ('EVM_TO_L1', ?, ?, ?, NULL, ?, 'UNBACKED_FAUCET', 'L1 Rezerv Kasası bakiyesi yetersiz (Karşılıksız yakım)', ?, ?)`
            ).run(fromEvm, taktDest, amountPulse.toString(), evmRef, now, now);
            continue;
          }

          const nonce = await l1.getNonce(vault.address);
          const netRelease = amountPulse - BASE_TX_FEE_PULSE;
          const signed = browserWallet.signTransfer({
            seedHex: vault.seedHex,
            chainId: MAINNET_CHAIN_ID,
            nonce,
            recipient: taktDest,
            amountPulse: netRelease,
          });
          const res = await l1.rpc<{ txHash: string }>("takt_submitTx", { tx: signed.signedTx });
          db.prepare(
            `INSERT INTO bridge_transfers
             (direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, status, note, created_at, updated_at)
             VALUES ('EVM_TO_L1', ?, ?, ?, ?, ?, 'COMPLETED', 'Gerçek L1 TAKT serbest bırakıldı', ?, ?)`
          ).run(fromEvm, taktDest, netRelease.toString(), res.txHash, evmRef, now, now);
          console.log(`[bridge] Released ${pulseToTaktStr(netRelease)} L1 TAKT -> ${taktDest} (l1Tx=${res.txHash})`);
        }

        lastBlock = chunkEnd;
        db.prepare("INSERT INTO meta(k, v) VALUES('last_evm_block', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(
          lastBlock.toString()
        );
      }
    } catch (e) {
      console.error("[bridge] tick error:", (e as Error).message);
    } finally {
      isTickRunning = false;
    }
  }

  let cachedSupplyPulse = 0n;
  let cachedSupplyAt = 0;

  async function getEvmTotalSupplyPulse(): Promise<bigint> {
    const nowMs = Date.now();
    if (nowMs - cachedSupplyAt < 15_000 && cachedSupplyPulse > 0n) {
      return cachedSupplyPulse;
    }
    try {
      const sup = await Promise.race([
        pubClient.readContract({
          address: wTaktAddress!,
          abi: wtArt.abi,
          functionName: "totalSupply",
        }).then((v) => BigInt(v as bigint)),
        new Promise<bigint>((resolve) => setTimeout(() => resolve(cachedSupplyPulse), 1500)),
      ]);
      if (sup > 0n) cachedSupplyPulse = sup;
      cachedSupplyAt = nowMs;
      return cachedSupplyPulse;
    } catch {
      cachedSupplyAt = nowMs;
      return cachedSupplyPulse;
    }
  }

  // Start HTTP control/status API on 127.0.0.1:19455
  const server = http.createServer(async (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      const u = new URL(req.url ?? "/", `http://127.0.0.1:${bridgePort}`);

      if (u.pathname === "/decode-takt") {
        const addr = (u.searchParams.get("address") ?? "").trim().toLowerCase();
        const hash32 = decodeBech32mToHash32Hex(addr);
        if (!hash32) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "Geçersiz 32-bayt takt1... Bech32m adresi." }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, address: addr, hash32 }));
        return;
      }

      if (u.pathname === "/deposit-address" && req.method === "POST") {
        let body = "";
        for await (const chunk of req) body += chunk;
        const parsed = JSON.parse(body || "{}") as { evmAddress?: string };
        const acc = getOrCreateDepositAccount(String(parsed.evmAddress ?? ""));
        const [pendingPulse, tier] = await Promise.all([
          l1.getBalance(acc.deposit_takt_address).catch(() => 0n),
          getBridgeFeeTier(acc.evm_address),
        ]);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            evmAddress: acc.evm_address,
            depositTaktAddress: acc.deposit_takt_address,
            depositPendingTakt: pulseToTaktStr(pendingPulse),
            vaultAddress: vault.address,
            wTaktAddress,
            evmChainId,
            minDepositTakt: "0.01",
            feeTier: {
              isVip: tier.isVip,
              feePct: tier.isVip ? 1 : 10,
              standardFeePct: 10,
              vipFeePct: 1,
              vipMinWTakt: "5",
              wTaktBalance: pulseToTaktStr(tier.wTaktBal),
            },
          })
        );
        return;
      }

      if (u.pathname === "/confirm-mint" && req.method === "POST") {
        let body = "";
        for await (const chunk of req) body += chunk;
        const parsed = JSON.parse(body || "{}") as { transferId?: number | string; evmTxHash?: string };
        const transferId = Number(parsed.transferId ?? 0);
        const evmTxHash = String(parsed.evmTxHash ?? "").trim() as Hex;
        if (!Number.isInteger(transferId) || transferId <= 0 || !/^0x[0-9a-fA-F]{64}$/.test(evmTxHash)) {
          throw new Error("Geçersiz transferId veya evmTxHash");
        }
        const row = db
          .prepare("SELECT id, status FROM bridge_transfers WHERE id = ?")
          .get(transferId) as { id: number; status: string } | undefined;
        if (!row || row.status !== "READY_FOR_METAMASK_MINT") {
          throw new Error("Onay bekleyen mint kaydı bulunamadı.");
        }
        const receipt = await pubClient.getTransactionReceipt({ hash: evmTxHash });
        if (
          receipt.status !== "success" ||
          (receipt.to && receipt.to.toLowerCase() !== wTaktAddress!.toLowerCase())
        ) {
          throw new Error("EVM işlem makbuzu doğrulanamadı veya wTAKT kontratıyla eşleşmiyor.");
        }
        const now = Math.floor(Date.now() / 1000);
        db.prepare(
          "UPDATE bridge_transfers SET status = 'COMPLETED', evm_tx_hash = ?, note = '1:1 wTAKT Base Mainnet üzerinde basıldı (Co-Sign)', updated_at = ? WHERE id = ?"
        ).run(evmTxHash, now, transferId);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, transferId, evmTxHash, status: "COMPLETED" }));
        return;
      }

      // Default: GET /status
      const evmParam = (u.searchParams.get("evm") ?? "").trim().toLowerCase();
      let personal: { evmAddress: string; depositTaktAddress: string; depositPendingTakt: string; feeTier?: any } | null = null;
      if (/^0x[0-9a-f]{40}$/.test(evmParam)) {
        const acc = getOrCreateDepositAccount(evmParam);
        const [depBal, tier] = await Promise.all([
          l1.getBalance(acc.deposit_takt_address).catch(() => 0n),
          getBridgeFeeTier(acc.evm_address),
        ]);
        personal = {
          evmAddress: acc.evm_address,
          depositTaktAddress: acc.deposit_takt_address,
          depositPendingTakt: pulseToTaktStr(depBal),
          feeTier: {
            isVip: tier.isVip,
            feePct: tier.isVip ? 1 : 10,
            standardFeePct: 10,
            vipFeePct: 1,
            vipMinWTakt: "5",
            wTaktBalance: pulseToTaktStr(tier.wTaktBal),
          },
        };
      }

      const [vaultPulse, evmTotalSupplyPulse] = await Promise.all([
        l1.getBalance(vault.address).catch(() => 0n),
        getEvmTotalSupplyPulse(),
      ]);
      const backingRatioPct = evmTotalSupplyPulse > 0n
        ? (Number((vaultPulse * 10000n) / evmTotalSupplyPulse) / 100).toFixed(2)
        : "100.00";

      const pendingCosignRows = db
        .prepare(
          "SELECT id, evm_address, amount_pulse, l1_tx_hash, payload_hash, created_at FROM bridge_transfers WHERE status = 'READY_FOR_METAMASK_MINT' ORDER BY id ASC LIMIT 25"
        )
        .all() as Array<{
        id: number;
        evm_address: string;
        amount_pulse: string;
        l1_tx_hash: string;
        payload_hash: string;
        created_at: number;
      }>;

      const transfers = (
        evmParam && /^0x[0-9a-f]{40}$/.test(evmParam)
          ? db
              .prepare(
                "SELECT id, direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, payload_hash, status, note, created_at FROM bridge_transfers WHERE evm_address = ? ORDER BY id DESC LIMIT 20"
              )
              .all(evmParam)
          : db
              .prepare(
                "SELECT id, direction, evm_address, takt_address, amount_pulse, l1_tx_hash, evm_tx_hash, payload_hash, status, note, created_at FROM bridge_transfers ORDER BY id DESC LIMIT 20"
              )
              .all()
      ) as Array<{
        id: number;
        direction: string;
        evm_address: string;
        takt_address: string;
        amount_pulse: string;
        l1_tx_hash: string | null;
        evm_tx_hash: string | null;
        payload_hash: string | null;
        status: string;
        note: string;
        created_at: number;
      }>;

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          vaultAddress: vault.address,
          vaultReservePulse: vaultPulse.toString(),
          vaultReserveTakt: pulseToTaktStr(vaultPulse),
          evmTotalSupplyPulse: evmTotalSupplyPulse.toString(),
          evmTotalSupplyTakt: pulseToTaktStr(evmTotalSupplyPulse),
          backingRatioPct,
          wTaktAddress,
          evmChainId,
          evmChainName,
          relayerSigner: relayerAddress,
          relayerMode,
          minDepositTakt: "0.01",
          l1FeeTakt: "0.0001",
          personal,
          pendingCosignMints: pendingCosignRows.map((r) => ({
            id: r.id,
            recipientEvm: r.evm_address,
            amountPulse: r.amount_pulse,
            amountTakt: pulseToTaktStr(BigInt(r.amount_pulse)),
            l1TxHash: `0x${String(r.l1_tx_hash).replace(/^0x/, "")}`,
            payloadHash: r.payload_hash,
            createdAt: r.created_at,
          })),
          transfers: transfers.map((t) => ({
            ...t,
            amountTakt: pulseToTaktStr(BigInt(t.amount_pulse)),
          })),
        })
      );
    } catch (err) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: (err as Error).message }));
    }
  });

  server.listen(bridgePort, "127.0.0.1", () => {
    console.log(`Takt Bidirectional Bridge Relayer active on 127.0.0.1:${bridgePort}`);
    console.log(`  Takt L1 Reserve Vault : ${vault.address}`);
    console.log(`  EVM wTAKT Contract    : ${wTaktAddress} (chainId=${evmChainId})`);
    console.log(`  Relayer Signer        : ${relayerAddress} (mode=${relayerMode})`);
  });

  await bridgeTick();
  setInterval(bridgeTick, 5000);
}

if (process.argv[1] && process.argv[1].endsWith("bridge-relayer.mts")) {
  runRelayerDaemon().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
