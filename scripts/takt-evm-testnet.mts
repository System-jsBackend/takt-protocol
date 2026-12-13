import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createVM, runTx } from "@ethereumjs/vm";
import { createLegacyTx, createTxFromRLP } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import {
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  keccak256,
  parseAbiParameters,
  toHex,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { HASHCHAIN_CHANNEL_ARTIFACT, WRAPPED_TAKT_ARTIFACT } from "@takt/contracts";

const CHAIN_ID = 71402;
const CHAIN_ID_HEX = "0x116ea";
const PORT = Number(process.env.TAKT_EVM_PORT ?? "19450");
const DATA_DIR = process.env.TAKT_EVM_DATA_DIR ?? "C:\\tools\\takt-evm-testnet";

fs.mkdirSync(DATA_DIR, { recursive: true });
const keyPath = path.join(DATA_DIR, "relayer.key");
if (!fs.existsSync(keyPath)) {
  fs.writeFileSync(keyPath, `0x${crypto.randomBytes(32).toString("hex")}`, "utf8");
}
const RELAYER_PK = fs.readFileSync(keyPath, "utf8").trim() as Hex;
const relayerAccount = privateKeyToAccount(RELAYER_PK);

const db = new DatabaseSync(path.join(DATA_DIR, "journal.sqlite"));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS faucet_claims (
    address TEXT PRIMARY KEY,
    claimed_at INTEGER NOT NULL
  );
`);

const wtArt = WRAPPED_TAKT_ARTIFACT();
const chArt = HASHCHAIN_CHANNEL_ARTIFACT();

interface StoredTx {
  hash: Hex;
  from: Hex;
  to: Hex | null;
  value: Hex;
  input: Hex;
  nonce: Hex;
  blockNumber: Hex;
  blockHash: Hex;
}

interface StoredReceipt {
  transactionHash: Hex;
  transactionIndex: Hex;
  blockHash: Hex;
  blockNumber: Hex;
  from: Hex;
  to: Hex | null;
  cumulativeGasUsed: Hex;
  gasUsed: Hex;
  contractAddress: Hex | null;
  logs: Array<{
    address: Hex;
    topics: Hex[];
    data: Hex;
    blockNumber: Hex;
    transactionHash: Hex;
    transactionIndex: Hex;
    blockHash: Hex;
    logIndex: Hex;
    removed: boolean;
  }>;
  logsBloom: Hex;
  status: Hex;
  effectiveGasPrice: Hex;
  type: Hex;
}

interface StoredBlock {
  number: Hex;
  hash: Hex;
  parentHash: Hex;
  timestamp: Hex;
  transactions: Hex[];
}

const ZERO_BLOOM = (`0x${"00".repeat(256)}`) as Hex;
const common = createCustomCommon({ chainId: CHAIN_ID }, Mainnet, { hardfork: Hardfork.Paris });

let vm!: Awaited<ReturnType<typeof createVM>>;
let blockNum = 0n;
const blocksByNum = new Map<string, StoredBlock>();
const blocksByHash = new Map<string, StoredBlock>();
const txsByHash = new Map<string, StoredTx>();
const receiptsByHash = new Map<string, StoredReceipt>();

let wTaktAddress!: Hex;
let channelAddress!: Hex;

function numToQty(n: bigint | number): Hex {
  return `0x${BigInt(n).toString(16)}` as Hex;
}

function makeBlockHash(num: bigint): Hex {
  return keccak256(toHex(`TAKT_EVM_BLOCK_${CHAIN_ID}_${num.toString()}`));
}

function recordBlock(txHashes: Hex[]): StoredBlock {
  const parentHash = blockNum === 0n ? (`0x${"00".repeat(32)}` as Hex) : blocksByNum.get(numToQty(blockNum))!.hash;
  blockNum += 1n;
  const numHex = numToQty(blockNum);
  const bHash = makeBlockHash(blockNum);
  const blk: StoredBlock = {
    number: numHex,
    hash: bHash,
    parentHash,
    timestamp: numToQty(Math.floor(Date.now() / 1000)),
    transactions: txHashes,
  };
  blocksByNum.set(numHex, blk);
  blocksByHash.set(bHash.toLowerCase(), blk);
  return blk;
}

async function ensureGasBalance(addrHex: Hex, minWei = 10n ** 18n) {
  const addr = new Address(hexToBytes(addrHex));
  const acc = (await vm.stateManager.getAccount(addr)) ?? new Account();
  if (acc.balance < minWei) {
    acc.balance = minWei;
    await vm.stateManager.putAccount(addr, acc);
  }
}

async function execSignedTx(tx: ReturnType<typeof createTxFromRLP>) {
  const senderAddr = tx.getSenderAddress();
  const fromHex = bytesToHex(senderAddr.bytes) as Hex;
  const toHex = tx.to ? (bytesToHex(tx.to.bytes) as Hex) : null;
  const txHash = bytesToHex(tx.hash()) as Hex;

  const res = await runTx(vm, {
    tx,
    skipHardForkValidation: true,
    block: {
      common: vm.common,
      header: {
        number: blockNum + 1n,
        timestamp: BigInt(Math.floor(Date.now() / 1000)),
        gasLimit: 30_000_000n,
        coinbase: senderAddr,
        difficulty: 1n,
        baseFeePerGas: 0n,
        getSenderAddress: () => senderAddr,
      } as never,
    } as never,
  });

  const blk = recordBlock([txHash]);
  const created = res.createdAddress ? (bytesToHex(res.createdAddress.bytes) as Hex) : null;
  const status: Hex = res.execResult.exceptionError ? "0x0" : "0x1";
  const logs = (res.execResult.logs ?? []).map((l, idx) => ({
    address: bytesToHex(l[0]) as Hex,
    topics: l[1].map((t) => bytesToHex(t) as Hex),
    data: bytesToHex(l[2]) as Hex,
    blockNumber: blk.number,
    transactionHash: txHash,
    transactionIndex: "0x0" as Hex,
    blockHash: blk.hash,
    logIndex: numToQty(idx),
    removed: false,
  }));

  txsByHash.set(txHash.toLowerCase(), {
    hash: txHash,
    from: fromHex,
    to: toHex,
    value: numToQty(tx.value),
    input: bytesToHex(tx.data) as Hex,
    nonce: numToQty(tx.nonce),
    blockNumber: blk.number,
    blockHash: blk.hash,
  });

  receiptsByHash.set(txHash.toLowerCase(), {
    transactionHash: txHash,
    transactionIndex: "0x0",
    blockHash: blk.hash,
    blockNumber: blk.number,
    from: fromHex,
    to: toHex,
    cumulativeGasUsed: numToQty(res.totalGasSpent),
    gasUsed: numToQty(res.totalGasSpent),
    contractAddress: created,
    logs,
    logsBloom: ZERO_BLOOM,
    status,
    effectiveGasPrice: "0x3b9aca00",
    type: numToQty(tx.type),
  });

  if (res.execResult.exceptionError) {
    throw new Error(`EVM execution reverted: ${res.execResult.exceptionError.error}`);
  }
  return { txHash, created };
}

async function relayerSend(data: Hex, to?: Hex) {
  const sender = new Address(hexToBytes(relayerAccount.address));
  const st = await vm.stateManager.getAccount(sender);
  const tx = createLegacyTx(
    {
      nonce: st?.nonce ?? 0n,
      gasPrice: 1_000_000_000n,
      gasLimit: 6_000_000n,
      to: to ? new Address(hexToBytes(to)) : undefined,
      value: 0n,
      data: hexToBytes(data),
    },
    { common: vm.common }
  ).sign(hexToBytes(RELAYER_PK));
  return execSignedTx(tx);
}

async function applyFaucetMint(userAddr: Hex, amountPulse: bigint, l1SeedTag: string) {
  await ensureGasBalance(userAddr, 2n * 10n ** 18n); // 2 tETH for smooth MetaMask transfers
  const l1TxHash = keccak256(toHex(l1SeedTag));
  const payloadHash = keccak256(
    encodeAbiParameters(
      parseAbiParameters("string, uint256, address, address, uint256, bytes32"),
      ["TAKT_BRIDGE_MINT_V1", BigInt(CHAIN_ID), wTaktAddress, userAddr, amountPulse, l1TxHash]
    )
  );
  const sig = await relayerAccount.signMessage({ message: { raw: hexToBytes(payloadHash) } });
  const mintData = encodeFunctionData({
    abi: wtArt.abi,
    functionName: "mintFromTaktL1",
    args: [userAddr, amountPulse, l1TxHash, [sig]],
  });
  return relayerSend(mintData, wTaktAddress);
}

async function bootVm() {
  vm = await createVM({ common });
  // Genesis block 0
  const gHash = makeBlockHash(0n);
  const gBlk: StoredBlock = {
    number: "0x0",
    hash: gHash,
    parentHash: `0x${"00".repeat(32)}` as Hex,
    timestamp: numToQty(1_765_584_000),
    transactions: [],
  };
  blocksByNum.set("0x0", gBlk);
  blocksByHash.set(gHash.toLowerCase(), gBlk);

  await ensureGasBalance(relayerAccount.address, 1000n * 10n ** 18n);

  const wtDep = await relayerSend(
    encodeDeployData({
      abi: wtArt.abi,
      bytecode: wtArt.bytecode,
      args: [[relayerAccount.address], 1n],
    })
  );
  wTaktAddress = wtDep.created!;

  const chDep = await relayerSend(
    encodeDeployData({
      abi: chArt.abi,
      bytecode: chArt.bytecode,
      args: [],
    })
  );
  channelAddress = chDep.created!;

  // Replay journal
  const rows = db.prepare("SELECT id, kind, payload FROM journal ORDER BY id ASC").all() as Array<{
    id: number;
    kind: string;
    payload: string;
  }>;
  for (const r of rows) {
    try {
      const p = JSON.parse(r.payload);
      if (r.kind === "faucet") {
        await applyFaucetMint(p.address, BigInt(p.amountPulse), p.tag);
      } else if (r.kind === "rawtx") {
        const tx = createTxFromRLP(hexToBytes(p.raw as Hex), { common });
        await execSignedTx(tx);
      }
    } catch (e) {
      console.warn("Replay skipped row", r.id, (e as Error).message);
    }
  }

  console.log(`Takt EVM Testnet ready on 127.0.0.1:${PORT} | chainId=${CHAIN_ID} (${CHAIN_ID_HEX})`);
  console.log(`  WrappedTakt (wTAKT)  : ${wTaktAddress}`);
  console.log(`  TaktHashchainChannel : ${channelAddress}`);
}

function formatRpcBlock(blk: StoredBlock | undefined, fullTxs = false) {
  if (!blk) return null;
  return {
    number: blk.number,
    hash: blk.hash,
    parentHash: blk.parentHash,
    nonce: "0x0000000000000000",
    sha3Uncles: "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
    logsBloom: ZERO_BLOOM,
    transactionsRoot: "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    stateRoot: "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    receiptsRoot: "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
    miner: relayerAccount.address,
    difficulty: "0x1",
    totalDifficulty: "0x1",
    extraData: "0x",
    size: "0x3e8",
    gasLimit: "0x1c9c380",
    gasUsed: "0x0",
    timestamp: blk.timestamp,
    baseFeePerGas: "0x0",
    transactions: fullTxs ? blk.transactions.map((h) => txsByHash.get(h.toLowerCase())).filter(Boolean) : blk.transactions,
    uncles: [],
  };
}

async function handleRpc(method: string, params: unknown[] = []): Promise<unknown> {
  switch (method) {
    case "eth_chainId":
      return CHAIN_ID_HEX;
    case "net_version":
      return String(CHAIN_ID);
    case "net_listening":
      return true;
    case "web3_clientVersion":
      return "TaktEVM/v1.3.0";
    case "eth_blockNumber":
      return numToQty(blockNum);
    case "eth_gasPrice":
    case "eth_maxPriorityFeePerGas":
      return "0x3b9aca00";
    case "eth_feeHistory":
      return {
        oldestBlock: numToQty(blockNum),
        baseFeePerGas: ["0x0", "0x0"],
        gasUsedRatio: [0.1],
        reward: [["0x3b9aca00"]],
      };
    case "eth_getBalance": {
      const addr = new Address(hexToBytes(String(params[0]) as Hex));
      const acc = await vm.stateManager.getAccount(addr);
      return numToQty(acc?.balance ?? 0n);
    }
    case "eth_getTransactionCount": {
      const addr = new Address(hexToBytes(String(params[0]) as Hex));
      const acc = await vm.stateManager.getAccount(addr);
      return numToQty(acc?.nonce ?? 0n);
    }
    case "eth_getCode": {
      const addr = new Address(hexToBytes(String(params[0]) as Hex));
      const code = await vm.stateManager.getCode(addr);
      return bytesToHex(code);
    }
    case "eth_call": {
      const c = (params[0] ?? {}) as { from?: Hex; to?: Hex; data?: Hex; input?: Hex; value?: Hex };
      const dataHex = (c.data ?? c.input ?? "0x") as Hex;
      const res = await vm.evm.runCall({
        caller: c.from ? new Address(hexToBytes(c.from)) : undefined,
        to: c.to ? new Address(hexToBytes(c.to)) : undefined,
        data: hexToBytes(dataHex),
        value: c.value ? BigInt(c.value) : 0n,
        gasLimit: 10_000_000n,
      });
      if (res.execResult.exceptionError) {
        throw new Error(`eth_call reverted: ${res.execResult.exceptionError.error}`);
      }
      return bytesToHex(res.execResult.returnValue);
    }
    case "eth_estimateGas":
      return "0x30d40"; // 200,000 gas
    case "eth_sendRawTransaction": {
      const raw = String(params[0]) as Hex;
      const tx = createTxFromRLP(hexToBytes(raw), { common });
      const { txHash } = await execSignedTx(tx);
      db.prepare("INSERT INTO journal(kind, payload) VALUES('rawtx', ?)").run(JSON.stringify({ raw }));
      return txHash;
    }
    case "eth_getTransactionByHash": {
      const h = String(params[0] ?? "").toLowerCase();
      return txsByHash.get(h) ?? null;
    }
    case "eth_getTransactionReceipt": {
      const h = String(params[0] ?? "").toLowerCase();
      return receiptsByHash.get(h) ?? null;
    }
    case "eth_getBlockByNumber": {
      const tag = String(params[0] ?? "latest");
      const full = Boolean(params[1]);
      const key = tag === "latest" || tag === "pending" ? numToQty(blockNum) : tag === "earliest" ? "0x0" : tag;
      return formatRpcBlock(blocksByNum.get(key) ?? blocksByNum.get(numToQty(blockNum)), full);
    }
    case "eth_getBlockByHash": {
      const h = String(params[0] ?? "").toLowerCase();
      const full = Boolean(params[1]);
      return formatRpcBlock(blocksByHash.get(h), full);
    }
    case "eth_getLogs": {
      const filter = (params[0] ?? {}) as {
        fromBlock?: string;
        toBlock?: string;
        address?: string | string[];
        topics?: Array<string | string[] | null>;
      };
      const parseBlkTag = (tag?: string): bigint => {
        if (!tag || tag === "latest" || tag === "pending") return blockNum;
        if (tag === "earliest") return 0n;
        return BigInt(tag);
      };
      const fromB = parseBlkTag(filter.fromBlock);
      const toB = parseBlkTag(filter.toBlock);
      const addrSet = filter.address
        ? new Set((Array.isArray(filter.address) ? filter.address : [filter.address]).map((a) => a.toLowerCase()))
        : null;
      const outLogs: StoredReceipt["logs"] = [];
      for (let b = fromB; b <= toB && b <= blockNum; b++) {
        const blk = blocksByNum.get(numToQty(b));
        if (!blk) continue;
        for (const txh of blk.transactions) {
          const rec = receiptsByHash.get(txh.toLowerCase());
          if (!rec) continue;
          for (const lg of rec.logs) {
            if (addrSet && !addrSet.has(lg.address.toLowerCase())) continue;
            let topicMatch = true;
            if (Array.isArray(filter.topics)) {
              for (let ti = 0; ti < filter.topics.length; ti++) {
                const want = filter.topics[ti];
                if (want === null || want === undefined) continue;
                const got = (lg.topics[ti] ?? "").toLowerCase();
                if (Array.isArray(want)) {
                  if (!want.some((w) => w.toLowerCase() === got)) {
                    topicMatch = false;
                    break;
                  }
                } else if (want.toLowerCase() !== got) {
                  topicMatch = false;
                  break;
                }
              }
            }
            if (topicMatch) outLogs.push(lg);
          }
        }
      }
      return outLogs;
    }
    case "takt_ensureGas": {
      const rawAddr = String(params[0] ?? "").trim();
      if (/^0x[0-9a-fA-F]{40}$/.test(rawAddr)) {
        await ensureGasBalance(rawAddr as Hex, 2n * 10n ** 18n);
      }
      return { ok: true };
    }
    case "takt_evmInfo":
      return {
        chainId: CHAIN_ID,
        chainIdHex: CHAIN_ID_HEX,
        chainName: "Takt EVM Testnet",
        wrappedTaktAddress: wTaktAddress,
        hashchainChannelAddress: channelAddress,
        decimals: 12,
        symbol: "wTAKT",
      };
    case "takt_faucetAndMint": {
      const rawAddr = String(params[0] ?? "").trim();
      if (!/^0x[0-9a-fA-F]{40}$/.test(rawAddr)) {
        throw new Error("Geçerli bir 0x... MetaMask adresi gerekli.");
      }
      const addr = rawAddr as Hex;
      const now = Math.floor(Date.now() / 1000);
      const row = db.prepare("SELECT claimed_at FROM faucet_claims WHERE address = ?").get(addr.toLowerCase()) as
        | { claimed_at: number }
        | undefined;
      if (row && now - row.claimed_at < 30) {
        return {
          alreadyMintedRecently: true,
          wrappedTaktAddress: wTaktAddress,
          amountTakt: "1000",
        };
      }
      const amountPulse = 1000n * 1_000_000_000_000n; // 1,000 wTAKT (12 decimals)
      const tag = `FAUCET_${addr.toLowerCase()}_${now}`;
      const { txHash } = await applyFaucetMint(addr, amountPulse, tag);
      db.prepare("INSERT INTO journal(kind, payload) VALUES('faucet', ?)").run(
        JSON.stringify({ address: addr, amountPulse: amountPulse.toString(), tag })
      );
      db.prepare(
        "INSERT INTO faucet_claims(address, claimed_at) VALUES(?, ?) ON CONFLICT(address) DO UPDATE SET claimed_at = excluded.claimed_at"
      ).run(addr.toLowerCase(), now);
      return {
        txHash,
        wrappedTaktAddress: wTaktAddress,
        amountTakt: "1000",
      };
    }
    default:
      throw new Error(`Unsupported EVM method: ${method}`);
  }
}

await bootVm();

let rpcQueue = Promise.resolve();

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    rpcQueue = rpcQueue.then(async () => {
      try {
        const parsed = body ? JSON.parse(body) : { jsonrpc: "2.0", id: 1, method: "takt_evmInfo", params: [] };
        const runOne = async (item: { id?: unknown; method: string; params?: unknown[] }) => {
          try {
            const result = await handleRpc(item.method, Array.isArray(item.params) ? item.params : []);
            return { jsonrpc: "2.0", id: item.id ?? null, result };
          } catch (err) {
            return {
              jsonrpc: "2.0",
              id: item.id ?? null,
              error: { code: -32000, message: (err as Error).message },
            };
          }
        };
        const out = Array.isArray(parsed) ? await Promise.all(parsed.map(runOne)) : await runOne(parsed);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(out));
      } catch (e) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: (e as Error).message } }));
      }
    });
  });
});

server.listen(PORT, "127.0.0.1");
