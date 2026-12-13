import { DatabaseSync } from "node:sqlite";
import { bytesToHex, hexToBytes, verifyStep } from "@takt/hashchain";
import {
  BASE_TX_FEE_PULSE,
  TESTNET_CHAIN_ID,
  computeFeeSplit,
  createMlDsaWallet,
  deriveAddressFromPublicKey,
  deriveChannelId,
  encodeCloseChannelBinary,
  encodeOpenChannelBinary,
  encodeRefundChannelBinary,
  encodeTransferBinary,
  hashTxId,
  isValidTaktAddress,
  verifySignature,
} from "./crypto.js";
import type {
  ChannelRecord,
  CloseChannelParams,
  OpenChannelParams,
  RefundChannelParams,
  SettlementAdapter,
  TaktWallet,
  TransferParams,
} from "./types.js";

/**
 * Local SQLite-backed Post-Quantum L1 simulator (v1.3).
 * Enforces chainId domain separation, sequential per-account nonces,
 * ML-DSA-65 over canonical binary payloads with raw 32B address hashes,
 * deterministic channelId, fee burn accounting, and atomic change refunds.
 */
export class MockTaktL1Adapter implements SettlementAdapter {
  public readonly railId = "takt-l1" as const;
  public readonly chainId: bigint;
  private readonly db: DatabaseSync;
  public totalBurnedPulse = 0n;

  constructor(dbPath = ":memory:", chainId = TESTNET_CHAIN_ID) {
    this.chainId = chainId;
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS accounts (
        address TEXT PRIMARY KEY,
        balance TEXT NOT NULL,
        nonce TEXT NOT NULL DEFAULT '0'
      );
      CREATE TABLE IF NOT EXISTS channels (
        channel_id TEXT PRIMARY KEY,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        deposit TEXT NOT NULL,
        root_hash TEXT NOT NULL,
        max_steps INTEGER NOT NULL,
        unit_price TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL,
        settled_amount TEXT NOT NULL DEFAULT '0',
        steps_settled INTEGER NOT NULL DEFAULT 0
      );
    `);
  }

  closeDb(): void {
    this.db.close();
  }

  async createWallet(): Promise<TaktWallet> {
    return createMlDsaWallet();
  }

  creditTestBalance(address: string, amount: bigint): void {
    if (!isValidTaktAddress(address)) throw new Error("Invalid 32-byte Takt address");
    if (amount <= 0n) throw new Error("Credit amount must be positive");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const acc = this.getAccountSync(address);
      this.setAccountSync(address, acc.balance + amount, acc.nonce);
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  private getAccountSync(address: string): { balance: bigint; nonce: bigint } {
    const row = this.db.prepare("SELECT balance, nonce FROM accounts WHERE address = ?").get(address) as
      | { balance: string; nonce: string }
      | undefined;
    return row ? { balance: BigInt(row.balance), nonce: BigInt(row.nonce) } : { balance: 0n, nonce: 0n };
  }

  private setAccountSync(address: string, balance: bigint, nonce: bigint): void {
    this.db
      .prepare(
        "INSERT INTO accounts(address, balance, nonce) VALUES(?, ?, ?) ON CONFLICT(address) DO UPDATE SET balance = excluded.balance, nonce = excluded.nonce"
      )
      .run(address, balance.toString(), nonce.toString());
  }

  async getBalance(address: string): Promise<bigint> {
    return this.getAccountSync(address).balance;
  }

  async getNonce(address: string): Promise<bigint> {
    return this.getAccountSync(address).nonce;
  }

  async getChannel(channelId: string): Promise<ChannelRecord | null> {
    const row = this.db.prepare("SELECT * FROM channels WHERE channel_id = ?").get(channelId) as
      | {
          channel_id: string;
          sender: string;
          recipient: string;
          deposit: string;
          root_hash: string;
          max_steps: number;
          unit_price: string;
          expires_at: number;
          status: "OPEN" | "CLOSED" | "REFUNDED";
          settled_amount: string;
          steps_settled: number;
        }
      | undefined;
    if (!row) return null;
    return {
      channelId: row.channel_id,
      sender: row.sender,
      recipient: row.recipient,
      deposit: BigInt(row.deposit),
      rootHashHex: row.root_hash,
      maxSteps: row.max_steps,
      unitPrice: BigInt(row.unit_price),
      expiresAt: row.expires_at,
      status: row.status,
      settledAmount: BigInt(row.settled_amount),
      stepsSettled: row.steps_settled,
    };
  }

  async transfer(params: TransferParams): Promise<{ txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    if (cid !== this.chainId) throw new Error(`Wrong chainId: expected ${this.chainId}, got ${cid}`);
    if (!isValidTaktAddress(params.sender) || !isValidTaktAddress(params.recipient)) {
      throw new Error("Invalid 32-byte sender or recipient takt1 address");
    }
    if (params.amount <= 0n) throw new Error("Transfer amount must be positive");
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    if (fee < BASE_TX_FEE_PULSE) throw new Error("Fee below BASE_TX_FEE_PULSE");
    if (deriveAddressFromPublicKey(params.auth.publicKey) !== params.sender) {
      throw new Error("Public key does not match sender address");
    }

    const msg = encodeTransferBinary({
      chainId: cid,
      nonce: params.nonce,
      sender: params.sender,
      recipient: params.recipient,
      amount: params.amount,
      fee,
    });
    if (!verifySignature(msg, params.auth.signature, params.auth.publicKey)) {
      throw new Error("Invalid ML-DSA-65 signature for Transfer");
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const s = this.getAccountSync(params.sender);
      if (params.nonce !== s.nonce) {
        throw new Error(`Invalid nonce: expected ${s.nonce}, got ${params.nonce}`);
      }
      const totalCost = params.amount + fee;
      if (s.balance < totalCost) {
        throw new Error(`Insufficient balance: have ${s.balance}, need ${totalCost}`);
      }
      this.setAccountSync(params.sender, s.balance - totalCost, s.nonce + 1n);
      const r = this.getAccountSync(params.recipient);
      this.setAccountSync(params.recipient, r.balance + params.amount, r.nonce);
      this.totalBurnedPulse += computeFeeSplit(fee).burned;
      this.db.exec("COMMIT");
      return { txHash: hashTxId(msg) };
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  async openChannel(params: OpenChannelParams): Promise<{ channelId: string; txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    if (cid !== this.chainId) throw new Error(`Wrong chainId: expected ${this.chainId}, got ${cid}`);
    if (!isValidTaktAddress(params.sender) || !isValidTaktAddress(params.recipient)) {
      throw new Error("Invalid 32-byte sender or recipient takt1 address");
    }
    if (params.sender === params.recipient) throw new Error("Sender and recipient must differ");
    if (params.rootHash.length !== 32) throw new Error("rootHash must be 32 bytes");
    if (params.maxSteps < 1 || params.unitPrice <= 0n || params.deposit <= 0n) {
      throw new Error("Invalid channel economics");
    }
    if (params.deposit < BigInt(params.maxSteps) * params.unitPrice) {
      throw new Error("Deposit must cover maxSteps * unitPrice");
    }
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    if (fee < BASE_TX_FEE_PULSE) throw new Error("Fee below BASE_TX_FEE_PULSE");
    if (deriveAddressFromPublicKey(params.auth.publicKey) !== params.sender) {
      throw new Error("Public key does not match sender address");
    }

    const msg = encodeOpenChannelBinary({
      chainId: cid,
      nonce: params.nonce,
      sender: params.sender,
      recipient: params.recipient,
      deposit: params.deposit,
      rootHash: params.rootHash,
      maxSteps: params.maxSteps,
      unitPrice: params.unitPrice,
      expiresAt: params.expiresAt,
      fee,
    });
    if (!verifySignature(msg, params.auth.signature, params.auth.publicKey)) {
      throw new Error("Invalid ML-DSA-65 signature for OpenChannel");
    }

    const channelId = bytesToHex(
      deriveChannelId({
        chainId: cid,
        sender: params.sender,
        recipient: params.recipient,
        nonce: params.nonce,
        rootHash: params.rootHash,
      })
    );
    const rootHashHex = bytesToHex(params.rootHash);

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const s = this.getAccountSync(params.sender);
      if (params.nonce !== s.nonce) {
        throw new Error(`Invalid nonce: expected ${s.nonce}, got ${params.nonce}`);
      }
      const totalCost = params.deposit + fee;
      if (s.balance < totalCost) {
        throw new Error(`Insufficient balance: have ${s.balance}, need ${totalCost}`);
      }
      this.setAccountSync(params.sender, s.balance - totalCost, s.nonce + 1n);
      this.totalBurnedPulse += computeFeeSplit(fee).burned;
      this.db
        .prepare(
          `INSERT INTO channels(channel_id, sender, recipient, deposit, root_hash, max_steps, unit_price, expires_at, status)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'OPEN')`
        )
        .run(
          channelId,
          params.sender,
          params.recipient,
          params.deposit.toString(),
          rootHashHex,
          params.maxSteps,
          params.unitPrice.toString(),
          params.expiresAt
        );
      this.db.exec("COMMIT");
      return { channelId, txHash: hashTxId(msg) };
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  async closeChannel(params: CloseChannelParams): Promise<{ txHash: string; settledAmount: bigint }> {
    const cid = params.chainId ?? this.chainId;
    if (cid !== this.chainId) throw new Error(`Wrong chainId: expected ${this.chainId}, got ${cid}`);
    if (params.finalPreimage.length !== 32) throw new Error("finalPreimage must be 32 bytes");
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    if (fee < BASE_TX_FEE_PULSE) throw new Error("Fee below BASE_TX_FEE_PULSE");

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const ch = await this.getChannel(params.channelId);
      if (!ch) throw new Error("Channel not found");
      if (ch.status !== "OPEN") throw new Error(`Channel already ${ch.status}`);
      if (params.steps < 1 || params.steps > ch.maxSteps) {
        throw new Error(`Invalid steps: ${params.steps}`);
      }
      if (deriveAddressFromPublicKey(params.auth.publicKey) !== ch.recipient) {
        throw new Error("Only channel recipient may sign CloseChannel");
      }

      const r = this.getAccountSync(ch.recipient);
      if (params.nonce !== r.nonce) {
        throw new Error(`Invalid recipient nonce: expected ${r.nonce}, got ${params.nonce}`);
      }

      const msg = encodeCloseChannelBinary({
        chainId: cid,
        nonce: params.nonce,
        channelId: hexToBytes(params.channelId),
        finalPreimage: params.finalPreimage,
        steps: params.steps,
        fee,
      });
      if (!verifySignature(msg, params.auth.signature, params.auth.publicKey)) {
        throw new Error("Invalid ML-DSA-65 signature for CloseChannel");
      }

      const rootBytes = hexToBytes(ch.rootHashHex);
      if (!verifyStep(rootBytes, params.finalPreimage, params.steps)) {
        throw new Error("Hash-chain proof failed: keccak_256^steps(preimage) != rootHash");
      }

      const rawDue = BigInt(params.steps) * ch.unitPrice;
      const settledAmount = rawDue > ch.deposit ? ch.deposit : rawDue;
      const changeAmount = ch.deposit - settledAmount;
      if (r.balance + settledAmount < fee) {
        throw new Error("Insufficient recipient+settled balance to cover CloseChannel fee");
      }

      this.setAccountSync(ch.recipient, r.balance + settledAmount - fee, r.nonce + 1n);
      if (changeAmount > 0n) {
        const s = this.getAccountSync(ch.sender);
        this.setAccountSync(ch.sender, s.balance + changeAmount, s.nonce);
      }
      this.totalBurnedPulse += computeFeeSplit(fee).burned;

      this.db
        .prepare(
          "UPDATE channels SET status = 'CLOSED', settled_amount = ?, steps_settled = ? WHERE channel_id = ?"
        )
        .run(settledAmount.toString(), params.steps, params.channelId);

      this.db.exec("COMMIT");
      return { txHash: hashTxId(msg), settledAmount };
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  async refundExpiredChannel(params: RefundChannelParams): Promise<{ txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    if (cid !== this.chainId) throw new Error(`Wrong chainId: expected ${this.chainId}, got ${cid}`);
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    if (fee < BASE_TX_FEE_PULSE) throw new Error("Fee below BASE_TX_FEE_PULSE");

    const nowSec = Math.floor(Date.now() / 1000);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const ch = await this.getChannel(params.channelId);
      if (!ch) throw new Error("Channel not found");
      if (ch.status !== "OPEN") throw new Error(`Channel already ${ch.status}`);
      if (nowSec < ch.expiresAt) {
        throw new Error(`Channel not expired yet (expiresAt=${ch.expiresAt}, now=${nowSec})`);
      }
      if (deriveAddressFromPublicKey(params.auth.publicKey) !== ch.sender) {
        throw new Error("Only channel sender may refund expired channel");
      }

      const s = this.getAccountSync(ch.sender);
      if (params.nonce !== s.nonce) {
        throw new Error(`Invalid sender nonce: expected ${s.nonce}, got ${params.nonce}`);
      }

      const msg = encodeRefundChannelBinary({
        chainId: cid,
        nonce: params.nonce,
        channelId: hexToBytes(params.channelId),
        fee,
      });
      if (!verifySignature(msg, params.auth.signature, params.auth.publicKey)) {
        throw new Error("Invalid ML-DSA-65 signature for RefundChannel");
      }
      if (s.balance + ch.deposit < fee) {
        throw new Error("Insufficient balance to cover RefundChannel fee");
      }

      this.setAccountSync(ch.sender, s.balance + ch.deposit - fee, s.nonce + 1n);
      this.totalBurnedPulse += computeFeeSplit(fee).burned;
      this.db.prepare("UPDATE channels SET status = 'REFUNDED' WHERE channel_id = ?").run(params.channelId);
      this.db.exec("COMMIT");
      return { txHash: hashTxId(msg) };
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
}
