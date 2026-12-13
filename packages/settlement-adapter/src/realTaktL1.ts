import { bytesToHex, hexToBytes } from "@takt/hashchain";
import {
  BASE_TX_FEE_PULSE,
  TESTNET_CHAIN_ID,
  createMlDsaWallet,
  deriveChannelId,
  encodeCloseChannelBinary,
  encodeOpenChannelBinary,
  encodeRefundChannelBinary,
  encodeTransferBinary,
  hashTxId,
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

export interface RealTaktL1Config {
  rpcUrl?: string;
  chainId?: bigint;
}

export class RealTaktL1Adapter implements SettlementAdapter {
  public readonly railId = "takt-l1" as const;
  public readonly chainId: bigint;
  public readonly rpcUrl: string;

  constructor(config: RealTaktL1Config = {}) {
    const base = (config.rpcUrl ?? "http://127.0.0.1:19400").replace(/\/+$/, "");
    this.rpcUrl = base.endsWith("/rpc") ? base : `${base}/rpc`;
    this.chainId = config.chainId ?? TESTNET_CHAIN_ID;
  }

  async rpc<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const res = await fetch(this.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }),
    });
    if (!res.ok) {
      throw new Error(`Takt L1 RPC HTTP ${res.status}: ${await res.text()}`);
    }
    const data = (await res.json()) as { result?: T; error?: { message: string } };
    if (data.error) {
      throw new Error(`Takt L1 RPC error: ${data.error.message}`);
    }
    return data.result as T;
  }

  async createWallet(): Promise<TaktWallet> {
    return createMlDsaWallet();
  }

  async getChainInfo(): Promise<{
    height: number;
    tipHash: string;
    peerCount: number;
    totalMintedPulse: string;
    totalBurnedPulse: string;
    openChannelCount: number;
    closedChannelCount: number;
    mempoolCount: number;
    minerAddress: string;
  }> {
    return this.rpc("takt_chainInfo");
  }

  async faucet(address: string, amountPulse = 10_000_000_000_000n): Promise<{ txHash: string }> {
    return this.rpc("takt_faucet", {
      address,
      amountPulse: amountPulse.toString(),
    });
  }

  async getBalance(address: string): Promise<bigint> {
    const r = await this.rpc<{ balancePulse: string }>("takt_getBalance", { address });
    return BigInt(r.balancePulse);
  }

  async getNonce(address: string): Promise<bigint> {
    const r = await this.rpc<{ nextNonce: string }>("takt_getNonce", { address });
    return BigInt(r.nextNonce);
  }

  async getChannel(channelId: string): Promise<ChannelRecord | null> {
    const clean = channelId.replace(/^0x/, "");
    const r = await this.rpc<{
      channel_id: string;
      sender: string;
      recipient: string;
      deposit_pulse: string;
      root_hash_hex: string;
      max_steps: number;
      unit_price_pulse: string;
      expires_at: number;
      status: "OPEN" | "CLOSED" | "REFUNDED";
      settled_amount_pulse: string;
      steps_settled: number;
    } | null>("takt_getChannel", { channelId: clean });
    if (!r) return null;
    return {
      channelId: r.channel_id,
      sender: r.sender,
      recipient: r.recipient,
      deposit: BigInt(r.deposit_pulse),
      rootHashHex: r.root_hash_hex,
      maxSteps: r.max_steps,
      unitPrice: BigInt(r.unit_price_pulse),
      expiresAt: r.expires_at,
      status: r.status,
      settledAmount: BigInt(r.settled_amount_pulse),
      stepsSettled: r.steps_settled,
    };
  }

  async transfer(params: TransferParams): Promise<{ txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    const msg = encodeTransferBinary({
      chainId: cid,
      nonce: params.nonce,
      sender: params.sender,
      recipient: params.recipient,
      amount: params.amount,
      fee,
    });
    const res = await this.rpc<{ txHash: string }>("takt_submitTx", {
      chain_id: Number(cid),
      nonce: Number(params.nonce),
      payload: {
        type: "Transfer",
        sender: params.sender,
        recipient: params.recipient,
        amount_pulse: params.amount.toString(),
        fee_pulse: fee.toString(),
      },
      public_key_hex: bytesToHex(params.auth.publicKey),
      signature_hex: bytesToHex(params.auth.signature),
    });
    return { txHash: res.txHash || hashTxId(msg) };
  }

  async openChannel(params: OpenChannelParams): Promise<{ channelId: string; txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    const channelId = bytesToHex(
      deriveChannelId({
        chainId: cid,
        sender: params.sender,
        recipient: params.recipient,
        nonce: params.nonce,
        rootHash: params.rootHash,
      })
    );
    const res = await this.rpc<{ txHash: string }>("takt_submitTx", {
      chain_id: Number(cid),
      nonce: Number(params.nonce),
      payload: {
        type: "OpenChannel",
        sender: params.sender,
        recipient: params.recipient,
        deposit_pulse: params.deposit.toString(),
        root_hash_hex: bytesToHex(params.rootHash),
        max_steps: params.maxSteps,
        unit_price_pulse: params.unitPrice.toString(),
        expires_at: params.expiresAt,
        fee_pulse: fee.toString(),
      },
      public_key_hex: bytesToHex(params.auth.publicKey),
      signature_hex: bytesToHex(params.auth.signature),
    });
    void encodeOpenChannelBinary;
    return { channelId, txHash: res.txHash };
  }

  async closeChannel(params: CloseChannelParams): Promise<{ txHash: string; settledAmount: bigint }> {
    const cid = params.chainId ?? this.chainId;
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    const ch = await this.getChannel(params.channelId);
    const cleanId = params.channelId.replace(/^0x/, "");
    const res = await this.rpc<{ txHash: string }>("takt_submitTx", {
      chain_id: Number(cid),
      nonce: Number(params.nonce),
      payload: {
        type: "CloseChannel",
        channel_id_hex: cleanId,
        final_preimage_hex: bytesToHex(params.finalPreimage),
        steps: params.steps,
        fee_pulse: fee.toString(),
      },
      public_key_hex: bytesToHex(params.auth.publicKey),
      signature_hex: bytesToHex(params.auth.signature),
    });
    const rawDue = ch ? BigInt(params.steps) * ch.unitPrice : 0n;
    const settledAmount = ch ? (rawDue > ch.deposit ? ch.deposit : rawDue) : 0n;
    void encodeCloseChannelBinary;
    void hexToBytes;
    return { txHash: res.txHash, settledAmount };
  }

  async refundExpiredChannel(params: RefundChannelParams): Promise<{ txHash: string }> {
    const cid = params.chainId ?? this.chainId;
    const fee = params.fee ?? BASE_TX_FEE_PULSE;
    const cleanId = params.channelId.replace(/^0x/, "");
    const res = await this.rpc<{ txHash: string }>("takt_submitTx", {
      chain_id: Number(cid),
      nonce: Number(params.nonce),
      payload: {
        type: "RefundChannel",
        channel_id_hex: cleanId,
        fee_pulse: fee.toString(),
      },
      public_key_hex: bytesToHex(params.auth.publicKey),
      signature_hex: bytesToHex(params.auth.signature),
    });
    void encodeRefundChannelBinary;
    return { txHash: res.txHash };
  }
}
