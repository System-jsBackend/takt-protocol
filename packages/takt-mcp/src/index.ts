#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { HashChain, bytesToHex, hexToBytes } from "@takt/hashchain";
import {
  MockTaktL1Adapter,
  PULSE_PER_TAKT,
  encodeCloseChannelBinary,
  encodeOpenChannelBinary,
  signMessage,
  type SettlementAdapter,
  type TaktWallet,
} from "@takt/settlement-adapter";

interface LocalChannelSession {
  channelId: string;
  chain: HashChain;
  nextStep: number;
  recipient: string;
  unitPrice: bigint;
}

/**
 * Local non-custodial runtime backing the 5 Takt MCP tools.
 * Private keys stay strictly in local process memory and are never returned or logged.
 */
export class TaktMcpRuntime {
  public readonly adapter: SettlementAdapter;
  public readonly dailyLimitPulse: bigint;
  private readonly wallets = new Map<string, TaktWallet>();
  private readonly channels = new Map<string, LocalChannelSession>();
  private spentDayKey = new Date().toISOString().slice(0, 10);
  private spentTodayPulse = 0n;

  constructor(adapter?: SettlementAdapter, dailyLimitTakt?: number) {
    this.adapter = adapter ?? new MockTaktL1Adapter(process.env.TAKT_DB_PATH || ":memory:");
    const rawLimit = dailyLimitTakt ?? Number(process.env.TAKT_DAILY_LIMIT_TAKT ?? "5");
    const safeTakt = Number.isFinite(rawLimit) && rawLimit > 0 ? BigInt(Math.floor(rawLimit)) : 5n;
    this.dailyLimitPulse = safeTakt * PULSE_PER_TAKT;
  }

  async createWallet(faucetTestAmountPulse?: bigint): Promise<{ address: string; publicKeyHex: string }> {
    const w = await this.adapter.createWallet();
    this.wallets.set(w.address, w);
    if (faucetTestAmountPulse && faucetTestAmountPulse > 0n && this.adapter instanceof MockTaktL1Adapter) {
      this.adapter.creditTestBalance(w.address, faucetTestAmountPulse);
    }
    return {
      address: w.address,
      publicKeyHex: bytesToHex(w.publicKey),
    };
  }

  async getBalance(address: string): Promise<{ address: string; pulse: string; takt: string }> {
    const bal = await this.adapter.getBalance(address);
    const whole = bal / PULSE_PER_TAKT;
    const frac = (bal % PULSE_PER_TAKT).toString().padStart(12, "0");
    return {
      address,
      pulse: bal.toString(),
      takt: `${whole}.${frac}`,
    };
  }

  async openChannel(params: {
    senderAddress: string;
    recipientAddress: string;
    maxSteps: number;
    unitPricePulse: bigint;
    ttlSeconds?: number;
  }): Promise<{ channelId: string; txHash: string; rootHashHex: string; depositPulse: string }> {
    const wallet = this.wallets.get(params.senderAddress);
    if (!wallet) {
      throw new Error(`Wallet not found in local runtime: ${params.senderAddress}`);
    }
    const chain = HashChain.generate(params.maxSteps);
    const deposit = BigInt(params.maxSteps) * params.unitPricePulse;
    const expiresAt = Math.floor(Date.now() / 1000) + (params.ttlSeconds ?? 3600);

    const nonce = await this.adapter.getNonce(wallet.address);
    const msg = encodeOpenChannelBinary({
      chainId: this.adapter.chainId,
      nonce,
      sender: wallet.address,
      recipient: params.recipientAddress,
      deposit,
      rootHash: chain.rootHash,
      maxSteps: params.maxSteps,
      unitPrice: params.unitPricePulse,
      expiresAt,
    });
    const signature = signMessage(msg, wallet.secretKey);

    const { channelId, txHash } = await this.adapter.openChannel({
      chainId: this.adapter.chainId,
      nonce,
      sender: wallet.address,
      recipient: params.recipientAddress,
      deposit,
      rootHash: chain.rootHash,
      maxSteps: params.maxSteps,
      unitPrice: params.unitPricePulse,
      expiresAt,
      auth: { publicKey: wallet.publicKey, signature },
    });

    this.channels.set(channelId, {
      channelId,
      chain,
      nextStep: 1,
      recipient: params.recipientAddress,
      unitPrice: params.unitPricePulse,
    });

    return {
      channelId,
      txHash,
      rootHashHex: chain.getRootHex(),
      depositPulse: deposit.toString(),
    };
  }

  async payAndFetch(params: {
    url: string;
    channelId: string;
    method?: string;
    body?: string;
  }): Promise<{ status: number; stepUsed: number; body: string }> {
    const ch = this.channels.get(params.channelId);
    if (!ch) throw new Error(`No local hash-chain session for channel ${params.channelId}`);
    if (ch.nextStep > ch.chain.maxSteps) {
      throw new Error(`Channel ${params.channelId} exhausted (${ch.chain.maxSteps} steps used)`);
    }

    const today = new Date().toISOString().slice(0, 10);
    if (today !== this.spentDayKey) {
      this.spentDayKey = today;
      this.spentTodayPulse = 0n;
    }
    if (this.spentTodayPulse + ch.unitPrice > this.dailyLimitPulse) {
      const limitTakt = (this.dailyLimitPulse / PULSE_PER_TAKT).toString();
      throw new Error(`Daily TAKT spend limit reached (${limitTakt} TAKT/day). Set TAKT_DAILY_LIMIT_TAKT to adjust.`);
    }

    const step = ch.nextStep;
    const preimageHex = ch.chain.getPreimageHex(step);
    const resp = await fetch(params.url, {
      method: params.method ?? "GET",
      body: params.body,
      headers: {
        "X-TAKT-Channel-Id": params.channelId,
        "X-TAKT-Rail": this.adapter.railId,
        "X-TAKT-Step": String(step),
        "X-TAKT-Preimage": preimageHex,
      },
    });
    const text = await resp.text();
    if (resp.ok) {
      ch.nextStep = step + 1;
      this.spentTodayPulse += ch.unitPrice;
    }
    return { status: resp.status, stepUsed: step, body: text };
  }

  async closeChannel(params: {
    channelId: string;
    recipientAddress: string;
    finalPreimageHex: string;
    steps: number;
  }): Promise<{ txHash: string; settledPulse: string }> {
    const wallet = this.wallets.get(params.recipientAddress);
    if (!wallet) {
      throw new Error(`Recipient wallet not found in local runtime: ${params.recipientAddress}`);
    }
    const nonce = await this.adapter.getNonce(wallet.address);
    const msg = encodeCloseChannelBinary({
      chainId: this.adapter.chainId,
      nonce,
      channelId: hexToBytes(params.channelId),
      finalPreimage: hexToBytes(params.finalPreimageHex),
      steps: params.steps,
    });
    const signature = signMessage(msg, wallet.secretKey);
    const { txHash, settledAmount } = await this.adapter.closeChannel({
      chainId: this.adapter.chainId,
      nonce,
      channelId: params.channelId,
      finalPreimage: hexToBytes(params.finalPreimageHex),
      steps: params.steps,
      auth: { publicKey: wallet.publicKey, signature },
    });
    return { txHash, settledPulse: settledAmount.toString() };
  }
}

export function createTaktMcpServer(runtime: TaktMcpRuntime): McpServer {
  const server = new McpServer({
    name: "takt-mcp",
    version: "1.0.0",
  });

  server.tool(
    "takt_create_wallet",
    "Creates a post-quantum ML-DSA-65 Takt wallet (takt1...) locally without exposing the secret key.",
    {
      testFaucetPulse: z.string().optional().describe("Optional test credit in pulse for Phase 1 simulator"),
    },
    async ({ testFaucetPulse }) => {
      const res = await runtime.createWallet(testFaucetPulse ? BigInt(testFaucetPulse) : undefined);
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    }
  );

  server.tool(
    "takt_get_balance",
    "Returns balance in pulse and TAKT for a takt1... address.",
    { address: z.string() },
    async ({ address }) => {
      const res = await runtime.getBalance(address);
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    }
  );

  server.tool(
    "takt_open_channel",
    "Generates an N-step SHA3-256 hash chain and opens an ML-DSA-65 signed payment channel.",
    {
      senderAddress: z.string(),
      recipientAddress: z.string(),
      maxSteps: z.number().int().min(1).max(100000),
      unitPricePulse: z.string(),
      ttlSeconds: z.number().int().min(60).optional(),
    },
    async ({ senderAddress, recipientAddress, maxSteps, unitPricePulse, ttlSeconds }) => {
      const res = await runtime.openChannel({
        senderAddress,
        recipientAddress,
        maxSteps,
        unitPricePulse: BigInt(unitPricePulse),
        ttlSeconds,
      });
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    }
  );

  server.tool(
    "takt_pay_and_fetch",
    "Pays one hash-chain step via X-TAKT-* headers and fetches an HTTP 402 protected URL.",
    {
      url: z.string().url(),
      channelId: z.string(),
      method: z.string().optional(),
      body: z.string().optional(),
    },
    async ({ url, channelId, method, body }) => {
      const res = await runtime.payAndFetch({ url, channelId, method, body });
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    }
  );

  server.tool(
    "takt_close_channel",
    "Settles earned hash-chain steps on-chain using the recipient's ML-DSA-65 signature.",
    {
      channelId: z.string(),
      recipientAddress: z.string(),
      finalPreimageHex: z.string().length(64),
      steps: z.number().int().min(1),
    },
    async ({ channelId, recipientAddress, finalPreimageHex, steps }) => {
      const res = await runtime.closeChannel({
        channelId,
        recipientAddress,
        finalPreimageHex,
        steps,
      });
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    }
  );

  return server;
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/")}` || process.argv[1]?.endsWith("takt-mcp")) {
  const runtime = new TaktMcpRuntime();
  const server = createTaktMcpServer(runtime);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
