import type { IncomingMessage, ServerResponse } from "node:http";
import { constantTimeEqual, hexToBytes, verifyStep } from "@takt/hashchain";
import {
  CLOSE_SAFETY_WINDOW_SEC,
  type RailId,
  type SettlementAdapter,
} from "@takt/settlement-adapter";

export const TAKT402_PROTOCOL_VERSION = "v1";

export interface Takt402Config {
  recipient: string;
  unitPrice: bigint;
  minChannelDeposit: bigint;
  rails?: RailId[];
  maxStepDelta?: number; // CPU DoS cap per request (default: 5)
  closeSafetyWindowSec?: number; // Stop accepting chunks this many secs before expiry (default: 300)
  idempotencyTtlMs?: number; // Cached response lifetime for disconnect retries (default: 60_000)
}

export interface ChannelTrackState {
  channelId: string;
  sender: string;
  recipient: string;
  unitPrice: bigint;
  maxSteps: number;
  expiresAt: number;
  currentStep: number;
  currentHash: Uint8Array;
  latestPreimage: Uint8Array | null;
}

export interface VerifyPaymentResult {
  ok: boolean;
  statusCode: 200 | 402 | 403;
  reason?: string;
  channelId?: string;
  step?: number;
  earnedTotal?: bigint;
  idempotentReplay?: boolean;
}

interface CachedResponse {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  createdAt: number;
}

export function build402Headers(cfg: Takt402Config): Record<string, string> {
  return {
    "X-TAKT-Protocol": TAKT402_PROTOCOL_VERSION,
    "X-TAKT-Rails": (cfg.rails ?? ["takt-l1", "base-usdc"]).join(", "),
    "X-TAKT-Recipient": cfg.recipient,
    "X-TAKT-Unit-Price": cfg.unitPrice.toString(),
    "X-TAKT-Channel-Min-Deposit": cfg.minChannelDeposit.toString(),
    "X-TAKT-Max-Step-Delta": String(cfg.maxStepDelta ?? 5),
  };
}

/**
 * Microsecond keccak_256 hash-chain verifier with CPU DoS protection,
 * close-safety window enforcement, and idempotent retry cache.
 */
export class Takt402Verifier {
  private readonly adapter: SettlementAdapter;
  private readonly cfg: Takt402Config;
  private readonly channels = new Map<string, ChannelTrackState>();
  private readonly responseCache = new Map<string, CachedResponse>();

  constructor(adapter: SettlementAdapter, cfg: Takt402Config) {
    this.adapter = adapter;
    this.cfg = cfg;
  }

  getChannelState(channelId: string): ChannelTrackState | undefined {
    return this.channels.get(channelId);
  }

  getCachedResponse(channelId: string, step: number): CachedResponse | undefined {
    const key = `${channelId}:${step}`;
    const entry = this.responseCache.get(key);
    if (!entry) return undefined;
    const ttl = this.cfg.idempotencyTtlMs ?? 60_000;
    if (Date.now() - entry.createdAt > ttl) {
      this.responseCache.delete(key);
      return undefined;
    }
    return entry;
  }

  setCachedResponse(channelId: string, step: number, resp: Omit<CachedResponse, "createdAt">): void {
    const key = `${channelId}:${step}`;
    this.responseCache.set(key, { ...resp, createdAt: Date.now() });
    // Bounded eviction to prevent memory growth
    if (this.responseCache.size > 10_000) {
      const oldest = this.responseCache.keys().next().value;
      if (oldest) this.responseCache.delete(oldest);
    }
  }

  async verifyHeaders(headers: Record<string, string | string[] | undefined>): Promise<VerifyPaymentResult> {
    const pick = (k: string): string | undefined => {
      const v = headers[k.toLowerCase()] ?? headers[k];
      return Array.isArray(v) ? v[0] : v;
    };

    const channelId = pick("x-takt-channel-id");
    const stepRaw = pick("x-takt-step");
    const preimageHex = pick("x-takt-preimage");

    if (!channelId || !stepRaw || !preimageHex) {
      return { ok: false, statusCode: 402, reason: "Payment required: missing X-TAKT-* headers" };
    }

    const step = Number(stepRaw);
    if (!Number.isInteger(step) || step < 1) {
      return { ok: false, statusCode: 403, reason: "Invalid X-TAKT-Step" };
    }
    if (!/^[0-9a-fA-F]{64}$/.test(preimageHex)) {
      return { ok: false, statusCode: 403, reason: "Invalid X-TAKT-Preimage format" };
    }

    let state = this.channels.get(channelId);
    if (!state) {
      const ch = await this.adapter.getChannel(channelId);
      if (!ch || ch.status !== "OPEN") {
        return { ok: false, statusCode: 403, reason: "Channel not found or not OPEN" };
      }
      if (ch.recipient !== this.cfg.recipient) {
        return { ok: false, statusCode: 403, reason: "Channel recipient mismatch" };
      }
      if (ch.unitPrice < this.cfg.unitPrice) {
        return { ok: false, statusCode: 402, reason: "Channel unitPrice below required price" };
      }
      if (ch.deposit < this.cfg.minChannelDeposit) {
        return { ok: false, statusCode: 402, reason: "Channel deposit below minimum" };
      }
      state = {
        channelId,
        sender: ch.sender,
        recipient: ch.recipient,
        unitPrice: ch.unitPrice,
        maxSteps: ch.maxSteps,
        expiresAt: ch.expiresAt,
        currentStep: 0,
        currentHash: hexToBytes(ch.rootHashHex),
        latestPreimage: null,
      };
      this.channels.set(channelId, state);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const safetyWindow = this.cfg.closeSafetyWindowSec ?? CLOSE_SAFETY_WINDOW_SEC;
    if (nowSec >= state.expiresAt - safetyWindow) {
      return { ok: false, statusCode: 402, reason: "Channel within close safety window or expired" };
    }
    if (step > state.maxSteps) {
      return { ok: false, statusCode: 402, reason: `Channel exhausted at maxSteps=${state.maxSteps}` };
    }

    const preimage = hexToBytes(preimageHex);

    // Idempotent retry on network disconnect: exact same (channelId, currentStep, latestPreimage)
    if (step === state.currentStep) {
      if (state.latestPreimage && constantTimeEqual(preimage, state.latestPreimage)) {
        return {
          ok: true,
          statusCode: 200,
          channelId,
          step,
          earnedTotal: BigInt(step) * state.unitPrice,
          idempotentReplay: true,
        };
      }
      return { ok: false, statusCode: 403, reason: "Replay with mismatched preimage" };
    }

    if (step < state.currentStep) {
      return { ok: false, statusCode: 403, reason: `Stale step: got ${step}, current ${state.currentStep}` };
    }

    // Strict CPU DoS cap BEFORE running any keccak_256 loop
    const delta = step - state.currentStep;
    const maxDelta = this.cfg.maxStepDelta ?? 5;
    if (delta > maxDelta) {
      return {
        ok: false,
        statusCode: 403,
        reason: `Step jump too large (delta=${delta} > maxStepDelta=${maxDelta})`,
      };
    }

    if (!verifyStep(state.currentHash, preimage, delta)) {
      return { ok: false, statusCode: 403, reason: "Hash-chain preimage verification failed" };
    }

    state.currentStep = step;
    state.currentHash = preimage;
    state.latestPreimage = preimage;

    return {
      ok: true,
      statusCode: 200,
      channelId,
      step,
      earnedTotal: BigInt(step) * state.unitPrice,
      idempotentReplay: false,
    };
  }
}

/**
 * Node HTTP middleware wrapper protecting a handler with TAKT HTTP 402 and idempotency caching.
 */
export function withTakt402(
  verifier: Takt402Verifier,
  cfg: Takt402Config,
  handler: (req: IncomingMessage, res: ServerResponse, payment: VerifyPaymentResult) => Promise<void> | void
) {
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const result = await verifier.verifyHeaders(req.headers);
    if (!result.ok) {
      const hdrs = build402Headers(cfg);
      res.writeHead(result.statusCode, { "Content-Type": "application/json", ...hdrs });
      res.end(JSON.stringify({ error: result.reason, statusCode: result.statusCode }));
      return;
    }

    if (result.idempotentReplay && result.channelId && result.step) {
      const cached = verifier.getCachedResponse(result.channelId, result.step);
      if (cached) {
        res.writeHead(cached.statusCode, { ...cached.headers, "X-TAKT-Idempotent-Replay": "true" });
        res.end(cached.body);
        return;
      }
    }

    // Capture response for idempotency cache on disconnect retries
    const origWriteHead = res.writeHead.bind(res);
    const origEnd = res.end.bind(res);
    let capturedStatus = 200;
    let capturedHeaders: Record<string, string> = {};
    const chunks: Buffer[] = [];

    res.writeHead = ((statusCode: number, headers?: unknown) => {
      capturedStatus = statusCode;
      if (headers && typeof headers === "object" && !Array.isArray(headers)) {
        for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
          capturedHeaders[k] = String(v);
        }
      }
      return origWriteHead(statusCode, headers as never);
    }) as typeof res.writeHead;

    const origWrite = res.write.bind(res);
    res.write = ((chunk: unknown, ...args: unknown[]) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      return origWrite(chunk as never, ...(args as []));
    }) as typeof res.write;

    res.end = ((chunk?: unknown, ...args: unknown[]) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      if (result.channelId && result.step && capturedStatus === 200) {
        verifier.setCachedResponse(result.channelId, result.step, {
          statusCode: capturedStatus,
          headers: capturedHeaders,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      }
      return origEnd(chunk as never, ...(args as []));
    }) as typeof res.end;

    await handler(req, res, result);
  };
}
