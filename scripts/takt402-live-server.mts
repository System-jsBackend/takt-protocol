import http from "node:http";
import { HashChain, verifyStep } from "../packages/hashchain/src/index.js";
import {
  MAINNET_CHAIN_ID,
  RealTaktL1Adapter,
} from "../packages/settlement-adapter/src/index.js";
import { Takt402Verifier, build402Headers } from "../packages/takt402/src/index.js";

const PORT = Number(process.env.TAKT_402_PORT ?? "19460");
const TAKT_RPC_URL = process.env.TAKT_RPC_URL ?? "http://127.0.0.1:19400/rpc";
const DEFAULT_RECIPIENT =
  process.env.TAKT_402_RECIPIENT ??
  "takt164syekptktl9adp3q87dx47y284szsgz3hhdrn2wn5t6ck334zqqrxjxrs";

const adapter = new RealTaktL1Adapter({
  rpcUrl: TAKT_RPC_URL,
  chainId: MAINNET_CHAIN_ID,
});

const cfg = {
  recipient: DEFAULT_RECIPIENT,
  unitPrice: 10_000_000n, // 0.00001 TAKT per telemetry call
  minChannelDeposit: 100_000_000n, // 0.0001 TAKT min deposit
  rails: ["takt-l1" as const, "base-usdc" as const],
  maxStepDelta: 5,
  closeSafetyWindowSec: 300,
};

const verifier = new Takt402Verifier(adapter, cfg);

const server = http.createServer(async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, X-TAKT-Channel-Id, X-TAKT-Step, X-TAKT-Preimage"
  );
  res.setHeader(
    "Access-Control-Expose-Headers",
    "X-TAKT-Protocol, X-TAKT-Rails, X-TAKT-Recipient, X-TAKT-Unit-Price, X-TAKT-Channel-Min-Deposit, X-TAKT-Max-Step-Delta, X-TAKT-Step, X-TAKT-Total-Paid"
  );

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  const u = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);

  if (u.pathname === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        ok: true,
        service: "takt402-live-server",
        recipient: cfg.recipient,
        unitPricePulse: cfg.unitPrice.toString(),
        chainId: Number(MAINNET_CHAIN_ID),
      })
    );
    return;
  }

  if (u.pathname === "/demo/benchmark" && req.method === "POST") {
    const steps = 100;
    const t0 = performance.now();
    const hc = HashChain.generate(steps);
    const tGenEnd = performance.now();

    let expected = hc.rootHash;
    let verifiedCount = 0;
    const tVerStart = performance.now();
    for (let s = 1; s <= steps; s++) {
      const pre = hc.getPreimage(s);
      if (verifyStep(expected, pre, 1)) {
        verifiedCount += 1;
        expected = pre;
      }
    }
    const tVerEnd = performance.now();

    const genMs = Number((tGenEnd - t0).toFixed(3));
    const verifyTotalMs = Number((tVerEnd - tVerStart).toFixed(4));
    const avgPerStepMs = Number((verifyTotalMs / steps).toFixed(5));

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        ok: true,
        algorithm: "keccak_256",
        stepsGenerated: steps,
        verifiedCount,
        generateMs: genMs,
        verifyTotalMs,
        avgPerStepMs,
        under1MsPerStep: avgPerStepMs < 1,
        rootHash: hc.getRootHex(),
        step1Preimage: hc.getPreimageHex(1),
        step50Preimage: hc.getPreimageHex(50),
        step100Preimage: hc.getPreimageHex(100),
      })
    );
    return;
  }

  if (u.pathname === "/ai/telemetry") {
    const channelId = req.headers["x-takt-channel-id"];
    const stepRaw = req.headers["x-takt-step"];
    if (channelId && stepRaw) {
      const cached = verifier.getCachedResponse(String(channelId), Number(stepRaw));
      if (cached) {
        res.writeHead(cached.statusCode, { ...cached.headers, "X-TAKT-Idempotent-Replay": "true" });
        res.end(cached.body);
        return;
      }
    }

    const t0 = performance.now();
    const vr = await verifier.verifyHeaders(req.headers);
    const verifyMs = Number((performance.now() - t0).toFixed(3));

    if (!vr.ok) {
      const headers = build402Headers(cfg);
      res.writeHead(vr.statusCode, {
        ...headers,
        "Content-Type": "application/json",
      });
      res.end(
        JSON.stringify({
          ok: false,
          status: vr.statusCode,
          error: vr.reason,
          invoice: headers,
          howToPay: {
            protocol: "TAKT-402",
            unitPriceTakt: "0.00001",
            unitPricePulse: cfg.unitPrice.toString(),
            recipient: cfg.recipient,
            chainId: Number(MAINNET_CHAIN_ID),
          },
        })
      );
      return;
    }

    const chainInfo = await adapter.getChainInfo().catch(() => null);
    const outHeaders = {
      "Content-Type": "application/json",
      "X-TAKT-Step": String(vr.step),
      "X-TAKT-Total-Paid": String(vr.earnedTotal ?? 0n),
    };
    const body = JSON.stringify({
      ok: true,
      paid: true,
      channelId: vr.channelId,
      step: vr.step,
      earnedTotalPulse: String(vr.earnedTotal ?? 0n),
      verifyMs,
      telemetry: {
        chainId: Number(MAINNET_CHAIN_ID),
        height: chainInfo?.height ?? null,
        tipHash: chainInfo?.tipHash ?? null,
        burnedPulse: chainInfo?.totalBurnedPulse ?? null,
        closedChannels: chainInfo?.closedChannelCount ?? null,
        ts: new Date().toISOString(),
      },
    });
    if (vr.channelId && vr.step !== undefined) {
      verifier.setCachedResponse(vr.channelId, vr.step, {
        statusCode: 200,
        headers: outHeaders,
        body,
      });
    }
    res.writeHead(200, outHeaders);
    res.end(body);
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ok: false, error: "Not found" }));
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Takt HTTP 402 Live Server listening on http://127.0.0.1:${PORT}`);
  console.log(`  Recipient: ${cfg.recipient}`);
  console.log(`  UnitPrice: ${cfg.unitPrice} pulse (0.00001 TAKT)`);
});
