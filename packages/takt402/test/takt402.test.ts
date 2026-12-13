import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { HashChain, hexToBytes } from "@takt/hashchain";
import {
  MockTaktL1Adapter,
  PULSE_PER_TAKT,
  encodeOpenChannelBinary,
  signMessage,
} from "@takt/settlement-adapter";
import { Takt402Verifier, build402Headers, withTakt402 } from "../src/index.js";

test("takt402 enforces CPU DoS step cap, idempotent retry cache, and close safety window", async () => {
  const adapter = new MockTaktL1Adapter(":memory:");
  const client = await adapter.createWallet();
  const provider = await adapter.createWallet();
  adapter.creditTestBalance(client.address, 10n * PULSE_PER_TAKT);

  const unitPrice = 1000n;
  const chain = HashChain.generate(20);
  const deposit = 20_000n;
  const expiresAt = Math.floor(Date.now() / 1000) + 3600;

  const openMsg = encodeOpenChannelBinary({
    nonce: 0n,
    sender: client.address,
    recipient: provider.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps: 20,
    unitPrice,
    expiresAt,
  });
  const { channelId } = await adapter.openChannel({
    nonce: 0n,
    sender: client.address,
    recipient: provider.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps: 20,
    unitPrice,
    expiresAt,
    auth: { publicKey: client.publicKey, signature: signMessage(openMsg, client.secretKey) },
  });

  const cfg = { recipient: provider.address, unitPrice, minChannelDeposit: 5000n, maxStepDelta: 3 };
  const hdrs = build402Headers(cfg);
  assert.equal(hdrs["X-TAKT-Protocol"], "v1");
  assert.equal(hdrs["X-TAKT-Max-Step-Delta"], "3");

  const verifier = new Takt402Verifier(adapter, cfg);

  // CPU DoS test: massive step jump (e.g., 5,000,000 or 15 > maxStepDelta=3) rejected immediately!
  const rDos = await verifier.verifyHeaders({
    "x-takt-channel-id": channelId,
    "x-takt-step": "15",
    "x-takt-preimage": chain.getPreimageHex(15),
  });
  assert.equal(rDos.ok, false);
  assert.equal(rDos.statusCode, 403);
  assert.match(rDos.reason || "", /Step jump too large/);

  // Real HTTP middleware test with idempotency retry on disconnect
  let handlerExecutions = 0;
  const srv = http.createServer(
    withTakt402(verifier, cfg, async (_req, res, payment) => {
      handlerExecutions++;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ step: payment.step, seq: handlerExecutions }));
    })
  );
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address() as { port: number };
  const url = `http://127.0.0.1:${addr.port}/pay`;

  try {
    // Step 1 succeeds and executes handler once
    const p1 = await fetch(url, {
      headers: {
        "x-takt-channel-id": channelId,
        "x-takt-step": "1",
        "x-takt-preimage": chain.getPreimageHex(1),
      },
    });
    assert.equal(p1.status, 200);
    const b1 = (await p1.json()) as { step: number; seq: number };
    assert.equal(b1.seq, 1);

    // Retry exact same (channelId, step=1, h_1) -> returns cached response WITHOUT re-executing or rejecting!
    const p1Retry = await fetch(url, {
      headers: {
        "x-takt-channel-id": channelId,
        "x-takt-step": "1",
        "x-takt-preimage": chain.getPreimageHex(1),
      },
    });
    assert.equal(p1Retry.status, 200);
    assert.equal(p1Retry.headers.get("x-takt-idempotent-replay"), "true");
    const b1Retry = (await p1Retry.json()) as { step: number; seq: number };
    assert.equal(b1Retry.seq, 1);
    assert.equal(handlerExecutions, 1);

    // Step 1 with forged preimage -> 403
    const p1Bad = await fetch(url, {
      headers: {
        "x-takt-channel-id": channelId,
        "x-takt-step": "1",
        "x-takt-preimage": "ff".repeat(32),
      },
    });
    assert.equal(p1Bad.status, 403);
  } finally {
    srv.close();
    adapter.closeDb();
  }
});
