import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { Takt402Verifier, withTakt402 } from "takt402";
import { bytesToHex } from "@takt/hashchain";
import { MockTaktL1Adapter, PULSE_PER_TAKT } from "@takt/settlement-adapter";
import { TaktMcpRuntime, createTaktMcpServer } from "../src/index.js";

test("takt-mcp runtime executes wallet -> open -> pay_and_fetch -> close cleanly", async () => {
  const adapter = new MockTaktL1Adapter(":memory:");
  const runtime = new TaktMcpRuntime(adapter);
  const server = createTaktMcpServer(runtime);
  assert.ok(server);

  const client = await runtime.createWallet(10n * PULSE_PER_TAKT);
  const provider = await runtime.createWallet();
  assert.ok(!("secretKey" in client), "secretKey must never be exposed");

  const unitPrice = 500_000_000n;
  const cfg = { recipient: provider.address, unitPrice, minChannelDeposit: 2_500_000_000n };
  const verifier = new Takt402Verifier(adapter, cfg);

  const srv = http.createServer(
    withTakt402(verifier, cfg, async (_req, res, payment) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ chunk: payment.step, data: `ai-token-${payment.step}` }));
    })
  );
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address() as { port: number };
  const url = `http://127.0.0.1:${addr.port}/stream`;

  try {
    const ch = await runtime.openChannel({
      senderAddress: client.address,
      recipientAddress: provider.address,
      maxSteps: 10,
      unitPricePulse: unitPrice,
    });

    for (let i = 1; i <= 5; i++) {
      const r = await runtime.payAndFetch({ url, channelId: ch.channelId });
      assert.equal(r.status, 200);
      assert.equal(r.stepUsed, i);
    }

    const st = verifier.getChannelState(ch.channelId);
    assert.ok(st && st.latestPreimage);
    const settled = await runtime.closeChannel({
      channelId: ch.channelId,
      recipientAddress: provider.address,
      finalPreimageHex: bytesToHex(st.latestPreimage),
      steps: st.currentStep,
    });
    assert.equal(settled.settledPulse, (5n * unitPrice).toString());

    const provBal = await runtime.getBalance(provider.address);
    assert.equal(provBal.pulse, (5n * unitPrice - 100_000_000n).toString());
  } finally {
    srv.close();
    adapter.closeDb();
  }
});
