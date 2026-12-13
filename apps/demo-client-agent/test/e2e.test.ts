import test from "node:test";
import assert from "node:assert/strict";
import { BASE_TX_FEE_PULSE, PULSE_PER_TAKT } from "@takt/settlement-adapter";
import { run50ChunkDemo } from "../src/index.js";

test("Phase 1 E2E: 50-chunk AI-to-AI streaming payment settles with 1 open + 1 close", async () => {
  const res = await run50ChunkDemo();
  assert.equal(res.chunksPaid, 50);
  assert.equal(res.settledPulse, 50n * 10_000_000n);
  assert.equal(res.balanceB, 500_000_000n - BASE_TX_FEE_PULSE);
  assert.equal(res.balanceA, 10n * PULSE_PER_TAKT - 500_000_000n - BASE_TX_FEE_PULSE);
  assert.ok(res.agentA.startsWith("takt1"));
  assert.ok(res.agentB.startsWith("takt1"));
});
