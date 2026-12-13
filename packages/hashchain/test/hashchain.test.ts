import test from "node:test";
import assert from "node:assert/strict";
import { HashChain, hashNTimes, verifyStep, bytesToHex } from "../src/index.ts";

test("generates and verifies 1,000-step hash chain under 1ms per verification", () => {
  const N = 1000;
  const chain = HashChain.generate(N);
  assert.equal(chain.rootHash.length, 32);

  let prev = chain.rootHash;
  const t0 = performance.now();
  for (let step = 1; step <= N; step++) {
    const pre = chain.getPreimage(step);
    assert.equal(verifyStep(prev, pre, 1), true);
    prev = pre;
  }
  const elapsedMs = performance.now() - t0;
  const avgMs = elapsedMs / N;
  assert.ok(avgMs < 1, `Expected avg verify < 1ms, got ${avgMs.toFixed(4)}ms`);

  // Total chain verification from final preimage h_N back to h_0
  const rootFromEnd = hashNTimes(chain.getPreimage(N), N);
  assert.equal(bytesToHex(rootFromEnd), chain.getRootHex());
});

test("rejects replay or invalid preimages", () => {
  const chain = HashChain.generate(20);
  const h1 = chain.getPreimage(1);
  const h2 = chain.getPreimage(2);

  assert.equal(verifyStep(chain.rootHash, h1, 1), true);
  // Replay h1 when h1 is already current state -> fails
  assert.equal(verifyStep(h1, h1, 1), false);
  // Wrong preimage -> fails
  const bad = new Uint8Array(32);
  assert.equal(verifyStep(h1, bad, 1), false);
  // Advancing from h1 to h2 succeeds
  assert.equal(verifyStep(h1, h2, 1), true);
});
