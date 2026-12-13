import { pathToFileURL } from "node:url";
import { HashChain } from "@takt/hashchain";
import {
  MockTaktL1Adapter,
  PULSE_PER_TAKT,
  encodeOpenChannelBinary,
  signMessage,
} from "@takt/settlement-adapter";
import { startProviderAgent } from "@takt/demo-provider-agent";

export async function run50ChunkDemo() {
  const adapter = new MockTaktL1Adapter(":memory:");
  const agentA = await adapter.createWallet(); // Buyer AI
  const agentB = await adapter.createWallet(); // Seller AI

  const startBalance = 10n * PULSE_PER_TAKT;
  adapter.creditTestBalance(agentA.address, startBalance);

  const unitPrice = 10_000_000n; // 0.00001 TAKT per chunk
  const totalChunks = 50;
  const deposit = BigInt(totalChunks) * unitPrice;

  const provider = await startProviderAgent(adapter, agentB, unitPrice, deposit);

  try {
    // 1. Probe endpoint without payment -> expects HTTP 402 invoice
    const probe = await fetch(provider.url);
    if (probe.status !== 402) {
      throw new Error(`Expected 402 invoice, got ${probe.status}`);
    }
    const invoiceRecipient = probe.headers.get("x-takt-recipient");
    const invoicePrice = BigInt(probe.headers.get("x-takt-unit-price") || "0");
    if (invoiceRecipient !== agentB.address || invoicePrice !== unitPrice) {
      throw new Error("Invoice headers mismatch");
    }

    // 2. Generate 50-step SHA3-256 hash chain & open 1 ML-DSA-65 channel
    const chain = HashChain.generate(totalChunks);
    const expiresAt = Math.floor(Date.now() / 1000) + 3600;
    const nonce = await adapter.getNonce(agentA.address);
    const openMsg = encodeOpenChannelBinary({
      chainId: adapter.chainId,
      nonce,
      sender: agentA.address,
      recipient: agentB.address,
      deposit,
      rootHash: chain.rootHash,
      maxSteps: totalChunks,
      unitPrice,
      expiresAt,
    });
    const { channelId } = await adapter.openChannel({
      chainId: adapter.chainId,
      nonce,
      sender: agentA.address,
      recipient: agentB.address,
      deposit,
      rootHash: chain.rootHash,
      maxSteps: totalChunks,
      unitPrice,
      expiresAt,
      auth: { publicKey: agentA.publicKey, signature: signMessage(openMsg, agentA.secretKey) },
    });

    // 3. Stream 50 paid AI chunks using ONLY 32-byte SHA3 preimages (0 L1 txs!)
    const t0 = performance.now();
    for (let step = 1; step <= totalChunks; step++) {
      const resp = await fetch(provider.url, {
        headers: {
          "X-TAKT-Channel-Id": channelId,
          "X-TAKT-Rail": "takt-l1",
          "X-TAKT-Step": String(step),
          "X-TAKT-Preimage": chain.getPreimageHex(step),
        },
      });
      if (resp.status !== 200) {
        throw new Error(`Chunk ${step} failed with HTTP ${resp.status}`);
      }
      const json = (await resp.json()) as { chunkIndex: number };
      if (json.chunkIndex !== step) throw new Error("Chunk mismatch");
    }
    const streamMs = performance.now() - t0;

    // 4. Close channel once on L1 using recipient's ML-DSA-65 signature
    const { settledAmount } = await provider.settleChannel(channelId);
    const balA = await adapter.getBalance(agentA.address);
    const balB = await adapter.getBalance(agentB.address);

    return {
      agentA: agentA.address,
      agentB: agentB.address,
      channelId,
      chunksPaid: totalChunks,
      streamMs: Number(streamMs.toFixed(2)),
      settledPulse: settledAmount,
      balanceA: balA,
      balanceB: balB,
    };
  } finally {
    await provider.close();
    adapter.closeDb();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run50ChunkDemo()
    .then((r) => {
      console.log("=== TAKT FAZ 1 CANLI 50-PARCA AI-TO-AI DEMO ===");
      console.log(`Ajan A (Alici)  : ${r.agentA}`);
      console.log(`Ajan B (Satici) : ${r.agentB}`);
      console.log(`Kanal ID        : ${r.channelId}`);
      console.log(`Odenen Parca    : ${r.chunksPaid} / 50 (tek acilis + tek kapanis!)`);
      console.log(`50-Parca Suresi : ${r.streamMs} ms`);
      console.log(`Tahsil Edilen   : ${r.settledPulse} pulse`);
      console.log(`Ajan B Bakiye   : ${r.balanceB} pulse`);
    })
    .catch((e) => {
      console.error(e);
      process.exit(1);
    });
}
