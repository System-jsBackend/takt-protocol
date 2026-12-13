import assert from "node:assert/strict";
import { HashChain } from "@takt/hashchain";
import {
  BASE_TX_FEE_PULSE,
  RealTaktL1Adapter,
  TESTNET_CHAIN_ID,
  encodeOpenChannelBinary,
  signMessage,
} from "@takt/settlement-adapter";
import { startProviderAgent } from "@takt/demo-provider-agent";

const RPC_URL = process.env.TAKT_RPC_URL ?? "http://127.0.0.1:19400/rpc";

async function waitFor<T>(fn: () => Promise<T | null>, label: string, maxTries = 60): Promise<T> {
  for (let i = 0; i < maxTries; i++) {
    const res = await fn();
    if (res !== null) return res;
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function main() {
  const adapter = new RealTaktL1Adapter({ rpcUrl: RPC_URL, chainId: TESTNET_CHAIN_ID });
  const infoBefore = await adapter.getChainInfo();
  console.log("Connected to live Takt L1 node:", infoBefore);

  const buyer = await adapter.createWallet();
  const seller = await adapter.createWallet();

  // Fund buyer with 5 TAKT via real ML-DSA-65 signed faucet tx
  const faucetRes = await adapter.faucet(buyer.address, 5_000_000_000_000n);
  console.log("Queued buyer faucet tx:", faucetRes.txHash);

  const buyerBal = await waitFor(async () => {
    const b = await adapter.getBalance(buyer.address);
    return b > 0n ? b : null;
  }, "buyer faucet confirmation");
  console.log("Buyer confirmed L1 balance (pulse):", buyerBal.toString());

  const unitPrice = 10_000_000n;
  const maxSteps = 100;
  const deposit = 1_000_000_000n;
  const chain = HashChain.generate(maxSteps);
  const nonceA = await adapter.getNonce(buyer.address);
  const expiresAt = Math.floor(Date.now() / 1000) + 3600;

  const openMsg = encodeOpenChannelBinary({
    chainId: TESTNET_CHAIN_ID,
    nonce: nonceA,
    sender: buyer.address,
    recipient: seller.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps,
    unitPrice,
    expiresAt,
    fee: BASE_TX_FEE_PULSE,
  });
  const openSig = signMessage(openMsg, buyer.secretKey);
  const { channelId, txHash: openTx } = await adapter.openChannel({
    chainId: TESTNET_CHAIN_ID,
    nonce: nonceA,
    sender: buyer.address,
    recipient: seller.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps,
    unitPrice,
    expiresAt,
    fee: BASE_TX_FEE_PULSE,
    auth: { publicKey: buyer.publicKey, signature: openSig },
  });
  console.log("Queued OpenChannel tx:", openTx, "channelId:", channelId);

  await waitFor(async () => {
    const ch = await adapter.getChannel(channelId);
    return ch && ch.status === "OPEN" ? ch : null;
  }, "OpenChannel block confirmation");
  console.log("Channel OPEN confirmed on-chain!");

  const provider = await startProviderAgent(adapter, seller, unitPrice, deposit);

  try {
    const t0 = performance.now();
    for (let step = 1; step <= 50; step++) {
      const resp = await fetch(provider.url, {
        headers: {
          "X-TAKT-Channel-Id": channelId,
          "X-TAKT-Rail": "takt-l1",
          "X-TAKT-Step": String(step),
          "X-TAKT-Preimage": chain.getPreimageHex(step),
        },
      });
      assert.equal(resp.status, 200, `chunk ${step} failed`);
    }
    const ms = (performance.now() - t0).toFixed(2);
    console.log(`Streamed 50/50 HTTP 402 chunks off-chain in ${ms} ms`);

    const settleRes = await provider.settleChannel(channelId);
    console.log("Queued CloseChannel tx:", settleRes.txHash);

    const closed = await waitFor(async () => {
      const ch = await adapter.getChannel(channelId);
      return ch && ch.status === "CLOSED" ? ch : null;
    }, "CloseChannel block confirmation");

    const sellerBal = await adapter.getBalance(seller.address);
    const infoAfter = await adapter.getChainInfo();
    console.log(
      JSON.stringify(
        {
          ok: true,
          channelId,
          buyer: buyer.address,
          seller: seller.address,
          chunks: 50,
          streamMs: Number(ms),
          settledPulse: closed.settledAmount.toString(),
          sellerNetBalancePulse: sellerBal.toString(),
          totalBurnedPulse: infoAfter.totalBurnedPulse,
          height: infoAfter.height,
          openTx,
          closeTx: settleRes.txHash,
        },
        null,
        2
      )
    );
  } finally {
    await provider.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
