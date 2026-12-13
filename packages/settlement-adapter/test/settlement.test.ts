import test from "node:test";
import assert from "node:assert/strict";
import { bech32m } from "@scure/base";
import { HashChain, bytesToHex, hexToBytes } from "@takt/hashchain";
import {
  BASE_TX_FEE_PULSE,
  HALVING_INTERVAL_BLOCKS,
  INITIAL_REWARD_PULSE,
  MAINNET_CHAIN_ID,
  MockTaktL1Adapter,
  PULSE_PER_TAKT,
  TAIL_EMISSION_PULSE,
  TESTNET_CHAIN_ID,
  computeBlockRewardPulse,
  computeFeeSplit,
  deriveChannelId,
  encodeCloseChannelBinary,
  encodeOpenChannelBinary,
  encodeRefundChannelBinary,
  encodeTransferBinary,
  isValidTaktAddress,
  signMessage,
} from "../src/index.js";

test("integer consensus math (halving, tail emission, 50% fee burn)", () => {
  assert.equal(computeBlockRewardPulse(0n), INITIAL_REWARD_PULSE);
  assert.equal(computeBlockRewardPulse(HALVING_INTERVAL_BLOCKS), INITIAL_REWARD_PULSE / 2n);
  assert.equal(computeBlockRewardPulse(HALVING_INTERVAL_BLOCKS * 10n), TAIL_EMISSION_PULSE);
  const split = computeFeeSplit(BASE_TX_FEE_PULSE);
  assert.equal(split.burned, BASE_TX_FEE_PULSE / 2n);
  assert.equal(split.burned + split.miner, BASE_TX_FEE_PULSE);
});

test("v1.3: 32B address, nonce replay, cross-chain rejection, deterministic channelId, transfer & close", async () => {
  const adapter = new MockTaktL1Adapter(":memory:", TESTNET_CHAIN_ID);
  const alice = await adapter.createWallet();
  const bob = await adapter.createWallet();

  assert.ok(alice.address.startsWith("takt1"));
  assert.equal(isValidTaktAddress(alice.address), true);
  assert.equal(bech32m.fromWords(bech32m.decode(alice.address as `${string}1${string}`).words).length, 32);

  const initialBalance = 10_000_000n * PULSE_PER_TAKT;
  adapter.creditTestBalance(alice.address, initialBalance);

  // 1. Transfer with nonce=0
  const transferAmt = 5n * PULSE_PER_TAKT;
  const txMsg = encodeTransferBinary({
    chainId: TESTNET_CHAIN_ID,
    nonce: 0n,
    sender: alice.address,
    recipient: bob.address,
    amount: transferAmt,
  });
  await adapter.transfer({
    chainId: TESTNET_CHAIN_ID,
    nonce: 0n,
    sender: alice.address,
    recipient: bob.address,
    amount: transferAmt,
    auth: { publicKey: alice.publicKey, signature: signMessage(txMsg, alice.secretKey) },
  });
  assert.equal(await adapter.getNonce(alice.address), 1n);
  assert.equal(await adapter.getBalance(bob.address), transferAmt);

  // Replay nonce=0 rejected
  await assert.rejects(
    () =>
      adapter.transfer({
        chainId: TESTNET_CHAIN_ID,
        nonce: 0n,
        sender: alice.address,
        recipient: bob.address,
        amount: transferAmt,
        auth: { publicKey: alice.publicKey, signature: signMessage(txMsg, alice.secretKey) },
      }),
    /Invalid nonce/
  );

  // Cross-chain replay (mainnet chainId signed for testnet) rejected
  const mainnetMsg = encodeTransferBinary({
    chainId: MAINNET_CHAIN_ID,
    nonce: 1n,
    sender: alice.address,
    recipient: bob.address,
    amount: transferAmt,
  });
  await assert.rejects(
    () =>
      adapter.transfer({
        chainId: MAINNET_CHAIN_ID,
        nonce: 1n,
        sender: alice.address,
        recipient: bob.address,
        amount: transferAmt,
        auth: { publicKey: alice.publicKey, signature: signMessage(mainnetMsg, alice.secretKey) },
      }),
    /Wrong chainId/
  );

  // 2. OpenChannel with nonce=1 + deterministic channelId
  const unitPrice = 1_000_000_000n;
  const maxSteps = 50;
  const deposit = BigInt(maxSteps) * unitPrice;
  const expiresAt = Math.floor(Date.now() / 1000) + 3600;
  const chain = HashChain.generate(maxSteps);
  const expectedCid = bytesToHex(
    deriveChannelId({
      chainId: TESTNET_CHAIN_ID,
      sender: alice.address,
      recipient: bob.address,
      nonce: 1n,
      rootHash: chain.rootHash,
    })
  );

  const openMsg = encodeOpenChannelBinary({
    chainId: TESTNET_CHAIN_ID,
    nonce: 1n,
    sender: alice.address,
    recipient: bob.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps,
    unitPrice,
    expiresAt,
  });
  const { channelId } = await adapter.openChannel({
    chainId: TESTNET_CHAIN_ID,
    nonce: 1n,
    sender: alice.address,
    recipient: bob.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps,
    unitPrice,
    expiresAt,
    auth: { publicKey: alice.publicKey, signature: signMessage(openMsg, alice.secretKey) },
  });
  assert.equal(channelId, expectedCid);

  // 3. Recipient closes step 30 (nonce=0 for bob) -> atomic change refund + fee burn
  const steps = 30;
  const finalPreimage = chain.getPreimage(steps);
  const closeMsg = encodeCloseChannelBinary({
    chainId: TESTNET_CHAIN_ID,
    nonce: 0n,
    channelId: hexToBytes(channelId),
    finalPreimage,
    steps,
  });

  // Front-running by sender rejected
  await assert.rejects(
    () =>
      adapter.closeChannel({
        chainId: TESTNET_CHAIN_ID,
        nonce: 0n,
        channelId,
        finalPreimage,
        steps,
        auth: { publicKey: alice.publicKey, signature: signMessage(closeMsg, alice.secretKey) },
      }),
    /Only channel recipient/
  );

  const { settledAmount } = await adapter.closeChannel({
    chainId: TESTNET_CHAIN_ID,
    nonce: 0n,
    channelId,
    finalPreimage,
    steps,
    auth: { publicKey: bob.publicKey, signature: signMessage(closeMsg, bob.secretKey) },
  });
  assert.equal(settledAmount, 30n * unitPrice);
  assert.equal(await adapter.getBalance(bob.address), transferAmt + 30n * unitPrice - BASE_TX_FEE_PULSE);
  assert.equal(
    await adapter.getBalance(alice.address),
    initialBalance - transferAmt - 30n * unitPrice - 2n * BASE_TX_FEE_PULSE
  );
  assert.equal(adapter.totalBurnedPulse, (3n * BASE_TX_FEE_PULSE) / 2n);

  adapter.closeDb();
});

test("rejects forged ML-DSA-65 signature and allows expired refund only after expiry", async () => {
  const adapter = new MockTaktL1Adapter(":memory:");
  const alice = await adapter.createWallet();
  const bob = await adapter.createWallet();
  adapter.creditTestBalance(alice.address, 1000n * PULSE_PER_TAKT);

  const chain = HashChain.generate(5);
  const unitPrice = 100_000_000n;
  const deposit = 500_000_000n;
  const pastExpiry = Math.floor(Date.now() / 1000) - 10;

  const openMsg = encodeOpenChannelBinary({
    nonce: 0n,
    sender: alice.address,
    recipient: bob.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps: 5,
    unitPrice,
    expiresAt: pastExpiry,
  });

  const badSig = signMessage(openMsg, alice.secretKey);
  badSig[0] ^= 0xff;
  await assert.rejects(
    () =>
      adapter.openChannel({
        nonce: 0n,
        sender: alice.address,
        recipient: bob.address,
        deposit,
        rootHash: chain.rootHash,
        maxSteps: 5,
        unitPrice,
        expiresAt: pastExpiry,
        auth: { publicKey: alice.publicKey, signature: badSig },
      }),
    /Invalid ML-DSA-65 signature/
  );

  const { channelId } = await adapter.openChannel({
    nonce: 0n,
    sender: alice.address,
    recipient: bob.address,
    deposit,
    rootHash: chain.rootHash,
    maxSteps: 5,
    unitPrice,
    expiresAt: pastExpiry,
    auth: { publicKey: alice.publicKey, signature: signMessage(openMsg, alice.secretKey) },
  });

  const refundMsg = encodeRefundChannelBinary({
    nonce: 1n,
    channelId: hexToBytes(channelId),
  });
  await adapter.refundExpiredChannel({
    nonce: 1n,
    channelId,
    auth: { publicKey: alice.publicKey, signature: signMessage(refundMsg, alice.secretKey) },
  });

  assert.equal(await adapter.getBalance(alice.address), 1000n * PULSE_PER_TAKT - 2n * BASE_TX_FEE_PULSE);
  adapter.closeDb();
});
