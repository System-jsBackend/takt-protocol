import test from "node:test";
import assert from "node:assert/strict";
import { hexToBytes } from "@takt/hashchain";
import { browserWallet, verifySignature, encodeTransferBinary, MAINNET_CHAIN_ID } from "../src/index.js";

test("browserWallet creates/imports ML-DSA-65 wallets, converts pulse/TAKT, and signs transfers & auth messages", () => {
  const w1 = browserWallet.createWallet();
  assert.equal(browserWallet.isValidAddress(w1.address), true);
  assert.equal(w1.publicKeyHex.length, 1952 * 2);
  assert.equal(w1.secretKeyHex.length, 4032 * 2);

  const reimported = browserWallet.importWalletInput(JSON.stringify(w1));
  assert.equal(reimported.address, w1.address);
  assert.equal(reimported.publicKeyHex, w1.publicKeyHex);

  const fromSeed = browserWallet.importWalletInput(w1.seedHex!);
  assert.equal(fromSeed.address, w1.address);

  assert.equal(browserWallet.taktToPulse("1.5"), "1500000000000");
  assert.equal(browserWallet.pulseToTakt("1500000000000"), "1.5");

  const w2 = browserWallet.createWallet();
  const signed = browserWallet.signTransfer({
    seedHex: w1.seedHex,
    chainId: MAINNET_CHAIN_ID,
    nonce: 0n,
    recipient: w2.address,
    amountPulse: "2500000000000",
  });
  const preimage = encodeTransferBinary({
    chainId: MAINNET_CHAIN_ID,
    nonce: 0n,
    sender: w1.address,
    recipient: w2.address,
    amount: 2_500_000_000_000n,
  });
  assert.equal(
    verifySignature(preimage, hexToBytes(signed.signedTx.signature_hex), hexToBytes(signed.signedTx.public_key_hex)),
    true
  );

  const auth = browserWallet.signAuthMessage({
    seedHex: w1.seedHex,
    message: "TAKT_AUTH_TEST_V1",
  });
  assert.equal(
    verifySignature(hexToBytes(auth.messageHex), hexToBytes(auth.signatureHex), hexToBytes(auth.publicKeyHex)),
    true
  );
});
