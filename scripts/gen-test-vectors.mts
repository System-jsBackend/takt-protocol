import fs from "node:fs";
import path from "node:path";
import { HashChain, bytesToHex } from "@takt/hashchain";
import {
  BASE_TX_FEE_PULSE,
  TESTNET_CHAIN_ID,
  deriveAddressFromPublicKey,
  deriveChannelId,
  encodeCloseChannelBinary,
  encodeOpenChannelBinary,
  encodeRefundChannelBinary,
  encodeTransferBinary,
  hashTxId,
  signMessage,
} from "@takt/settlement-adapter";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const seedA = new Uint8Array(32).fill(7);
const seedB = new Uint8Array(32).fill(9);
const kpA = ml_dsa65.keygen(seedA);
const kpB = ml_dsa65.keygen(seedB);

const addrA = deriveAddressFromPublicKey(kpA.publicKey);
const addrB = deriveAddressFromPublicKey(kpB.publicKey);

const chainId = TESTNET_CHAIN_ID;
const chainSeed = new Uint8Array(32).fill(0x42);
const chain = HashChain.generate(100, chainSeed);

const transferAmount = 5_000_000_000_000n;
const transferPreimage = encodeTransferBinary({
  chainId,
  nonce: 0n,
  sender: addrA,
  recipient: addrB,
  amount: transferAmount,
  fee: BASE_TX_FEE_PULSE,
});
const transferSig = signMessage(transferPreimage, kpA.secretKey);

const deposit = 1_000_000_000n;
const maxSteps = 100;
const unitPrice = 10_000_000n;
const expiresAt = 1_900_000_000;
const openPreimage = encodeOpenChannelBinary({
  chainId,
  nonce: 1n,
  sender: addrA,
  recipient: addrB,
  deposit,
  rootHash: chain.rootHash,
  maxSteps,
  unitPrice,
  expiresAt,
  fee: BASE_TX_FEE_PULSE,
});
const openSig = signMessage(openPreimage, kpA.secretKey);
const channelIdBytes = deriveChannelId({
  chainId,
  sender: addrA,
  recipient: addrB,
  nonce: 1n,
  rootHash: chain.rootHash,
});

const closeSteps = 50;
const finalPreimage = chain.getPreimage(closeSteps);
const closePreimage = encodeCloseChannelBinary({
  chainId,
  nonce: 0n,
  channelId: channelIdBytes,
  finalPreimage,
  steps: closeSteps,
  fee: BASE_TX_FEE_PULSE,
});
const closeSig = signMessage(closePreimage, kpB.secretKey);

const refundPreimage = encodeRefundChannelBinary({
  chainId,
  nonce: 2n,
  channelId: channelIdBytes,
  fee: BASE_TX_FEE_PULSE,
});
const refundSig = signMessage(refundPreimage, kpA.secretKey);

const vectors = {
  chainId: chainId.toString(),
  feePulse: BASE_TX_FEE_PULSE.toString(),
  accountA: {
    address: addrA,
    publicKeyHex: bytesToHex(kpA.publicKey),
  },
  accountB: {
    address: addrB,
    publicKeyHex: bytesToHex(kpB.publicKey),
  },
  hashChain: {
    maxSteps,
    rootHashHex: chain.getRootHex(),
    step50PreimageHex: bytesToHex(finalPreimage),
  },
  transfer: {
    nonce: "0",
    amountPulse: transferAmount.toString(),
    preimageHex: bytesToHex(transferPreimage),
    signatureHex: bytesToHex(transferSig),
    txHashHex: hashTxId(transferPreimage),
  },
  openChannel: {
    nonce: "1",
    depositPulse: deposit.toString(),
    maxSteps,
    unitPricePulse: unitPrice.toString(),
    expiresAt,
    channelIdHex: bytesToHex(channelIdBytes),
    preimageHex: bytesToHex(openPreimage),
    signatureHex: bytesToHex(openSig),
    txHashHex: hashTxId(openPreimage),
  },
  closeChannel: {
    nonce: "0",
    steps: closeSteps,
    finalPreimageHex: bytesToHex(finalPreimage),
    preimageHex: bytesToHex(closePreimage),
    signatureHex: bytesToHex(closeSig),
    txHashHex: hashTxId(closePreimage),
  },
  refundChannel: {
    nonce: "2",
    preimageHex: bytesToHex(refundPreimage),
    signatureHex: bytesToHex(refundSig),
    txHashHex: hashTxId(refundPreimage),
  },
};

const outPath = path.resolve("core/takt-core/testdata/v1_3_vectors.json");
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + "\n", "utf8");
console.log("Generated v1.3 test vectors at:", outPath);
console.log("Account A:", addrA);
console.log("Account B:", addrB);
console.log("Channel ID:", vectors.openChannel.channelIdHex);
