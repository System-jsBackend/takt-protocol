import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  BASE_TX_FEE_PULSE,
  MAINNET_CHAIN_ID,
  PULSE_PER_TAKT,
  TESTNET_CHAIN_ID,
  deriveAddressFromPublicKey,
  encodeTransferBinary,
  hashTxId,
  isValidTaktAddress,
} from "./crypto.js";

export interface BrowserWalletRecord {
  version: number;
  address: string;
  seedHex?: string;
  publicKeyHex: string;
  secretKeyHex: string;
}

function cleanHex(s: string): string {
  return s.trim().replace(/^0x/i, "").toLowerCase();
}

export const CONSTANTS = {
  MAINNET_CHAIN_ID: Number(MAINNET_CHAIN_ID),
  TESTNET_CHAIN_ID: Number(TESTNET_CHAIN_ID),
  PULSE_PER_TAKT: PULSE_PER_TAKT.toString(),
  BASE_TX_FEE_PULSE: BASE_TX_FEE_PULSE.toString(),
};

export function generateSeedHex(): string {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  return bytesToHex(seed);
}

export function createWallet(): BrowserWalletRecord {
  const seedHex = generateSeedHex();
  return walletFromSeedHex(seedHex);
}

export function walletFromSeedHex(seedHex: string): BrowserWalletRecord {
  const clean = cleanHex(seedHex);
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("Seed 64 karakterlik hex (32 bayt) olmalidir.");
  }
  const seed = hexToBytes(clean);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const address = deriveAddressFromPublicKey(publicKey);
  return {
    version: 1,
    address,
    seedHex: clean,
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
}

export function importWalletInput(input: string): BrowserWalletRecord {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Cuzdan JSON veya 64 karakterlik seed hex girin.");
  }
  if (trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed) as Partial<BrowserWalletRecord>;
    if (parsed.publicKeyHex && parsed.secretKeyHex) {
      const pk = hexToBytes(cleanHex(parsed.publicKeyHex));
      const sk = hexToBytes(cleanHex(parsed.secretKeyHex));
      if (pk.length !== 1952 || sk.length !== 4032) {
        throw new Error("Gecersiz ML-DSA-65 anahtar boyutu.");
      }
      const address = deriveAddressFromPublicKey(pk);
      return {
        version: 1,
        address,
        seedHex: parsed.seedHex ? cleanHex(parsed.seedHex) : undefined,
        publicKeyHex: bytesToHex(pk),
        secretKeyHex: bytesToHex(sk),
      };
    }
    if (parsed.seedHex) {
      return walletFromSeedHex(parsed.seedHex);
    }
    throw new Error("JSON icinde publicKeyHex/secretKeyHex veya seedHex bulunamadi.");
  }
  return walletFromSeedHex(trimmed);
}

export function inspectSeed(seedHex: string): { address: string; publicKeyHex: string } {
  const w = walletFromSeedHex(seedHex);
  return { address: w.address, publicKeyHex: w.publicKeyHex };
}

export function isValidAddress(addr: string): boolean {
  return isValidTaktAddress(addr.trim());
}

export function taktToPulse(decimalStr: string): string {
  const clean = decimalStr.trim().replace(",", ".");
  if (!/^\d+(\.\d+)?$/.test(clean)) {
    throw new Error("Gecersiz TAKT miktari.");
  }
  const [wholePart, fracPart = ""] = clean.split(".");
  if (fracPart.length > 12) {
    throw new Error("En fazla 12 ondalik basamak (1 pulse) desteklenir.");
  }
  const paddedFrac = fracPart.padEnd(12, "0");
  const pulse = BigInt(wholePart) * PULSE_PER_TAKT + BigInt(paddedFrac);
  if (pulse <= 0n) {
    throw new Error("Miktar 0'dan buyuk olmalidir.");
  }
  return pulse.toString();
}

export function pulseToTakt(pulseStr: string): string {
  const clean = pulseStr.trim();
  if (!/^\d+$/.test(clean)) return "0";
  const v = BigInt(clean);
  const whole = v / PULSE_PER_TAKT;
  const frac = (v % PULSE_PER_TAKT).toString().padStart(12, "0").replace(/0+$/, "");
  return frac === "" ? whole.toString() : `${whole}.${frac}`;
}

function resolveSigningKeys(params: {
  seedHex?: string;
  publicKeyHex?: string;
  secretKeyHex?: string;
}): { address: string; publicKey: Uint8Array; secretKey: Uint8Array } {
  if (params.publicKeyHex && params.secretKeyHex) {
    const publicKey = hexToBytes(cleanHex(params.publicKeyHex));
    const secretKey = hexToBytes(cleanHex(params.secretKeyHex));
    if (publicKey.length !== 1952 || secretKey.length !== 4032) {
      throw new Error("Gecersiz ML-DSA-65 anahtar boyutu.");
    }
    return {
      address: deriveAddressFromPublicKey(publicKey),
      publicKey,
      secretKey,
    };
  }
  if (params.seedHex) {
    const w = walletFromSeedHex(params.seedHex);
    return {
      address: w.address,
      publicKey: hexToBytes(w.publicKeyHex),
      secretKey: hexToBytes(w.secretKeyHex),
    };
  }
  throw new Error("Imzalama icin cuzdan anahtari eksik.");
}

export function signTransfer(params: {
  seedHex?: string;
  publicKeyHex?: string;
  secretKeyHex?: string;
  chainId: number | string | bigint;
  nonce: number | string | bigint;
  recipient: string;
  amountPulse: string | bigint;
  feePulse?: string | bigint;
}): {
  txHash: string;
  signedTx: {
    chain_id: number;
    nonce: number;
    payload: {
      type: "Transfer";
      sender: string;
      recipient: string;
      amount_pulse: string;
      fee_pulse: string;
    };
    public_key_hex: string;
    signature_hex: string;
  };
} {
  const keys = resolveSigningKeys(params);
  const recipient = params.recipient.trim();
  if (!isValidTaktAddress(recipient)) {
    throw new Error("Gecersiz alici takt1... adresi.");
  }
  const chainId = BigInt(params.chainId);
  const nonce = BigInt(params.nonce);
  const amount = BigInt(params.amountPulse);
  const fee = params.feePulse !== undefined ? BigInt(params.feePulse) : BASE_TX_FEE_PULSE;

  const preimage = encodeTransferBinary({
    chainId,
    nonce,
    sender: keys.address,
    recipient,
    amount,
    fee,
  });
  const signature = ml_dsa65.sign(preimage, keys.secretKey);
  const txHash = hashTxId(preimage);

  return {
    txHash,
    signedTx: {
      chain_id: Number(chainId),
      nonce: Number(nonce),
      payload: {
        type: "Transfer",
        sender: keys.address,
        recipient,
        amount_pulse: amount.toString(),
        fee_pulse: fee.toString(),
      },
      public_key_hex: bytesToHex(keys.publicKey),
      signature_hex: bytesToHex(signature),
    },
  };
}

export function signAuthMessage(params: {
  seedHex?: string;
  publicKeyHex?: string;
  secretKeyHex?: string;
  message: string;
}): {
  address: string;
  message: string;
  messageHex: string;
  publicKeyHex: string;
  signatureHex: string;
} {
  const keys = resolveSigningKeys(params);
  const msgBytes = new TextEncoder().encode(params.message);
  const signature = ml_dsa65.sign(msgBytes, keys.secretKey);
  return {
    address: keys.address,
    message: params.message,
    messageHex: bytesToHex(msgBytes),
    publicKeyHex: bytesToHex(keys.publicKey),
    signatureHex: bytesToHex(signature),
  };
}
