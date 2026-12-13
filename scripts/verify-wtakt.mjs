#!/usr/bin/env node
/**
 * wTAKT deploy dogrulama (Base)
 * Kullanim: node scripts/verify-wtakt.mjs <wTAKT_adresi> [channel_adresi]
 * Env: BASE_RPC_URL (varsayilan https://mainnet.base.org)
 */
import { createPublicClient, http, parseAbi } from "viem";

const [wt, ch] = process.argv.slice(2);
if (!wt) {
  console.error("Kullanim: node scripts/verify-wtakt.mjs <wTAKT_adresi> [channel_adresi]");
  process.exit(1);
}

const rpc = process.env.BASE_RPC_URL ?? "https://mainnet.base.org";
const client = createPublicClient({ transport: http(rpc) });
const abi = parseAbi([
  "function name() view returns (string)",
  "function symbol() view returns (string)",
  "function decimals() view returns (uint8)",
  "function quorum() view returns (uint256)",
  "function relayerCount() view returns (uint256)",
  "function totalSupply() view returns (uint256)",
  "function isRelayer(address) view returns (bool)",
]);

const chainId = await client.getChainId();
console.log(`RPC=${rpc} chainId=${chainId}`);

async function codeLen(addr) {
  const code = await client.getCode({ address: addr });
  return code && code !== "0x" ? (code.length - 2) / 2 : 0;
}

async function tryRead(address, functionName, args = []) {
  try {
    return await client.readContract({ address, abi, functionName, args });
  } catch (e) {
    return `(hata: ${e.shortMessage ?? e.message})`;
  }
}

const wtLen = await codeLen(wt);
console.log(`\nwTAKT ${wt} | kod=${wtLen} bytes`);
if (wtLen === 0) {
  console.log("  !! Bu adreste kontrat yok (yanlis ag veya deploy basarisiz).");
} else {
  console.log("  name        :", await tryRead(wt, "name"));
  console.log("  symbol      :", await tryRead(wt, "symbol"));
  console.log("  decimals    :", await tryRead(wt, "decimals"));
  console.log("  quorum      :", await tryRead(wt, "quorum"));
  console.log("  relayerCount:", await tryRead(wt, "relayerCount"));
  console.log("  totalSupply :", String(await tryRead(wt, "totalSupply")));
}

if (ch) {
  const chLen = await codeLen(ch);
  console.log(`\nChannel ${ch} | kod=${chLen} bytes`);
  if (chLen === 0) console.log("  !! Bu adreste kontrat yok.");
}
