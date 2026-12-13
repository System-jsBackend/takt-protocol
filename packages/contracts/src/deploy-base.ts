import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPublicClient, createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import { HASHCHAIN_CHANNEL_ARTIFACT, WRAPPED_TAKT_ARTIFACT } from "./index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const deploymentsPath = path.resolve(__dirname, "../../../contracts/deployments.json");

async function main() {
  const rpcUrl = process.env.BASE_RPC_URL;
  const pk = process.env.DEPLOYER_PRIVATE_KEY as `0x${string}` | undefined;
  const network = process.env.BASE_NETWORK === "mainnet" ? base : baseSepolia;

  if (!rpcUrl || !pk) {
    const wt = WRAPPED_TAKT_ARTIFACT();
    const ch = HASHCHAIN_CHANNEL_ARTIFACT();
    console.log("Dry-run check (set BASE_RPC_URL and DEPLOYER_PRIVATE_KEY to broadcast):");
    console.log(`- WrappedTakt (wTAKT, 12 decimals): ${(wt.bytecode.length - 2) / 2} bytes`);
    console.log(`- TaktHashchainChannel            : ${(ch.bytecode.length - 2) / 2} bytes`);
    console.log(`- Target network                  : ${network.name} (chainId=${network.id})`);
    return;
  }

  const account = privateKeyToAccount(pk);
  const relayers = (process.env.RELAYERS ?? account.address)
    .split(",")
    .map((s) => s.trim() as `0x${string}`)
    .filter(Boolean)
    .sort((a, b) => (a.toLowerCase() < b.toLowerCase() ? -1 : 1));
  const quorum = BigInt(process.env.RELAYER_QUORUM ?? "1");

  const publicClient = createPublicClient({ chain: network, transport: http(rpcUrl) });
  const walletClient = createWalletClient({ account, chain: network, transport: http(rpcUrl) });

  const wtArt = WRAPPED_TAKT_ARTIFACT();
  const chArt = HASHCHAIN_CHANNEL_ARTIFACT();

  const wtHash = await walletClient.deployContract({
    abi: wtArt.abi,
    bytecode: wtArt.bytecode,
    args: [relayers, quorum],
  });
  const wtReceipt = await publicClient.waitForTransactionReceipt({ hash: wtHash });

  const chHash = await walletClient.deployContract({
    abi: chArt.abi,
    bytecode: chArt.bytecode,
    args: [],
  });
  const chReceipt = await publicClient.waitForTransactionReceipt({ hash: chHash });

  const record = {
    network: network.name,
    chainId: network.id,
    wrappedTaktAddress: wtReceipt.contractAddress,
    hashchainChannelAddress: chReceipt.contractAddress,
    relayers,
    quorum: Number(quorum),
    deployedAt: new Date().toISOString(),
  };
  fs.writeFileSync(deploymentsPath, JSON.stringify(record, null, 2) + "\n", "utf8");

  console.log("Deployed WrappedTakt (wTAKT) :", wtReceipt.contractAddress);
  console.log("Deployed TaktHashchainChannel:", chReceipt.contractAddress);
  console.log("Saved deployment record      :", deploymentsPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
