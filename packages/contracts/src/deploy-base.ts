import { createPublicClient, createWalletClient, http, parseAbi } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import { HASHCHAIN_CHANNEL_ARTIFACT, WRAPPED_TAKT_ARTIFACT } from "./index.js";

async function main() {
  const rpcUrl = process.env.BASE_RPC_URL;
  const pk = process.env.DEPLOYER_PRIVATE_KEY as `0x${string}` | undefined;
  const network = process.env.BASE_NETWORK === "mainnet" ? base : baseSepolia;

  if (!rpcUrl || !pk) {
    console.log("Dry-run check (no BASE_RPC_URL / DEPLOYER_PRIVATE_KEY provided):");
    const wt = WRAPPED_TAKT_ARTIFACT();
    const ch = HASHCHAIN_CHANNEL_ARTIFACT();
    console.log(`- WrappedTakt (wTAKT) bytecode: ${(wt.bytecode.length - 2) / 2} bytes`);
    console.log(`- TaktHashchainChannel bytecode: ${(ch.bytecode.length - 2) / 2} bytes`);
    console.log("- Target network:", network.name, `(chainId=${network.id})`);
    console.log("To deploy live to Base Sepolia or Base Mainnet, set BASE_RPC_URL, DEPLOYER_PRIVATE_KEY, and optional RELAYERS (comma-separated).");
    return;
  }

  const account = privateKeyToAccount(pk);
  const relayers = (process.env.RELAYERS ?? account.address)
    .split(",")
    .map((s) => s.trim() as `0x${string}`)
    .filter(Boolean);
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

  console.log("Deployed WrappedTakt (wTAKT)        :", wtReceipt.contractAddress);
  console.log("Deployed TaktHashchainChannel        :", chReceipt.contractAddress);
  console.log("Uniswap v3 Base pool readiness       : pair wTAKT (12 decimals) / USDC (6 decimals)");
  void parseAbi;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
