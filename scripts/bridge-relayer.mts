import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  hexToBytes,
  http,
  keccak256,
  parseAbiItem,
  parseAbiParameters,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import {
  BASE_TX_FEE_PULSE,
  MAINNET_CHAIN_ID,
  RealTaktL1Adapter,
  browserWallet,
} from "@takt/settlement-adapter";
import { WRAPPED_TAKT_ARTIFACT } from "@takt/contracts";

/**
 * Computes the canonical EIP-191 payload hash signed by bridge relayers for WrappedTakt.mintFromTaktL1:
 *   keccak256(abi.encode("TAKT_BRIDGE_MINT_V1", evmChainId, wTaktContract, recipientEvm, amountPulse, taktL1TxHash))
 */
export function buildBridgeMintPayloadHash(params: {
  evmChainId: bigint;
  wTaktAddress: Address;
  recipientEvm: Address;
  amountPulse: bigint;
  taktL1TxHash: Hex;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      parseAbiParameters("string, uint256, address, address, uint256, bytes32"),
      [
        "TAKT_BRIDGE_MINT_V1",
        params.evmChainId,
        params.wTaktAddress,
        params.recipientEvm,
        params.amountPulse,
        params.taktL1TxHash,
      ]
    )
  );
}

async function runRelayerDaemon() {
  const taktRpc = process.env.TAKT_RPC_URL ?? "http://127.0.0.1:19400/rpc";
  const vaultSeedHex = process.env.TAKT_VAULT_SEED_HEX;
  const baseRpc = process.env.BASE_RPC_URL;
  const relayerEvmPk = process.env.RELAYER_EVM_PRIVATE_KEY as Hex | undefined;
  const wTaktAddress = process.env.WTAKT_ADDRESS as Address | undefined;
  const chain = process.env.BASE_NETWORK === "mainnet" ? base : baseSepolia;

  if (!vaultSeedHex || !baseRpc || !relayerEvmPk || !wTaktAddress) {
    console.log("Takt L1 <-> Base wTAKT Bridge Relayer (v1.3)");
    console.log("Required env vars to start live relaying:");
    console.log("  TAKT_VAULT_SEED_HEX     (64-hex ML-DSA-65 L1 bridge vault seed)");
    console.log("  BASE_RPC_URL            (https://mainnet.base.org or https://sepolia.base.org)");
    console.log("  RELAYER_EVM_PRIVATE_KEY (0x... Base relayer key)");
    console.log("  WTAKT_ADDRESS           (0x... deployed WrappedTakt contract)");
    return;
  }

  const vault = browserWallet.walletFromSeedHex(vaultSeedHex);
  const l1 = new RealTaktL1Adapter({ rpcUrl: taktRpc, chainId: MAINNET_CHAIN_ID });
  const evmAccount = privateKeyToAccount(relayerEvmPk);
  const pubClient = createPublicClient({ chain, transport: http(baseRpc) });
  const walClient = createWalletClient({ account: evmAccount, chain, transport: http(baseRpc) });
  const wtArt = WRAPPED_TAKT_ARTIFACT();

  console.log("Bridge Relayer active!");
  console.log("  Takt L1 Vault (takt1...) :", vault.address);
  console.log("  Base wTAKT Contract      :", wTaktAddress, `(chainId=${chain.id})`);
  console.log("  Base Relayer Signer      :", evmAccount.address);

  let lastCheckedBlock = await pubClient.getBlockNumber();
  const processedBurns = new Set<string>();

  // Watch Base BurnedToTaktL1 -> release native TAKT on Takt L1
  const burnEvent = parseAbiItem(
    "event BurnedToTaktL1(address indexed from, uint256 amountPulse, bytes32 indexed taktRecipientHash32, string taktBech32)"
  );

  // eslint-disable-next-line no-constant-condition
  while (true) {
    try {
      const latest = await pubClient.getBlockNumber();
      if (latest > lastCheckedBlock) {
        const logs = await pubClient.getLogs({
          address: wTaktAddress,
          event: burnEvent,
          fromBlock: lastCheckedBlock + 1n,
          toBlock: latest,
        });
        for (const log of logs) {
          const key = `${log.transactionHash}:${log.logIndex}`;
          if (processedBurns.has(key)) continue;
          processedBurns.add(key);

          const amountPulse = BigInt(log.args.amountPulse ?? 0n);
          const taktDest = String(log.args.taktBech32 ?? "").trim();
          if (amountPulse <= BASE_TX_FEE_PULSE || !browserWallet.isValidAddress(taktDest)) {
            console.warn("Skipping invalid burn log:", key);
            continue;
          }
          const nonce = await l1.getNonce(vault.address);
          const netRelease = amountPulse - BASE_TX_FEE_PULSE;
          const signed = browserWallet.signTransfer({
            seedHex: vault.seedHex,
            chainId: MAINNET_CHAIN_ID,
            nonce,
            recipient: taktDest,
            amountPulse: netRelease,
          });
          const res = await l1.rpc<{ txHash: string }>("takt_submitTx", { tx: signed.signedTx });
          console.log(`Released ${netRelease} pulse on Takt L1 -> ${taktDest} (tx=${res.txHash})`);
        }
        lastCheckedBlock = latest;
      }
    } catch (e) {
      console.error("Relayer poll warning:", (e as Error).message);
    }
    await new Promise((r) => setTimeout(r, 6000));
    void walClient;
    void wtArt;
    void hexToBytes;
  }
}

if (process.argv[1] && process.argv[1].endsWith("bridge-relayer.mts")) {
  runRelayerDaemon().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
