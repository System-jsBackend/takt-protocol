import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  type Address,
  type Hex,
  type PublicClient,
  type WalletClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import { bytesToHex } from "@takt/hashchain";
import type {
  ChannelRecord,
  CloseChannelParams,
  OpenChannelParams,
  RefundChannelParams,
  SettlementAdapter,
  TaktWallet,
  TransferParams,
} from "./types.js";

export const ERC20_MIN_ABI = parseAbi([
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 value) returns (bool)",
  "function transfer(address to, uint256 value) returns (bool)",
]);

export const TAKT_HASHCHAIN_CHANNEL_ABI = parseAbi([
  "function openChannel(address token, address recipient, uint128 deposit, bytes32 rootHash, uint32 maxSteps, uint128 unitPrice, uint64 expiresAt) returns (bytes32 channelId)",
  "function closeChannel(bytes32 channelId, bytes32 finalPreimage, uint32 steps) returns (uint128 settledAmount, uint128 changeAmount)",
  "function refundExpiredChannel(bytes32 channelId)",
  "function channels(bytes32 channelId) view returns (address token, address sender, address recipient, uint128 deposit, bytes32 rootHash, uint32 maxSteps, uint128 unitPrice, uint64 expiresAt, uint8 status, uint128 settledAmount, uint32 stepsSettled)",
]);

export interface BaseUsdcConfig {
  rpcUrl: string;
  escrowContractAddress: string;
  tokenAddress?: string; // USDC or wTAKT ERC-20 address on Base
  chainId?: bigint; // Default 84532n (Base Sepolia); 8453n = Base Mainnet
  privateKeyHex?: `0x${string}`;
}

export class BaseUsdcAdapter implements SettlementAdapter {
  public readonly railId = "base-usdc" as const;
  public readonly chainId: bigint;
  public readonly config: BaseUsdcConfig;
  private readonly publicClient: PublicClient<any, any>;
  private readonly walletClient: WalletClient<any, any, any> | null;
  private readonly tokenAddress: Address;
  private readonly escrowAddress: Address;

  constructor(config: BaseUsdcConfig) {
    this.chainId = config.chainId ?? 84532n;
    this.config = { ...config, chainId: this.chainId };
    const chain = this.chainId === 8453n ? base : baseSepolia;
    this.publicClient = createPublicClient({
      chain,
      transport: http(config.rpcUrl),
    }) as PublicClient<any, any>;
    this.escrowAddress = config.escrowContractAddress as Address;
    this.tokenAddress = (config.tokenAddress ?? "0x036CbD53842c5426634e7929541eC2318f3dCF7e") as Address;

    if (config.privateKeyHex) {
      const account = privateKeyToAccount(config.privateKeyHex);
      this.walletClient = createWalletClient({
        account,
        chain,
        transport: http(config.rpcUrl),
      }) as WalletClient<any, any, any>;
    } else {
      this.walletClient = null;
    }
  }

  async createWallet(): Promise<TaktWallet> {
    throw new Error("BaseUsdcAdapter uses EVM secp256k1 keys via config.privateKeyHex (or viem WalletClient).");
  }

  async getBalance(address: string): Promise<bigint> {
    return this.publicClient.readContract({
      address: this.tokenAddress,
      abi: ERC20_MIN_ABI,
      functionName: "balanceOf",
      args: [address as Address],
    });
  }

  async getNonce(address: string): Promise<bigint> {
    const n = await this.publicClient.getTransactionCount({ address: address as Address });
    return BigInt(n);
  }

  async getChannel(channelId: string): Promise<ChannelRecord | null> {
    const cidHex = (channelId.startsWith("0x") ? channelId : `0x${channelId}`) as Hex;
    const res = await this.publicClient.readContract({
      address: this.escrowAddress,
      abi: TAKT_HASHCHAIN_CHANNEL_ABI,
      functionName: "channels",
      args: [cidHex],
    });
    const statusIdx = Number(res[8]);
    if (statusIdx === 0) return null;
    const statusMap: Record<number, ChannelRecord["status"]> = {
      1: "OPEN",
      2: "CLOSED",
      3: "REFUNDED",
    };
    return {
      channelId: cidHex,
      sender: res[1],
      recipient: res[2],
      deposit: BigInt(res[3]),
      rootHashHex: res[4].replace(/^0x/, ""),
      maxSteps: Number(res[5]),
      unitPrice: BigInt(res[6]),
      expiresAt: Number(res[7]),
      status: statusMap[statusIdx] ?? "OPEN",
      settledAmount: BigInt(res[9]),
      stepsSettled: Number(res[10]),
    };
  }

  private requireWallet(): WalletClient<any, any, any> & { account: NonNullable<WalletClient["account"]> } {
    if (!this.walletClient || !this.walletClient.account) {
      throw new Error("BaseUsdcAdapter write call requires config.privateKeyHex");
    }
    return this.walletClient as WalletClient<any, any, any> & { account: NonNullable<WalletClient["account"]> };
  }

  async transfer(params: TransferParams): Promise<{ txHash: string }> {
    const wc = this.requireWallet();
    const txHash = await wc.writeContract({
      address: this.tokenAddress,
      abi: ERC20_MIN_ABI,
      functionName: "transfer",
      args: [params.recipient as Address, params.amount],
      chain: wc.chain,
      account: wc.account,
    });
    return { txHash };
  }

  async openChannel(params: OpenChannelParams): Promise<{ channelId: string; txHash: string }> {
    const wc = this.requireWallet();
    const allowance = await this.publicClient.readContract({
      address: this.tokenAddress,
      abi: ERC20_MIN_ABI,
      functionName: "allowance",
      args: [wc.account.address, this.escrowAddress],
    });
    if (allowance < params.deposit) {
      const appHash = await wc.writeContract({
        address: this.tokenAddress,
        abi: ERC20_MIN_ABI,
        functionName: "approve",
        args: [this.escrowAddress, params.deposit],
        chain: wc.chain,
        account: wc.account,
      });
      await this.publicClient.waitForTransactionReceipt({ hash: appHash });
    }

    const rootHex = `0x${bytesToHex(params.rootHash)}` as Hex;
    const { request, result } = await this.publicClient.simulateContract({
      address: this.escrowAddress,
      abi: TAKT_HASHCHAIN_CHANNEL_ABI,
      functionName: "openChannel",
      args: [
        this.tokenAddress,
        params.recipient as Address,
        params.deposit,
        rootHex,
        params.maxSteps,
        params.unitPrice,
        BigInt(params.expiresAt),
      ],
      account: wc.account,
    });
    const txHash = await wc.writeContract({ ...request, account: wc.account, chain: wc.chain } as any);
    await this.publicClient.waitForTransactionReceipt({ hash: txHash });
    return { channelId: String(result), txHash };
  }

  async closeChannel(params: CloseChannelParams): Promise<{ txHash: string; settledAmount: bigint }> {
    const wc = this.requireWallet();
    const cidHex = (params.channelId.startsWith("0x") ? params.channelId : `0x${params.channelId}`) as Hex;
    const preimageHex = `0x${bytesToHex(params.finalPreimage)}` as Hex;
    const { request, result } = await this.publicClient.simulateContract({
      address: this.escrowAddress,
      abi: TAKT_HASHCHAIN_CHANNEL_ABI,
      functionName: "closeChannel",
      args: [cidHex, preimageHex, params.steps],
      account: wc.account,
    });
    const txHash = await wc.writeContract({ ...request, account: wc.account, chain: wc.chain } as any);
    await this.publicClient.waitForTransactionReceipt({ hash: txHash });
    return { txHash, settledAmount: BigInt(result[0]) };
  }

  async refundExpiredChannel(params: RefundChannelParams): Promise<{ txHash: string }> {
    const wc = this.requireWallet();
    const cidHex = (params.channelId.startsWith("0x") ? params.channelId : `0x${params.channelId}`) as Hex;
    const txHash = await wc.writeContract({
      address: this.escrowAddress,
      abi: TAKT_HASHCHAIN_CHANNEL_ABI,
      functionName: "refundExpiredChannel",
      args: [cidHex],
      chain: wc.chain,
      account: wc.account,
    });
    return { txHash };
  }
}
