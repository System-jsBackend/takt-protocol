export type RailId = "takt-l1" | "base-usdc";

export interface TaktWallet {
  address: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface SignedPayload {
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export interface TransferParams {
  chainId?: bigint;
  nonce: bigint;
  sender: string;
  recipient: string;
  amount: bigint;
  fee?: bigint;
  auth: SignedPayload;
}

export interface OpenChannelParams {
  chainId?: bigint;
  nonce: bigint;
  sender: string;
  recipient: string;
  deposit: bigint;
  rootHash: Uint8Array; // h_0 (32 bytes)
  maxSteps: number;
  unitPrice: bigint; // pulse per step
  expiresAt: number; // Unix timestamp (seconds)
  fee?: bigint;
  auth: SignedPayload;
}

export interface CloseChannelParams {
  chainId?: bigint;
  nonce: bigint;
  channelId: string;
  finalPreimage: Uint8Array; // h_k (32 bytes)
  steps: number; // k
  fee?: bigint;
  auth: SignedPayload;
}

export interface RefundChannelParams {
  chainId?: bigint;
  nonce: bigint;
  channelId: string;
  fee?: bigint;
  auth: SignedPayload;
}

export interface ChannelRecord {
  channelId: string;
  sender: string;
  recipient: string;
  deposit: bigint;
  rootHashHex: string;
  maxSteps: number;
  unitPrice: bigint;
  expiresAt: number;
  status: "OPEN" | "CLOSED" | "REFUNDED";
  settledAmount: bigint;
  stepsSettled: number;
}

export interface SettlementAdapter {
  readonly railId: RailId;
  readonly chainId: bigint;
  createWallet(): Promise<TaktWallet>;
  getBalance(address: string): Promise<bigint>;
  getNonce(address: string): Promise<bigint>;
  getChannel(channelId: string): Promise<ChannelRecord | null>;
  transfer(params: TransferParams): Promise<{ txHash: string }>;
  openChannel(params: OpenChannelParams): Promise<{ channelId: string; txHash: string }>;
  closeChannel(params: CloseChannelParams): Promise<{ txHash: string; settledAmount: bigint }>;
  refundExpiredChannel(params: RefundChannelParams): Promise<{ txHash: string }>;
}
