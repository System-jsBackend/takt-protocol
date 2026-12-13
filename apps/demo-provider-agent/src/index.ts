import http from "node:http";
import { hexToBytes } from "@takt/hashchain";
import {
  encodeCloseChannelBinary,
  signMessage,
  type SettlementAdapter,
  type TaktWallet,
} from "@takt/settlement-adapter";
import { Takt402Verifier, withTakt402, type Takt402Config } from "takt402";

export interface ProviderServerHandle {
  url: string;
  verifier: Takt402Verifier;
  settleChannel(channelId: string): Promise<{ txHash: string; settledAmount: bigint }>;
  close(): Promise<void>;
}

/**
 * Starts an AI Provider Agent HTTP server protected by takt402.
 */
export async function startProviderAgent(
  adapter: SettlementAdapter,
  providerWallet: TaktWallet,
  unitPrice: bigint,
  minChannelDeposit: bigint
): Promise<ProviderServerHandle> {
  const cfg: Takt402Config = {
    recipient: providerWallet.address,
    unitPrice,
    minChannelDeposit,
    rails: ["takt-l1", "base-usdc"],
  };
  const verifier = new Takt402Verifier(adapter, cfg);

  const server = http.createServer(
    withTakt402(verifier, cfg, async (_req, res, payment) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          provider: providerWallet.address,
          chunkIndex: payment.step,
          payload: `AI-inference-chunk-#${payment.step}`,
          earnedPulse: payment.earnedTotal?.toString(),
        })
      );
    })
  );

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };

  return {
    url: `http://127.0.0.1:${addr.port}/ai/infer`,
    verifier,
    async settleChannel(channelId: string) {
      const state = verifier.getChannelState(channelId);
      if (!state || !state.latestPreimage || state.currentStep < 1) {
        throw new Error(`No settled chunks on channel ${channelId}`);
      }
      const nonce = await adapter.getNonce(providerWallet.address);
      const msg = encodeCloseChannelBinary({
        chainId: adapter.chainId,
        nonce,
        channelId: hexToBytes(channelId),
        finalPreimage: state.latestPreimage,
        steps: state.currentStep,
      });
      const sig = signMessage(msg, providerWallet.secretKey);
      return adapter.closeChannel({
        chainId: adapter.chainId,
        nonce,
        channelId,
        finalPreimage: state.latestPreimage,
        steps: state.currentStep,
        auth: { publicKey: providerWallet.publicKey, signature: sig },
      });
    },
    async close() {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
    },
  };
}
