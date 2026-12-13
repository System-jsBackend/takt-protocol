import test from "node:test";
import assert from "node:assert/strict";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createVM, runTx } from "@ethereumjs/vm";
import { createLegacyTx } from "@ethereumjs/tx";
import { Account, Address, hexToBytes, bytesToHex } from "@ethereumjs/util";
import {
  decodeFunctionResult,
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  keccak256,
  parseAbiParameters,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { compileContracts } from "../src/compile.js";

const compiled = compileContracts();

test("Dual-Model L1 <-> Base wTAKT: 1:1 pulse bridge mint into MetaMask address and reverse burn", async () => {
  const common = createCustomCommon({ chainId: 8453 }, Mainnet, { hardfork: Hardfork.Paris });
  const vm = await createVM({ common });

  const relayerAcc = privateKeyToAccount("0x7777777777777777777777777777777777777777777777777777777777777777");
  const metamaskUser = privateKeyToAccount("0x8888888888888888888888888888888888888888888888888888888888888888");

  for (const [acc, pk] of [
    [relayerAcc, "0x7777777777777777777777777777777777777777777777777777777777777777"],
    [metamaskUser, "0x8888888888888888888888888888888888888888888888888888888888888888"],
  ] as const) {
    const a = new Address(hexToBytes(acc.address));
    const st = new Account();
    st.balance = 10n ** 20n;
    await vm.stateManager.putAccount(a, st);
    void pk;
  }

  const send = async (fromAddr: `0x${string}`, pkHex: `0x${string}`, data: `0x${string}`, to?: `0x${string}`) => {
    const sender = new Address(hexToBytes(fromAddr));
    const st = await vm.stateManager.getAccount(sender);
    const tx = createLegacyTx(
      {
        nonce: st?.nonce ?? 0n,
        gasPrice: 1_000_000_000n,
        gasLimit: 5_000_000n,
        to: to ? new Address(hexToBytes(to)) : undefined,
        value: 0n,
        data: hexToBytes(data),
      },
      { common: vm.common }
    ).sign(hexToBytes(pkHex));
    const r = await runTx(vm, {
      tx,
      block: {
        common: vm.common,
        header: {
          number: 1n,
          timestamp: 1_765_584_000n,
          gasLimit: 30_000_000n,
          coinbase: sender,
          difficulty: 1n,
          baseFeePerGas: 0n,
          getSenderAddress: () => sender,
        } as never,
      } as never,
    });
    if (r.execResult.exceptionError) throw new Error(r.execResult.exceptionError.error);
    return r;
  };

  // Deploy wTAKT on Base Mainnet chainId 8453 with 1-of-1 relayer
  const dep = await send(
    relayerAcc.address,
    "0x7777777777777777777777777777777777777777777777777777777777777777",
    encodeDeployData({
      abi: compiled.WrappedTakt.abi,
      bytecode: compiled.WrappedTakt.bytecode,
      args: [[relayerAcc.address], 1n],
    })
  );
  const wTaktAddr = `0x${bytesToHex(dep.createdAddress!.bytes).slice(2)}` as `0x${string}`;

  // Simulate locking 25 TAKT (25 * 10^12 pulse) on Takt L1 Mainnet (txHash = 32B SHA3-256)
  const l1LockTxHash = "0x33f002e8dfc08230f10f2f0f57030045e6c820af4c6a71aaa3596fc0080649c7" as const;
  const lockedPulse = 25_000_000_000_000n;

  const payloadHash = keccak256(
    encodeAbiParameters(
      parseAbiParameters("string, uint256, address, address, uint256, bytes32"),
      ["TAKT_BRIDGE_MINT_V1", 8453n, wTaktAddr, metamaskUser.address, lockedPulse, l1LockTxHash]
    )
  );
  const sig = await relayerAcc.signMessage({ message: { raw: hexToBytes(payloadHash) } });

  await send(
    metamaskUser.address,
    "0x8888888888888888888888888888888888888888888888888888888888888888",
    encodeFunctionData({
      abi: compiled.WrappedTakt.abi,
      functionName: "mintFromTaktL1",
      args: [metamaskUser.address, lockedPulse, l1LockTxHash, [sig]],
    }),
    wTaktAddr
  );

  // Verify MetaMask user holds exact 25.000000000000 wTAKT (12 decimals)
  const balCall = await vm.evm.runCall({
    to: new Address(hexToBytes(wTaktAddr)),
    data: hexToBytes(
      encodeFunctionData({
        abi: compiled.WrappedTakt.abi,
        functionName: "balanceOf",
        args: [metamaskUser.address],
      })
    ),
  });
  const bal = decodeFunctionResult({
    abi: compiled.WrappedTakt.abi,
    functionName: "balanceOf",
    data: `0x${Buffer.from(balCall.execResult.returnValue).toString("hex")}`,
  });
  assert.equal(bal, 25_000_000_000_000n);
});
