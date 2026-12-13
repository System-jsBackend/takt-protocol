import test from "node:test";
import assert from "node:assert/strict";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createVM, runTx } from "@ethereumjs/vm";
import { createLegacyTx } from "@ethereumjs/tx";
import { Account, Address, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { encodeDeployData, encodeFunctionData, decodeFunctionResult, keccak256, encodeAbiParameters, parseAbiParameters, toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { HashChain } from "@takt/hashchain";
import { compileContracts } from "../src/compile.js";

const compiled = compileContracts();

async function setupVmAccount(vm: Awaited<ReturnType<typeof createVM>>, pkHex: `0x${string}`) {
  const acc = privateKeyToAccount(pkHex);
  const addr = new Address(hexToBytes(acc.address));
  const account = await vm.stateManager.getAccount(addr) ?? new Account();
  account.balance = 10n ** 21n;
  await vm.stateManager.putAccount(addr, account);
  return { acc, addr, keyBytes: hexToBytes(pkHex) };
}

async function sendTx(
  vm: Awaited<ReturnType<typeof createVM>>,
  sender: { addr: Address; keyBytes: Uint8Array },
  data: `0x${string}`,
  to?: `0x${string}`,
  timestamp = 1_700_000_000n
) {
  const account = await vm.stateManager.getAccount(sender.addr);
  const nonce = account?.nonce ?? 0n;
  const tx = createLegacyTx(
    {
      nonce,
      gasPrice: 1_000_000_000n,
      gasLimit: 6_000_000n,
      to: to ? new Address(hexToBytes(to)) : undefined,
      value: 0n,
      data: hexToBytes(data),
    },
    { common: vm.common }
  );
  const signed = tx.sign(sender.keyBytes);
  const res = await runTx(vm, {
    tx: signed,
    block: {
      common: vm.common,
      header: {
        number: 1n,
        timestamp,
        gasLimit: 30_000_000n,
        coinbase: sender.addr,
        difficulty: 1n,
        baseFeePerGas: 0n,
        getSenderAddress: () => sender.addr,
      } as never,
    } as never,
    skipBalance: false,
  });
  if (res.execResult.exceptionError) {
    throw new Error(`EVM revert: ${res.execResult.exceptionError.error}`);
  }
  return res;
}

test("WrappedTakt (wTAKT) enforces 2-of-3 quorum mint, replay guard, and burnToTaktL1", async () => {
  const common = createCustomCommon({ chainId: 84532 }, Mainnet, { hardfork: Hardfork.Paris });
  const vm = await createVM({ common });

  const r1 = await setupVmAccount(vm, "0x1111111111111111111111111111111111111111111111111111111111111111");
  const r2 = await setupVmAccount(vm, "0x2222222222222222222222222222222222222222222222222222222222222222");
  const r3 = await setupVmAccount(vm, "0x3333333333333333333333333333333333333333333333333333333333333333");
  const relayers = [r1, r2, r3].sort((a, b) => (a.acc.address.toLowerCase() < b.acc.address.toLowerCase() ? -1 : 1));
  const user = await setupVmAccount(vm, "0x4444444444444444444444444444444444444444444444444444444444444444");

  const deployData = encodeDeployData({
    abi: compiled.WrappedTakt.abi,
    bytecode: compiled.WrappedTakt.bytecode,
    args: [relayers.map((r) => r.acc.address), 2n],
  });
  const deployRes = await sendTx(vm, user, deployData);
  const wTaktAddr = `0x${bytesToHex(deployRes.createdAddress!.bytes).slice(2)}` as `0x${string}`;

  const l1TxHash = keccak256(toHex("takt-l1-lock-tx-001"));
  const amountPulse = 5_000_000_000_000n; // 5 wTAKT (12 decimals)
  const payloadHash = keccak256(
    encodeAbiParameters(
      parseAbiParameters("string, uint256, address, address, uint256, bytes32"),
      ["TAKT_BRIDGE_MINT_V1", 84532n, wTaktAddr, user.acc.address, amountPulse, l1TxHash]
    )
  );

  const sig0 = await relayers[0].acc.signMessage({ message: { raw: hexToBytes(payloadHash) } });
  const sig1 = await relayers[1].acc.signMessage({ message: { raw: hexToBytes(payloadHash) } });

  const mintData = encodeFunctionData({
    abi: compiled.WrappedTakt.abi,
    functionName: "mintFromTaktL1",
    args: [user.acc.address, amountPulse, l1TxHash, [sig0, sig1]],
  });
  await sendTx(vm, user, mintData, wTaktAddr);

  // Check balanceOf == 5 TAKT in pulse
  const balCall = await vm.evm.runCall({
    to: new Address(hexToBytes(wTaktAddr)),
    data: hexToBytes(encodeFunctionData({ abi: compiled.WrappedTakt.abi, functionName: "balanceOf", args: [user.acc.address] })),
  });
  const bal = decodeFunctionResult({
    abi: compiled.WrappedTakt.abi,
    functionName: "balanceOf",
    data: `0x${Buffer.from(balCall.execResult.returnValue).toString("hex")}`,
  });
  assert.equal(bal, amountPulse);

  // Replay with same l1TxHash must revert
  await assert.rejects(() => sendTx(vm, user, mintData, wTaktAddr));

  // Trustless burnToTaktL1 reduces supply
  const recipientHash32 = keccak256(toHex("takt1-recipient"));
  const burnData = encodeFunctionData({
    abi: compiled.WrappedTakt.abi,
    functionName: "burnToTaktL1",
    args: [2_000_000_000_000n, recipientHash32, "takt1example"],
  });
  await sendTx(vm, user, burnData, wTaktAddr);

  const supplyCall = await vm.evm.runCall({
    to: new Address(hexToBytes(wTaktAddr)),
    data: hexToBytes(encodeFunctionData({ abi: compiled.WrappedTakt.abi, functionName: "totalSupply" })),
  });
  const supply = decodeFunctionResult({
    abi: compiled.WrappedTakt.abi,
    functionName: "totalSupply",
    data: `0x${Buffer.from(supplyCall.execResult.returnValue).toString("hex")}`,
  });
  assert.equal(supply, 3_000_000_000_000n);
});

test("TaktHashchainChannel settles 50-step @takt/hashchain stream and refunds atomic change", async () => {
  const common = createCustomCommon({ chainId: 84532 }, Mainnet, { hardfork: Hardfork.Paris });
  const vm = await createVM({ common });

  const sender = await setupVmAccount(vm, "0x5555555555555555555555555555555555555555555555555555555555555555");
  const recipient = await setupVmAccount(vm, "0x6666666666666666666666666666666666666666666666666666666666666666");

  // Deploy MockUSDC (6 decimals) + TaktHashchainChannel
  const erc20Res = await sendTx(
    vm,
    sender,
    encodeDeployData({ abi: compiled.MockERC20.abi, bytecode: compiled.MockERC20.bytecode, args: ["Mock USDC", "USDC", 6] })
  );
  const usdcAddr = `0x${bytesToHex(erc20Res.createdAddress!.bytes).slice(2)}` as `0x${string}`;

  const chRes = await sendTx(
    vm,
    sender,
    encodeDeployData({ abi: compiled.TaktHashchainChannel.abi, bytecode: compiled.TaktHashchainChannel.bytecode, args: [] })
  );
  const escrowAddr = `0x${bytesToHex(chRes.createdAddress!.bytes).slice(2)}` as `0x${string}`;

  // Mint 100 USDC & approve escrow
  await sendTx(
    vm,
    sender,
    encodeFunctionData({ abi: compiled.MockERC20.abi, functionName: "mint", args: [sender.acc.address, 100_000_000n] }),
    usdcAddr
  );
  await sendTx(
    vm,
    sender,
    encodeFunctionData({ abi: compiled.MockERC20.abi, functionName: "approve", args: [escrowAddr, 100_000_000n] }),
    usdcAddr
  );

  // Build 100-step keccak_256 hash chain using @takt/hashchain; use 50 steps in settlement
  const hc = HashChain.generate(100, new Uint8Array(32).fill(0x21));
  const rootHex = `0x${hc.getRootHex()}` as `0x${string}`;
  const preimage50Hex = `0x${hc.getPreimageHex(50)}` as `0x${string}`;

  const openRes = await sendTx(
    vm,
    sender,
    encodeFunctionData({
      abi: compiled.TaktHashchainChannel.abi,
      functionName: "openChannel",
      args: [usdcAddr, recipient.acc.address, 10_000_000n, rootHex, 100, 100_000n, 1_800_000_000n],
    }),
    escrowAddr,
    1_700_000_000n
  );

  const channelId = decodeFunctionResult({
    abi: compiled.TaktHashchainChannel.abi,
    functionName: "openChannel",
    data: `0x${Buffer.from(openRes.execResult.returnValue).toString("hex")}`,
  }) as `0x${string}`;

  // Front-run attempt by sender must revert (only recipient can close)
  await assert.rejects(() =>
    sendTx(
      vm,
      sender,
      encodeFunctionData({
        abi: compiled.TaktHashchainChannel.abi,
        functionName: "closeChannel",
        args: [channelId, preimage50Hex, 50],
      }),
      escrowAddr
    )
  );

  // Recipient settles step 50 -> 5,000,000 settled, 5,000,000 change refunded to sender
  await sendTx(
    vm,
    recipient,
    encodeFunctionData({
      abi: compiled.TaktHashchainChannel.abi,
      functionName: "closeChannel",
      args: [channelId, preimage50Hex, 50],
    }),
    escrowAddr
  );

  const recCall = await vm.evm.runCall({
    to: new Address(hexToBytes(usdcAddr)),
    data: hexToBytes(encodeFunctionData({ abi: compiled.MockERC20.abi, functionName: "balanceOf", args: [recipient.acc.address] })),
  });
  const recBal = decodeFunctionResult({
    abi: compiled.MockERC20.abi,
    functionName: "balanceOf",
    data: `0x${Buffer.from(recCall.execResult.returnValue).toString("hex")}`,
  });
  assert.equal(recBal, 5_000_000n);

  const sndCall = await vm.evm.runCall({
    to: new Address(hexToBytes(usdcAddr)),
    data: hexToBytes(encodeFunctionData({ abi: compiled.MockERC20.abi, functionName: "balanceOf", args: [sender.acc.address] })),
  });
  const sndBal = decodeFunctionResult({
    abi: compiled.MockERC20.abi,
    functionName: "balanceOf",
    data: `0x${Buffer.from(sndCall.execResult.returnValue).toString("hex")}`,
  });
  assert.equal(sndBal, 95_000_000n);
});
