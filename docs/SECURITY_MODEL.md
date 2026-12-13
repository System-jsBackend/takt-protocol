# Takt (TAKT) — Security Model & Decentralization Notes

**Version:** consensus v1.4 · **Scope:** `core/takt-core`, `core/takt-node`, Base bridge contracts
**Status:** engineering hardening complete for the items below; **no independent audit yet**.

---

## 1. Threat model (what we defend against)

| # | Adversary capability | Defence |
|---|---|---|
| T1 | Peer submits a block with a lowered `difficulty` field (free blocks) | `apply_block_at` requires `header.difficulty == expected` (recomputed by every node) |
| T2 | Miner rewinds timestamps to drive the retarget clock backwards | `median-time-past` (last 11 timestamps) + `MAX_FUTURE_BLOCK_DRIFT_SEC = 7200` |
| T3 | Peer feeds a long but cheap chain to eclipse a node | **Heaviest-chain fork choice** by `cumulative_work`; height alone is never decisive; reorg depth bound |
| T4 | Block header does not commit to its transactions | `header.tx_root` is recomputed from `block.txs` and must match |
| T5 | Oversized block / transaction / connection floods | `MAX_BLOCK_TXS = 200` (consensus), 64 KiB tx cap, 4 096 mempool cap, 8 MiB frame cap, 64 connections |
| T6 | Transaction never reaches the rest of the network (star topology) | Inbound txs and accepted blocks are **re-gossiped**; loops stop on `seen_txs` / already-applied blocks |
| T7 | Node stalls because an early `Hello` frame was lost | 10 s periodic `GetBlocks` sync ticker per connection |
| T8 | Anyone on localhost/LAN calls `takt_submitBlock` or `takt_faucet` | Optional `TAKT_RPC_ADMIN_TOKEN` (header `X-Takt-Admin-Token`); public gateway already allowlists methods |
| T9 | Browser CSRF against the RPC | CORS configurable via `TAKT_RPC_ALLOW_ORIGIN` (default `*` for the public explorer) |
| T10 | Miner seed leaks through `ps` / Task Manager | `--miner-seed-file` / `TAKT_MINER_SEED_FILE` |

Signature layer is unchanged: NIST FIPS 204 **ML-DSA-65**, canonical preimage
`TAKT1 || chain_id || tx_type || nonce || payload`, 32-byte Bech32m addresses.

## 2. Consensus invariants (v1.4)

1. **Sequential application only** – a block is applied iff `height == tip+1`, `prev_hash == tip_hash` and `chain_id` matches.
2. **Difficulty equality** – the header difficulty must equal the value the node itself derives from the retarget window. `next_difficulty` clamps the step to `[prev/2, 2·prev]`, floor `4`.
3. **Time rules** – non-genesis blocks need `timestamp ≥ median(last 11)`, `timestamp ≥ previous block timestamp`, and `timestamp ≤ local_now + 7200`. Equal timestamps are valid (several blocks per second are legitimate at low difficulty); rewinding below the median or below the previous block is rejected.
4. **Reward/burn accounting** – `reward_pulse` must equal `compute_block_reward_pulse(height)`; `burned_pulse` must equal the sum of per-tx burns (50% of each fee); `state_root` must match the recomputed state.
5. **Transaction integrity** – ML-DSA-65 signature, signer == payload sender/recipient as applicable, nonce equality, fee ≥ `BASE_TX_FEE_PULSE`, non-negative balances, channel hash-chain proofs.
6. **Block size** – at most 200 transactions; `tx_root` must commit to exactly those transactions.
7. **Work accounting** – every applied block adds its difficulty to `cumulative_work` (exposed as `totalWork` in `/health` and `takt_chainInfo`).

## 3. Fork choice / reorganisation

`NodeShared::accept_blocks` implements:

- **Direct extension**: contiguous batch with `prev_hash == tip_hash` → applied in order.
- **Fork**: common ancestor located by walking canonical block hashes; the new branch is replayed
  on a fresh `ChainState` rebuilt from genesis; the branch is adopted **only if**
  `new_state.cumulative_work > current.cumulative_work`.
- **Bounds**: branch must be contiguous, `first == ancestor+1`, and
  `tip - ancestor ≤ MAX_REORG_DEPTH (20 000)`.
- **Orphan handling**: transactions from the abandoned branch are re-inserted into the mempool
  (their `seen_txs` mark is cleared first) and re-gossiped.

Residual: there is no headers-first sync and no checkpoint/anchor mechanism, so a very deep
reorg would be expensive (bounded by the depth limit); a malicious peer can force at most one
reorg per heavier tip it can prove.

## 4. Network & DoS limits

| Control | Value | Where |
|---|---|---|
| Max concurrent P2P connections | 64 (inbound + outbound) | `p2p.rs::MAX_P2P_CONNECTIONS` |
| Max P2P frame | 8 MiB | `p2p.rs::MAX_FRAME_BYTES` |
| Periodic sync interval | 10 s | `p2p.rs` sync task |
| Mempool size | 4 096 txs | `constants.rs::MAX_MEMPOOL_TXS` |
| Max serialized tx | 64 KiB | `constants.rs::MAX_TX_BYTES` |
| Max txs per block | 200 | `constants.rs::MAX_BLOCK_TXS` |
| Reorg depth | 20 000 blocks | `takt-node::MAX_REORG_DEPTH` |
| Miner threads | 1..64 (`--threads`) | `main.rs`, `mine_one_block_with_threads` |

## 5. Key management

- Seeds are 32-byte hex. **Prefer** `TAKT_MINER_SEED_FILE` or `--miner-seed-file` so the seed never
  appears in process arguments. `TAKT_MINER_SEED_HEX` is still supported for compatibility.
- The node never logs the seed; it only prints the derived `takt1…` address.
- **Operator action still pending:** the VDS2 systemd unit passes `--miner-seed-hex`; migrate it to
  `--miner-seed-file` with `chmod 600`.
- `TAKT_RPC_ADMIN_TOKEN` gates `takt_submitBlock` and `takt_faucet`. The mining pool must send
  `X-Takt-Admin-Token` if the token is enabled on the node it submits to.

## 6. wTAKT bridge trust model (important)

`WrappedTakt` on Base (`0x3A13…4E53`) is a **12-decimal ERC-20 representation of TAKT**, not a
second asset:

- Supply is created only by `mintFromTaktL1` after a quorum of relayer ECDSA signatures over an
  `abi.encode` digest (cosign mode in `scripts/bridge-relayer.mts`).
- Anyone can burn wTAKT (`burnToTaktL1`); the relayer releases the matching TAKT from the L1 vault
  `takt164sy…rxjxrs`.
- `bridge-api.php?path=status` publishes `vaultReserveTakt`, `evmTotalSupplyTakt` and
  `backingRatioPct` (currently 1 000 / 1 000 / 100.00 %).

**Trust assumptions right now**

1. **Quorum = 1** — a single relayer EOA `0xfB11…6fF85` can authorise mints. This is the largest
   centralization point in the system.
2. No on-chain verification of ML-DSA-65 L1 transactions (EVM cannot cheaply verify FIPS 204), so
   the relayer is the notary. Vault accounting is published, not enforced by the contract.
3. No pause / relayer rotation / timelock governance on the contract.

Next milestones: 2-of-3 cosigners (the contract already supports `quorum`/relayer sets), timelock
for relayer changes, public mint/burn proofs, and a published reserve address list.

## 7. Known gaps (tracked outside this document)

- Independent audit of `takt-core`, `takt-node` and the bridge contracts.
- Public RPC gateway: rate-limit and abuse handling live in `labs/rpc.php`, not in the node.
- P2P peer discovery (PEX/DHT) is not implemented; bootnodes are configured manually.
- PoW is the project's own `TaktRxPoW`, **not RandomX** (older specs v1.1–v1.3 mention RandomX;
  treat those lines as historical).
- **Retarget liveness (observed 2026-12-14 00:53):** with the 2× upward clamp, a hashrate burst can
  push difficulty far above the sustainable hashrate. Blocks then stall and difficulty cannot fall
  without a new block. Mitigation today: keep an operator miner online (`TaktRescueMiner`). Planned
  v1.5 (must be rolled out to **every** node simultaneously): 1.25× up-clamp and long-gap emergency
  drop. Time-rule liveness (equal timestamps at low difficulty) is already handled: validators accept
  non-decreasing timestamps at/above the median, and the miner bumps its timestamp to the previous
  block when its clock lags.
- There is no hard supply cap by design: after the halving curve the chain pays a 0.3 TAKT/block
  tail emission plus 50% fee burn (Monero-style security budget).

## 8. Verifying a build

```bash
cd core
cargo test --workspace            # unit + integration (consensus, fork-choice, 2-hop gossip)
cargo build --release --bin takt-node
# optional, if rustfmt is installed in the toolchain:
cargo fmt --all -- --check
```

Manual checks against a live node:

```bash
curl -s http://127.0.0.1:19400/health
curl -s -X POST http://127.0.0.1:19400/rpc \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"takt_chainInfo","params":[]}'
```

## 9. Reporting a vulnerability

Use GitHub Security Advisories on `System-jsBackend/takt-protocol` or the contact on
<https://labs.aifast.com.tr/>. Please do not open a public issue for consensus or bridge bugs;
`SECURITY.md` describes the responsible-disclosure process.
