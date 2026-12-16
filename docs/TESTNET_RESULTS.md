# TAKT Protocol Core 2.0 — Isolated 10-Logical-Node Testnet Results

> Executed via `cargo test --release -p takt-node --features testnet-experimental-rpc --test testnet_10_nodes -j 2 -- --nocapture` (and verified under default mainnet-safe features via `cargo test --workspace --release -j 2`) using **strictly synthetic keypairs, temporary directories, and `TESTNET_CHAIN_ID = 71401`**. Zero mainnet user balances or live keys were touched.

## 1. Topology (10 Logical Nodes)
- **3 Miner Nodes** (`miner-0`, `miner-1`, `miner-2`) — `PersistentChain` + `NodeShared`
- **3 Normal Full Nodes** (`full-0`, `full-1`, `full-2`) — `PersistentChain` + `NodeShared`
- **2 Light Clients** (`takt-light::HeaderChain` + `LightVerifier`)
- **1 Archive Node** (`archive-0`) — full history + V2 SMT state + snapshot exporter
- **1 Experimental Pruned Node** (`NodeSyncMode::Pruned`, `pruning_enabled = false` safety default, `StateSnapshot` / `SnapshotVerifier` / `RecoveryCheckpoint` verifier)

## 2. Scenarios Verified
1. **Transaction & Block Propagation:** 5 synthetic blocks mined (`10` ML-DSA-65 transfers/block = `50` txs total) and propagated across all 7 full-state nodes and both light clients; all nodes converged to identical `height = 5`, `tip_hash`, L1 `compute_state_root()`, and V2 `state_root_v2()`.
2. **Light Client Independent Verification:** Verified `AccountProof` against `CheckpointStore` local anchor via `verify_account_proof_local_trust`.
3. **Network Partition & Heaviest-Chain Reorg:** `miner-1` produced a competing 6-block branch with higher `cumulative_work`; on rejoin, `miner-0` and `archive-0` reorged cleanly to `fork_state.tip_hash` with matching V2 roots, intact Genesis hash, and exact `sum(balances) + total_burned == total_minted`.
4. **Restart & Atomic Recovery:** `archive-0` reopened cleanly; `write_atomic_checkpoint` + `recover_or_cleanup` removed stale `.tmp` corruption and recovered committed checkpoint.
5. **Mainnet Safety Gate:** Verified `NodeConfig { chain_id: 71400, experimental_core2_rpc: true }` forcibly disables experimental RPCs both via compile-time feature gate and runtime `MAINNET_CHAIN_ID` guard.

## 3. Observed Measurements (`--release`, `feat/core-2-release-candidate`)
| Metric | Measured Value |
|---|---|
| Total Synthetic Transfers Processed | `50` txs (across 5 mined blocks) |
| Mine + Apply 5 Blocks Time | `378 ms` |
| Effective TPS (incl. PoW mining at test difficulty) | `132.28 TPS` |
| Sync 6 Full Nodes + 2 Light Clients Time | `508 ms` |
| Archive Node Restart Time | `10 ms` |
| Synthetic Temp Disk Footprint (7 DBs + fork + gate) | `9,499,485 bytes` (`~9.06 MiB`) |
| OS Process Peak Working Set (`K32GetProcessMemoryInfo`) | `40,439,808 bytes` (`~38.57 MiB`) |
