# TAKT Protocol Core 2.0 — Mainnet Migration Requirements (`NO-GO` for Mainnet Cutover Today)

> **CRITICAL:** Live Mainnet (`MAINNET_CHAIN_ID = 71400`), Genesis, existing balances, emission, PoW, bridge fees, and `wTAKT` contract are **100% untouched** on `feat/core-2-release-candidate`. No automated Mainnet deployment or `main` merge is permitted.

## Prerequisites Before Any Mainnet Core 2.0 Activation
1. **Isolated Testnet Soak (Minimum 14+ Days):** Run `takt-node` built with `testnet-experimental-rpc` on public Testnet (`71401`) across >=10 independent nodes, verifying V2 SMT parity, reorgs, and `takt30_*` / `takt_*Snapshot*` RPC stability.
2. **RISC Zero Guest ELF & Reproducible Verifier (`takt-fold`):** Compile `core/takt-fold/risc0-guest` on an isolated Linux/WSL2 CI runner (`cargo risczero build`), pin deterministic `ImageID`, and verify `RISC0_DEV_MODE=0` end-to-end receipt checks before enabling trustless pruning (`takt-pruning`).
3. **Zero-Knowledge Confidentiality Backend (`takt-shield`):** Replace `ConfidentialCommitmentBackend` (`IS_ZERO_KNOWLEDGE = false`) with a verified post-quantum or formally audited ZK range/balance circuit before migrating shielded transfers beyond isolated testnets.
4. **Target Matrix Compilation in CI:** Verify `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-gnu`, `aarch64-linux-android`, and `wasm32-unknown-unknown` builds in automated CI.
5. **Emission Governance (Optional Hard Fork Only):** If community/governance elects to adopt **Model F** (`2 TAKT` start, 2-year smooth exponential decay, `0.10 TAKT` tail, 35/65 90-day vesting) from `docs/ECONOMIC_RECOMMENDATION.md`, implement height-gated activation cleanly without altering historical block validation.
6. **Snapshot Checkpoints & Rollback Dry-Run:** Capture pre-upgrade `sled` backups and test `scripts/release/rollback-node.ps1` before touching any production operator host.
