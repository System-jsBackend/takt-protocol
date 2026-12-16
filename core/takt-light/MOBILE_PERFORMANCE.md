# `takt-light` Mobile & WASM Performance Report

> Measured on Windows `x86_64-pc-windows-gnu` (`--release`, `opt-level=3`, `takt-light` 1.4.0).

## 1. Measured Footprint & Latency (`test_light_client_measurements`)
| Metric | Value | Notes |
|---|---|---|
| Raw Merkle Proof Size | `168 bytes` | Compact compiled SMT proof (`CompiledMerkleProof`) |
| Serialized `AccountProof` JSON | `1,178 bytes` | Full JSON RPC payload with root & supply metadata |
| `HeaderNode` Struct Size | `480 bytes` | Per tracked header in `HeaderChain` |
| `TaktRxPoW` Scratchpad | `262,144 bytes` (`256 KiB`) | Fixed integer scratchpad for PoW verification |
| Estimated Verifier Working Allocation | `264,282 bytes` (`~258 KiB`) | `2 * HeaderNode + scratchpad + proof JSON` |
| OS Process Peak RAM (`K32GetProcessMemoryInfo`) | `5,853,184 bytes` (`5.58 MiB`) | Real Windows `PeakWorkingSetSize` including test runner + 64-account SMT test fixture |
| Account Proof Verify Time | `37 µs` | `LightVerifier::verify_account_proof_with_anchor` |
| Header PoW + Linkage Verify Time | `146 µs` | `HeaderChain::verify_and_insert_header` |

## 2. Target Compilation Check (Honest Host Status)
- **Installed rustup target:** `x86_64-pc-windows-gnu` (verified via `rustup target list --installed`).
- **`wasm32-unknown-unknown`:** Target not installed on this host (`rustup target add wasm32-unknown-unknown` required in CI). `takt-light::verifier` has zero `std::fs`, async runtime, or OS thread calls, and exposes `LightVerifier::verify_account_proof_single_thread(...)` as a single-thread verification entry point. Note that `takt-state-tree` pulls `rayon` unless built behind a future non-rayon feature gate, so full WASM linking requires `wasm-bindgen-rayon` or disabling `rayon` for proof-only builds.
- **`aarch64-linux-android`:** Target + Android NDK linker (`aarch64-linux-android-clang`) not installed on this host. `K32GetProcessMemoryInfo` in `measure_process_peak_ram_bytes()` is gated under `#[cfg(target_os = "windows")]` and Linux `/proc/self/status` under `#[cfg(target_os = "linux")]`, returning `None` cleanly on unsupported targets without breaking mobile builds.

## 3. V2 State Root Trust Model
- `LightVerifier::verify_account_proof_local_trust(...)` ignores any `TrustedRootSource` label claimed by an untrusted RPC response and resolves trust **strictly locally** via `HeaderTrustAnchor` (`CheckpointStore` or verified `HeaderChain`). If the local store lacks `(height, block_hash)`, it forces `TrustedRootSource::UntrustedRpc` and rejects verification by default.
