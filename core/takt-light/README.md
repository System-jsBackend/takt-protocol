# `takt-light` — Takt Protocol Core 2.0 Light Client & Verifier (Phase 2)

> **Experimental Notice:** Core 2.0 `ExperimentalStateRootV2` commitments are **not** yet bound to L1 consensus. Every verification verdict produced by `takt-light` sets `experimental: true`. Existing L1 consensus rules (`constants.rs`, `pow.rs`, `state.rs`, `wire.rs`, `crypto.rs`) remain untouched.

## Capabilities

1. **Independent Local Merkle Proof Verification (`LightVerifier`)**
   - Verifies `takt_state_tree::AccountProof` (both membership and non-membership) against an independently trusted `ExperimentalStateRootV2`.
   - Implements `takt_core::core2::StateProofVerifier`.
   - **Strict Trust Policy:** Rejects any root with `TrustedRootSource::UntrustedRpc` by default (`LightClientError::UntrustedRootSource`), unless the caller explicitly constructs `LightVerifier::new_unsafe_allow_untrusted()` (which sets `trusted_root_used: false` and emits an unsafe override warning).

2. **Block Header Verification (`HeaderChain`)**
   - Verifies `BlockHeader` linkage (`height == prev.height + 1`, `prev_hash == prev.block_hash_hex()`, `chain_id`).
   - Verifies `TaktRxPoW` (`header.pow_hash()`, `hash_meets_difficulty`).
   - Enforces L1 `effective_difficulty` (including v1.5 time-decay safeguard) and `next_difficulty` LWMA retargeting.
   - Enforces L1 timestamp rules: monotonic relative to parent, Median-Time-Past (MTP over `MEDIAN_TIME_PAST_WINDOW = 11`), and `MAX_FUTURE_BLOCK_DRIFT_SEC = 7_200` against an explicit `now_secs: u64` parameter.

3. **Cumulative Work & Heaviest-Chain Fork Choice**
   - Tracks `cumulative_work: u128` (`Σ difficulty`) across all verified header branches.
   - Selects the canonical tip strictly by **highest cumulative work** (cumulative work wins over block height alone).
   - Supports automatic reorg switching when a heavier fork arrives.

4. **Trusted Root & Checkpoint Architecture (`CheckpointStore`)**
   - Implements `takt_core::core2::HeaderTrustAnchor` keyed by `(height, block_hash)`.
   - Rejects `TrustedRootSource::UntrustedRpc` on insertion.
   - `HeaderChain` also implements `HeaderTrustAnchor` for V2 roots anchored to verified canonical headers (`TrustedRootSource::VerifiedHeaderChain`).

5. **Compact Block Support (`CompactBlock`)**
   - Carries `header`, `block_hash`, `tx_ids`, `compact_txs` (stripping ML-DSA-65 public keys and signatures), and optional `experimental_v2_root`.
   - Deterministically verifies `tx_root` against `header.tx_root` using L1's SHA3-256 `tx_root` rule (`TAKT_EMPTY_TXS` for empty blocks, concatenated `tx_id`s otherwise).

## Android & WASM Compatibility Evaluation

### `aarch64-linux-android` (Ready)
- `takt-light` core verification has **zero** `std::fs`, OS-thread, or async runtime (`tokio`) dependencies.
- All PoW, difficulty, timestamp, and Merkle proof arithmetic is integer-only (`u64`/`u128`), guaranteeing bit-identical determinism across `x86_64` and `aarch64`.
- Ready for direct FFI / JNI integration (e.g. `cargo ndk -t arm64-v8a build`).

### `wasm32-unknown-unknown` (Ready with `takt-state-tree` `rayon` caveat)
- `takt-light` avoids `std::time::SystemTime::now()` in core verification by accepting `now_secs: u64` explicitly, and uses no filesystem or OS-thread APIs.
- **Dependency note:** `takt-state-tree` depends on `rayon = "=1.10.0"` for parallel tree construction. On `wasm32-unknown-unknown`, `rayon` requires either `wasm-bindgen-rayon` (with Web Workers + `SharedArrayBuffer`) or a single-threaded fallback feature in `takt-state-tree` for proof-only browser builds.
- `takt-core` pulls `fips204`/`rand` (`getrandom`), which requires enabling the `js` feature on `getrandom` when targeting browser WASM.
