# `takt-fold` — Core 2.0 Phase 5 (Experimental State-Transition Proof & Folding)

> **Experimental / Non-Consensus:** `takt-fold` is strictly non-consensus and does not alter L1 block validation, PoW, or state rules in `takt-core`.

## 1. Architecture & 11-Field Public Input Binding

Every proof and folded bundle in `takt-fold` binds all 11 fields in `TransitionPublicInputs` via a domain-separated SHA3-256 digest (`TAKT_FOLD_PUBLIC_INPUTS_V1`):

1. `chain_id` (`u64`)
2. `protocol_version` (`u32`)
3. `previous_state_root` (`[u8; 32]`)
4. `next_state_root` (`[u8; 32]`)
5. `previous_block_hash` (`[u8; 32]`)
6. `block_hash` (`[u8; 32]`)
7. `block_height` (`u64`)
8. `tx_commitment` (`[u8; 32]`)
9. `total_minted` (`u128`)
10. `total_burned` (`u128`)
11. `rules_hash` (`[u8; 32]`)

## 2. Backends & Honest Cryptographic Guarantees

| Backend | `IS_CRYPTOGRAPHIC_ZK_STARK` | `IS_RECURSIVE_STARK` | Status |
|---|---|---|---|
| `DeterministicTransitionBackend` | `false` | `false` | Active (deterministic re-execution + SMT + ML-DSA-65 + supply conservation) |
| `Risc0ExperimentalAdapter` | `true` | `true` | Production-disabled (`MissingToolchain` until RISC0 ELF is provisioned) |

- **`DeterministicTransitionBackend`** is **not** a zero-knowledge or succinct proof system. Its `RecursiveProofBundle` uses a deterministic SHA3-256 `fold_chain_digest` over consecutive verified `StateTransitionOutput`s and re-verifies every step's SMT membership, ML-DSA-65 signatures, nonce/balance rules, supply conservation, and `next_state_root`. A hash chain is **never** claimed to be a recursive STARK.
- **`Risc0AdapterConfig`** defaults to `production_mode: true`, `allow_dev_mode: false`, `production_enabled: false`. Any proof flagged with `dev_mode: true` (`RISC0_DEV_MODE`) is unconditionally rejected in production mode with `FoldError::DevModeRejectedInProduction`.

## 3. RISC Zero Guest Crate & Host Toolchain Status (`BLOCKED` on Windows)

Toolchain check on this Windows (`x86_64-pc-windows-gnu`) host confirmed `cargo-risczero` and `rzup` are **not installed** (real ELF receipt generation is **BLOCKED** on this host):

- Missing CLI / toolchain: `rzup` (not installed), `cargo-risczero` (`cargo risczero --version` -> `error: no such command: risczero`)
- Missing guest target: `riscv32im-risc0-zkvm-elf` (`rustup target list --installed` -> `x86_64-pc-windows-gnu` only)
- Guest source ready: [`risc0-guest/`](./risc0-guest/Cargo.toml) (`takt-fold-risc0-guest`) reads `GuestBatchInput`, verifies prior SMT membership, ML-DSA-65 transfer authorization, balance/nonce rules, supply conservation, post SMT state root, and consecutive chaining, and commits `StateTransitionJournal` via `risc0_zkvm::guest::env::commit`.
- Host integration: `risc0-zkvm` is intentionally **not** added as a broken default dependency in `core/takt-fold/Cargo.toml`; `Risc0AdapterConfig` holds `guest_elf_path: None` and `expected_image_id_hex: None` until built on Linux/WSL2.

See [`METHODS_IMAGE_ID_SPEC.md`](./METHODS_IMAGE_ID_SPEC.md) for the exact Windows host report, `StateTransitionJournal` layout, and isolated Linux / WSL2 build & `RISC0_DEV_MODE=0` verification steps.

## 4. ML-DSA-65 zkVM Verification Cost Analysis & Post-Quantum Assumptions

### zkVM Cycle Cost for ML-DSA-65 (FIPS 204)
- **Key & Signature Sizes:** Public key = `1,952` bytes, Secret key = `4,032` bytes, Signature = `3,309` bytes (`takt_core::constants`).
- **Per-Signature Verification Work:**
  - Keccak-f[1600] / SHAKE256 & SHAKE128 sponge absorption/squeezing for `tr = H(pk)`, `mu = H(tr || M)`, challenge polynomial `c` (`SampleInBall`), and `w'_Approx` commitment hashing.
  - Polynomial arithmetic & NTT over $\mathbb{Z}_q$ ($q = 8,380,417$) for $6 \times 5$ matrix-vector multiplication ($A \cdot z - c \cdot t_1 \cdot 2^d$) and hint unpacking.
  - **Estimated RISC0 RV32IM Cycles:** ~1.5M–3.0M cycles per ML-DSA-65 signature without custom Keccak/NTT precompiles (~400k–800k cycles with Keccak precompiles).
  - **Block Scaling:** A 100-tx block requires ~40M–300M zkVM cycles for ML-DSA-65 verification alone, plus SHA3-256 Sparse Merkle Tree path verification for each touched account.

### Non-Post-Quantum Assumptions
- **L1 & Inner STARK:** ML-DSA-65 (FIPS 204, Module-LWE/SIS) and SHA3-256 / FRI-based STARK receipts (using hash commitments) are post-quantum-plausible.
- **Groth16 SNARK Wrapping Caveat:** When RISC Zero receipts are compressed into a constant-size (~256-byte) Groth16 proof over BN254 for compact on-chain/light-client verification, that outer Groth16 wrapper relies on **elliptic-curve pairing / discrete-logarithm assumptions (BN254)**, which are **NOT post-quantum** (vulnerable to Shor's algorithm).
- **Mitigation:** Systems requiring end-to-end post-quantum soundness must verify raw FRI STARK receipts (~200–500 KB) or a future lattice/hash-based folding scheme rather than BN254 Groth16 wrappers.
