# `takt-shield` — TAKT Protocol Core 2.0 (Phase 3)

**Status:** Experimental, non-consensus, isolated testnet/sandbox prototype.

`takt-shield` implements the Phase 3 shielded transfer prototype for TAKT Core 2.0. It is strictly isolated from L1 consensus and explicitly rejects `MAINNET_CHAIN_ID` (`71400`), allowing execution only on `TESTNET_CHAIN_ID` (`71401`) or custom sandbox chain IDs.

## Architecture

- **Note & Commitment Model (`note.rs`)**:
  - `Note { owner_pk_hash, value_pulse, rcm, memo }` with `MAX_MEMO_LEN = 512`.
  - Domain-separated SHA3-256 `NoteCommitment` (`TAKT_SHIELD_V1:NOTE_CM:`).
- **Nullifier & Double-Spend Prevention (`keys.rs`, `pool.rs`)**:
  - `Nullifier` derived deterministically from `(nk, commitment, position)` with `TAKT_SHIELD_V1:NULLIFIER:`.
  - Tracked in `NullifierSet`; any reuse within the same transaction or across transactions is rejected.
- **Viewing Key vs. Spending Key Separation (`keys.rs`)**:
  - `SpendingKey`: owns `nsk`/`nk` and an ML-DSA-65 keypair (`takt-core::crypto`). Can derive `FullViewingKey`, `IncomingViewingKey`, compute nullifiers, and sign spend authorizations.
  - `FullViewingKey` / `IncomingViewingKey`: can detect/open notes and verify balances **without** access to `nsk`, `nk`, or the ML-DSA-65 secret key—unable to authorize spends or forge nullifiers.
- **Supply Conservation (`pool.rs`)**:
  - `shield(amount_pulse, output_note)`, `transfer_shielded(inputs, outputs)`, and `unshield(input, amount_pulse)` maintain `takt_core::SupplyConservationSnapshot` (`transparent + shielded + burned == minted`).
  - Overflow, underflow, value mismatch, and unauthorized minting are rejected.
- **Incremental Merkle Tree & Reorg Support (`tree.rs`)**:
  - Depth-32 `IncrementalCommitmentTree` using domain-separated SHA3-256 (`TAKT_SHIELD_V1:NODE:`).
  - Supports `Witness` generation, incremental `Witness::update_with_append`, `Checkpoint`, and `rollback_to(height)` on chain reorg.

## Cryptographic Assumptions

1. **SHA3-256 (FIPS 202)**: Collision resistance, preimage resistance, and second-preimage resistance for domain-separated commitments, nullifiers, Merkle nodes, and spend sighashes.
2. **ML-DSA-65 (FIPS 204)**: Existential unforgeability under chosen-message attacks (EUF-CMA) via `takt-core::crypto` (`fips204`).
3. **No Unvetted Primitives**: Only standard FIPS 202 (`sha3`) and FIPS 204 (`fips204` via `takt-core`) primitives are used.

## Explicit Prototype & Post-Quantum Disclosure

- This Phase 3 prototype uses **transparent note commitments + ML-DSA-65 spend-authorization signatures** rather than a full post-quantum zero-knowledge SNARK/STARK circuit.
- Standard pairing-based or elliptic-curve ZK-SNARKs (e.g., Groth16, PLONK, Halo2-IPA) are **not post-quantum secure** (vulnerable to Shor's algorithm) and are **intentionally not used**.
- Because there is no ZK-SNARK/STARK circuit yet, note values and `owner_pk_hash` are visible to the pool verifier during `shield`, `transfer_shielded`, and `unshield`.
- Full post-quantum zero-knowledge proofs (e.g., STARK or lattice-based ZK circuits proving Merkle membership, value conservation, and ML-DSA-65 authorization in zero knowledge) are deferred to future phases.
