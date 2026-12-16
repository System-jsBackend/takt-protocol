# `takt-shield` — TAKT Protocol Core 2.0 (Phase 3)

**Status:** Experimental, non-consensus, isolated testnet/sandbox prototype.

`takt-shield` implements the Phase 3 shielded transfer prototype for TAKT Core 2.0. It is strictly isolated from L1 consensus and explicitly rejects `MAINNET_CHAIN_ID` (`71400`), allowing execution only on `TESTNET_CHAIN_ID` (`71401`) or custom sandbox chain IDs.

## Architecture

- **Note & Commitment Model (`note.rs`)**:
  - `Note { owner_pk_hash, value_pulse, rcm, memo }` with `MAX_MEMO_LEN = 512`.
  - Domain-separated SHA3-256 `NoteCommitment` (`TAKT_SHIELD_V1:NOTE_CM:`).
- **Confidentiality Backends (`pool.rs`, `confidential.rs`)**:
  - `TransparentPrototypeBackend` (`IS_ZERO_KNOWLEDGE = false`, `IS_POST_QUANTUM = true`)
  - `ConfidentialCommitmentBackend` (`IS_ZERO_KNOWLEDGE = false`, `IS_POST_QUANTUM = true`, `HAS_ZK_RANGE_CIRCUIT = false`)
- **Nullifier & Double-Spend Prevention (`keys.rs`, `pool.rs`)**:
  - `Nullifier` derived deterministically from `(nk, commitment, position)` with `TAKT_SHIELD_V1:NULLIFIER:`.
  - Tracked in `NullifierSet`; any reuse within the same transaction or across transactions is rejected.
- **Viewing Key vs. Spending Key Separation (`keys.rs`)**:
  - `SpendingKey`: owns `nsk`/`nk` and an ML-DSA-65 keypair (`takt-core::crypto`). Can derive `FullViewingKey`, `IncomingViewingKey`, compute nullifiers, and sign spend authorizations.
  - `FullViewingKey` / `IncomingViewingKey`: can detect, decrypt (`decrypt_note`), open notes, and verify balances **without** access to `nsk`, `nk`, or the ML-DSA-65 secret key—unable to authorize spends or forge nullifiers.
- **Supply Conservation (`pool.rs`)**:
  - `shield`, `transfer_shielded`, `transfer_confidential`, and `unshield` maintain `takt_core::SupplyConservationSnapshot` (`transparent + shielded + burned == minted`).
  - Overflow, underflow, value mismatch, invalid `ValueCommitment`, and unauthorized minting are rejected.
- **Incremental Merkle Tree & Reorg Support (`tree.rs`)**:
  - Depth-32 `IncrementalCommitmentTree` using domain-separated SHA3-256 (`TAKT_SHIELD_V1:NODE:`).
  - Supports `Witness` generation, incremental `Witness::update_with_append`, `Checkpoint`, and `rollback_to(height)` on chain reorg.

---

## Confidentiality Backends & Exact Limits

### 1. `TransparentPrototypeBackend` (Exact Limits)
- **Flags:** `IS_ZERO_KNOWLEDGE = false`, `IS_POST_QUANTUM = true`.
- **What it does:** Enforces SHA3-256 note commitments, nullifiers, Merkle membership, supply conservation, and ML-DSA-65 spend authorization signatures.
- **Exact Limits:**
  - `verify_confidentiality_proof` accepts only an empty placeholder (`proof_bytes.is_empty()`).
  - Plaintext `Note` fields (`owner_pk_hash`, `value_pulse`, `rcm`, `memo`) are passed in the clear during `shield`, `transfer_shielded`, and `unshield` and are visible to both the pool verifier and any observer inspecting the transaction payload.
  - Provides **no** payload confidentiality or zero-knowledge hiding.

### 2. `ConfidentialCommitmentBackend` (Minimum Working Testnet Confidentiality Prototype)
- **Flags:** `IS_ZERO_KNOWLEDGE = false`, `IS_POST_QUANTUM = true`, `HIDES_PLAINTEXT_FROM_PUBLIC = true`, `HAS_ZK_RANGE_CIRCUIT = false`.
- **What it implements:**
  1. **Blinded SHA3-256 Binding Value Commitments (`ValueCommitment`)**: `SHA3-256("TAKT_SHIELD_V1:VALUE_CM:" || value_pulse || vcm_blinding)`.
  2. **SHA3-XOF Note Ciphertext + Encrypt-then-MAC (`EncryptedNotePayload`)**: Derives `enc_key` and `mac_key` from the recipient's `IncomingViewingKey` (`ivk`, `owner_pk_hash`), a 32-byte `ephemeral_nonce`, `NoteCommitment`, and `ValueCommitment`; encrypts `(owner_pk_hash, value_pulse, rcm, memo)` with a SHA3-256 counter-mode XOF keystream; authenticates with a 32-byte SHA3-256 MAC tag (`TAKT_SHIELD_V1:NOTE_MAC_TAG:`).
  3. **`IncomingViewingKey::decrypt_note` / `ConfidentialCommitmentBackend::decrypt_note`**: Constant-time MAC verification, XOF decryption, `owner_pk_hash` match, and `NoteCommitment` opening check.
  4. **Preserved L1/Pool Safety:** Enforces ML-DSA-65 spend signatures over `TAKT_SHIELD_V1:CONFIDENTIAL_SPEND_AUTH:`, Merkle anchor membership, double-spend nullifier rejection, and exact supply conservation (`transparent + shielded + burned == minted`).
- **Exact Limits (`IS_ZERO_KNOWLEDGE = false`):**
  - **No ZK range or balance circuit is implemented yet.**
  - `EncryptedNotePayload` and `ValueCommitment` hide plaintext memos, recipients, and values from public observers **only** until a viewing key (`IncomingViewingKey` / `FullViewingKey`) or `ConfidentialValueOpening` is shared—this is **NOT** a zero-knowledge range proof or homomorphic ZK balance proof.
  - Because there is no ZK range/balance circuit, `ShieldedPool::transfer_confidential` still requires `ConfidentialValueOpening { value_pulse, vcm_blinding }` on outputs and `Note` + `vcm_blinding` on inputs so the non-ZK pool verifier can check `ValueCommitment` openings and `sum(inputs) == sum(outputs)` without underflow/overflow.

---

## Cryptographic Assumptions & Post-Quantum Disclosure

1. **SHA3-256 (FIPS 202)**: Collision resistance, preimage resistance, second-preimage resistance, and PRF/XOF security for domain-separated commitments, nullifiers, Merkle nodes, SHA3-XOF keystreams, and MAC tags.
2. **ML-DSA-65 (FIPS 204)**: Existential unforgeability under chosen-message attacks (EUF-CMA) via `takt-core::crypto` (`fips204`).
3. **Future Zero-Knowledge Upgrade Warning (Non-PQ Caveat):**
   - Current `takt-shield` primitives (`SHA3-256` and `ML-DSA-65`) are post-quantum (`IS_POST_QUANTUM = true`).
   - If a future phase adds elliptic-curve or pairing-based ZK-SNARKs (e.g., **Groth16**, **PLONK** over BN254/BLS12-381, **Halo2-IPA**, or Pedersen EC commitments), those components rely on discrete-log / pairing assumptions and are **NOT post-quantum** (vulnerable to Shor's algorithm).
   - End-to-end post-quantum zero-knowledge confidentiality requires **FRI-based STARKs** or **lattice-based ZK range/balance circuits**—both of which are **NOT YET IMPLEMENTED** and remain deferred to a future phase.
