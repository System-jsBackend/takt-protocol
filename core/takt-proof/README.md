# `takt-proof` — Verifiable Single-Payment Receipts (Takt Core 2.0 Phase 4)

`takt-proof` implements verifiable, post-quantum (ML-DSA-65) single-payment receipts inspired by **Zcash ZIP-0311** for Takt Protocol Core 2.0.

> **IMPORTANT — Provenance Disclaimer**
>
> A `PaymentProof` cryptographically proves **payment execution and delivery** to the specified recipient in the committed block/state root.
> It does **NOT** prove the **economic source or origin of funds** (nor does it establish AML/KYC provenance or off-chain ownership history).
> Every `PaymentProof` carries an explicit `provenance_disclaimer` field stating this boundary.

---

## Features

1. **Verifiable Single-Payment Receipt (`PaymentProof`)**
   - Binds `chain_id`, `tx_id`, `recipient` (`takt1` Bech32m), `amount_pulse`, `block_height`, `block_hash`, `tx_root`, and `state_root_v2`.
   - Signed with the prover's ML-DSA-65 key over domain-separated canonical `TAKT_PROOF_V1:` bytes.
   - Verification **never** requires or exposes the prover's spending key (`secret_key`).

2. **User-Controlled Selective Disclosure (`DisclosurePolicy`)**
   - Independently control disclosure of `sender_address`, `memo`, and `timestamp`.
   - Commitments (`sender_commitment`, `memo_commitment`, `timestamp_commitment`) are computed with 32-byte blinding factors and bound into the ML-DSA-65 signature.
   - Redacted fields and their blinding factors are omitted (`None`) from exported proofs without invalidating the signature. Holders can further redact a proof via `PaymentProof::redact(...)` without the spending key.

3. **JSON & QR Export / Import**
   - `to_json()` / `from_json()`
   - `to_qr_uri()` / `from_qr_uri()` (`taktproof1:<hex>`) for full lossless URI transport.
   - `to_qr_ascii()` / `to_qr_modules()` using `qrcode`:
     - Encodes the full `taktproof1:...` URI when it fits in a single QR symbol (v40-L).
     - Because ML-DSA-65 public keys (1,952 B) + signatures (3,309 B) exceed single-QR capacity (2,953 B), single-QR helpers automatically fall back to a compact `taktproof1c:...` commitment URI bound to `proof_digest_sha3_256()`.
   - `to_qr_uri_parts(max_chunk_chars)` / `from_qr_uri_parts(&parts)` / `to_qr_ascii_parts(max_chunk_chars)` (`taktproof1p:<idx>/<total>:<chunk>`) for lossless multi-part QR transfer of full ML-DSA-65 proofs.

4. **Offline Verification & Trust Root Requirements**
   - Offline verification requires an independent `ExperimentalStateRootV2` trust anchor from one of:
     - `TrustedRootSource::Checkpoint`
     - `TrustedRootSource::VerifiedHeaderChain`
     - `TrustedRootSource::QuorumAttestation`
   - `TrustedRootSource::UntrustedRpc` is **explicitly rejected** (`ProofError::UntrustedRootSource`).
   - Optional `takt_state_tree::AccountProof` attachments are verified against `anchor.state_root_v2` via `verify_account_proof_against_state_root_v2`.

---

## Consensus & Scope Notice

`takt-proof` is a **non-consensus, experimental Core 2.0** crate (`experimental: true`). Existing L1 consensus rules in `takt-core` (`constants.rs`, `pow.rs`, `state.rs`, `wire.rs`, `crypto.rs`), Genesis, Chain ID, balances, and live nodes are untouched.
