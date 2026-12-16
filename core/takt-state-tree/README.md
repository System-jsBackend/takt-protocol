# takt-state-tree (Takt Protocol — Core 2.0 Phase 1)

Experimental SHA3-256 Sparse Merkle Tree (`sparse-merkle-tree =0.6.1`) state commitment and account membership / non-membership proof crate.

## Design Summary

- **Legacy Compatibility:** Existing `ChainState::compute_state_root()` and mainnet block validation rules remain 100% unchanged; V2 roots are shadowed and **not** enforced in consensus.
- **Parallel SMT Calculation:** Uses `rayon =1.10.0` for parallel leaf encoding and 64-shard SMT subtree folding (`heights 0..249`), yielding bit-identical roots and proofs to sequential `update_all`.
- **Deterministic Keys & Fixed Binary Leaves:**
  - Account key: `SHA3-256("TAKT_SMT_V2:ACCT_KEY:" || address_hash32)`
  - Account leaf value: `SHA3-256("TAKT_SMT_V2:ACCT_VAL:" || balance_pulse_be16 || nonce_be8)` (empty/zero `(0, 0)` maps to `0x00..00` for SMT non-membership proofs)
  - Channel key: `SHA3-256("TAKT_SMT_V2:CHAN_KEY:" || canonical_channel_id)`
  - Channel leaf value: `SHA3-256("TAKT_SMT_V2:CHAN_VAL:" || fixed_binary_channel_fields)`
- **Supply Commitment:**
  `state_root_v2 = SHA3-256("TAKT_SMT_V2:STATE_COMMIT:" || smt_root_v2 || total_minted_pulse_be16 || total_burned_pulse_be16)`
- **Incremental Updates & Reorg Rollback:** Updates only touched accounts/channels per block and maintains height-indexed undo entries for O(k) rollback during chain reorganizations.

## Security Notice: Proof Trust Model

**Do NOT blindly trust a state root returned by the same server that provides the proof.**
A malicious RPC/proof server could fabricate an arbitrary SMT containing a fake balance and return both the fake root and a valid Merkle proof against that fake root. Clients must obtain their expected `smtRootV2` or `stateRootV2` from an independent trusted source (verified block header, trusted checkpoint, or multi-node quorum) before invoking `verify_account_proof_against_*` or `takt_verifyAccountProof`.
