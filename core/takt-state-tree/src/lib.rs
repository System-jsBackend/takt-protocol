//! # `takt-state-tree` — Experimental Sparse Merkle Tree Commitment (Core 2.0 Phase 1)
//!
//! Computes a parallel, domain-separated, SHA3-256 Sparse Merkle Tree state commitment
//! (`smt_root_v2` + `state_root_v2`) alongside Takt Protocol's existing L1 `ChainState`.
//!
//! ## Consensus & Security Boundaries
//! - Existing `ChainState::compute_state_root()` and block validation rules in `takt-core` are
//!   completely preserved and untouched.
//! - `state_root_v2` is **experimental** and **MUST NOT** be enforced in mainnet block validation.
//! - **Untrusted Proof Server Warning:** Any proof or state root returned by an untrusted RPC
//!   or proof server is **NOT** self-authenticating. Verifiers must obtain the expected
//!   `smt_root_v2` or `state_root_v2` from an independent trusted source (block header,
//!   light-client state, or quorum checkpoint) before trusting proof verification.

pub mod encoding;
pub mod hasher;
pub mod proof;
pub mod tree;

pub use encoding::{
    account_key, account_key_from_hash32, account_leaf_value, account_state_leaf_value,
    channel_key, channel_leaf_value, compute_state_commitment_v2, decode_account_binary,
    encode_account_binary, encode_channel_binary, StateTreeError, TAG_ACCOUNT_KEY, TAG_ACCOUNT_VAL,
    TAG_CHANNEL_KEY, TAG_CHANNEL_VAL, TAG_STATE_COMMITMENT_V2,
};
pub use hasher::Sha3_256Hasher;
pub use proof::{
    decode_hex_32, verify_account_proof_against_smt_root,
    verify_account_proof_against_state_root_v2, AccountProof,
};
pub use tree::{
    collect_block_touched_keys, AccountDelta, ChannelDelta, StateTreeCheckpoint, TaktStateTree,
    UndoEntry, DEFAULT_MAX_UNDO_FRAMES, UNTRUSTED_PROOF_SERVER_WARNING,
};
