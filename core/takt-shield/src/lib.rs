//! TAKT Protocol Core 2.0 — Phase 3 (`takt-shield`).
//!
//! Isolated testnet/sandbox shielded transfer prototype with:
//! - Domain-separated SHA3-256 note commitments & nullifiers
//! - Viewing key vs spending key separation (ML-DSA-65 spend authorization)
//! - Depth-32 incremental Merkle commitment tree with witness updates & reorg rollback
//! - Exact supply conservation (`transparent + shielded + burned == minted`)
//!
//! IMPORTANT: Non-consensus experimental prototype. Mainnet (`MAINNET_CHAIN_ID = 71400`) is
//! explicitly rejected by `ShieldedPool::new`.

pub mod confidential;
pub mod error;
pub mod keys;
pub mod note;
pub mod pool;
pub mod tree;

pub use confidential::{
    build_confidential_spend_input, compute_confidential_transfer_sighash,
    ConfidentialCommitmentBackend, ConfidentialOutput, ConfidentialSpendInput,
    ConfidentialTransferTx, ConfidentialValueOpening, ConfidentialityProofEnvelope,
    EncryptedNotePayload, ValueCommitment,
};
pub use error::ShieldError;
pub use keys::{derive_nullifier, FullViewingKey, IncomingViewingKey, Nullifier, SpendingKey};
pub use note::{Note, NoteCommitment, MAX_MEMO_LEN};
pub use pool::{
    build_transfer_input, build_unshield_input, compute_transfer_sighash, compute_unshield_sighash,
    NullifierSet, ShieldedPool, SpendInput, TransparentPrototypeBackend,
};
pub use tree::{hash_node, Checkpoint, IncrementalCommitmentTree, Witness, TREE_DEPTH};
