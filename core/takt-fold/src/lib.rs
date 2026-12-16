//! # `takt-fold` — Experimental State-Transition Proof & Folding Interface (Core 2.0 Phase 5)
//!
//! Provides:
//! - Modular [`ProofBackend`] and [`ProofVerifier`] traits with 11-field public-input binding
//!   ([`TransitionPublicInputs`]).
//! - [`DeterministicTransitionBackend`]: real deterministic execution & SMT + ML-DSA-65 +
//!   supply-conservation verification, honestly flagged with `IS_CRYPTOGRAPHIC_ZK_STARK = false`
//!   and `IS_RECURSIVE_STARK = false`.
//! - [`Risc0ExperimentalAdapter`] / [`Risc0AdapterConfig`]: production-disabled experimental
//!   RISC Zero zkVM adapter that explicitly rejects `RISC0_DEV_MODE` proofs in production mode
//!   and surfaces missing RISC Zero toolchain / ELF dependencies cleanly.
//!
//! **Consensus Boundary:** Strictly non-consensus and experimental. Does not modify L1
//! consensus rules in `takt-core`.

pub mod deterministic;
pub mod risc0_adapter;
pub mod types;

pub use deterministic::{
    account_witness_from_tree, DeterministicTransitionBackend, DETERMINISTIC_VK_ID,
};
pub use risc0_adapter::{Risc0AdapterConfig, Risc0ExperimentalAdapter, DEFAULT_RISC0_VK_ID};
pub use types::{
    compute_fold_chain_digest, compute_tx_commitment, AccountStateWitness, FoldError, ProofBackend,
    ProofVerifier, RecursiveProofBundle, StateTransitionInput, StateTransitionOutput,
    StateTransitionProof, TransitionPublicInputs, TAG_FOLD_CHAIN_V1, TAG_PUBLIC_INPUTS_V1,
    TAG_TX_COMMITMENT_V1,
};
