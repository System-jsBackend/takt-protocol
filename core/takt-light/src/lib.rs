//! # `takt-light` — Experimental Light Client & Proof Verifier (Core 2.0 Phase 2)
//!
//! Provides independent local verification for Takt Protocol Core 2.0:
//! - [`HeaderChain`]: Block header linkage, `TaktRxPoW` verification, `effective_difficulty` /
//!   `next_difficulty` retargeting, MTP + future-drift timestamp rules, cumulative work
//!   tracking (`Σ difficulty`), and heaviest-chain fork choice with reorg switching.
//! - [`CheckpointStore`]: Trusted root anchor store implementing `takt_core::core2::HeaderTrustAnchor`.
//! - [`LightVerifier`]: Local SMT membership/non-membership `AccountProof` verification against
//!   independently trusted `ExperimentalStateRootV2` anchors (rejecting `TrustedRootSource::UntrustedRpc`
//!   unless explicitly overridden in unsafe mode, and always marking `experimental: true`).
//! - [`CompactBlock`]: Bandwidth-efficient compact block verification with deterministic `tx_root`
//!   checking.
//!
//! ## Platform Readiness
//! Core verification in `takt-light` has zero `std::fs`, OS-thread, or async runtime
//! dependencies, making it ready for `aarch64-linux-android` and `wasm32-unknown-unknown`
//! (with `rayon` single-thread fallback or `wasm-bindgen-rayon` in `takt-state-tree`).

pub mod checkpoint;
pub mod compact;
pub mod error;
pub mod header_chain;
pub mod verifier;

pub use checkpoint::CheckpointStore;
pub use compact::{compute_tx_root_from_ids, CompactBlock, CompactTx};
pub use error::LightClientError;
pub use header_chain::{median_time_past, HeaderAcceptOutcome, HeaderChain, HeaderNode};
pub use verifier::LightVerifier;
