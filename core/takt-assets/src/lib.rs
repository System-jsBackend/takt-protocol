//! # `takt-assets` — TAKT-30 Native Asset Standard (Core 2.0 Phase 7)
//!
//! Experimental, non-consensus native asset standard for Takt Protocol Core 2.0.
//!
//! ## Safety & Consensus Boundaries
//! - Sandbox/testnet-only: `MAINNET_CHAIN_ID` (71400) is explicitly rejected.
//! - Native TAKT and TAKT-30 asset balances are strictly separated (asset creation mints `0` TAKT).
//! - No cross-asset conversion; integer-only checked arithmetic; ML-DSA-65 authorization.
//! - `metadata_uri` is off-chain and strictly untrusted.
//! - Experimental SMT balance proofs live under the `TAKT30_SMT_V1:BAL:` namespace.

pub mod error;
pub mod ops;
pub mod registry;
pub mod rpc;
pub mod shield_iface;
pub mod smt;
pub mod types;

pub use error::AssetError;
pub use ops::{
    compute_asset_op_sighash, sign_asset_op, verify_signed_asset_op_auth, AssetOp, SignedAssetOp,
    TAG_TAKT30_OP_V1,
};
pub use registry::{AssetOpReceipt, AssetRegistry};
pub use rpc::dispatch_takt30_rpc;
pub use shield_iface::{
    MultiAssetShieldInterface, SandboxMultiAssetShield, TAG_TAKT30_SHIELD_NOTE_V1,
};
pub use smt::{
    asset_balance_leaf_value, asset_balance_smt_key, verify_asset_balance_proof, AssetBalanceProof,
    AssetSmtTree, TAG_TAKT30_SMT_BAL, TAG_TAKT30_SMT_VAL,
};
pub use types::{
    asset_id_from_hex, asset_id_to_hex, derive_asset_id, ensure_non_mainnet_chain,
    is_reserved_name_or_symbol, validate_asset_metadata_inputs, validate_takt_address,
    AssetMetadata, AssetRegistryConfig, AuthorityStatus, BurnPolicy, MintPolicy,
    MAX_ASSET_DECIMALS, MAX_ASSET_NAME_LEN, MAX_ASSET_SYMBOL_LEN, MAX_METADATA_URI_LEN,
    METADATA_URI_UNTRUSTED_NOTICE, RESERVED_NAMES, RESERVED_SYMBOLS, TAG_ASSET_ID_V1,
};
