//! Shared Core 2.0 interfaces and data types for Phase 2 (`takt-light`),
//! Phase 3 (`takt-shield`), and Phase 4 (`takt-proof`).
//!
//! IMPORTANT:
//! - These types are strictly **non-consensus** and **experimental**.
//! - Existing L1 consensus (`constants`, `pow`, `state`, `wire`, `crypto`) is untouched.

use serde::{Deserialize, Serialize};

/// Explicit notice that Core 2.0 V2 state roots are not yet enforced by L1 consensus.
pub const CORE2_EXPERIMENTAL_NOTICE: &str =
    "EXPERIMENTAL: Core 2.0 state_root_v2 is not bound to L1 consensus yet; do not treat as consensus-enforced.";

/// Identifies the network and whether experimental V2 commitments are enabled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkContext {
    pub chain_id: u64,
    pub genesis_hash_hex: String,
    pub experimental_v2: bool,
}

impl NetworkContext {
    pub fn new(chain_id: u64, genesis_hash_hex: impl Into<String>) -> Self {
        Self {
            chain_id,
            genesis_hash_hex: genesis_hash_hex.into(),
            experimental_v2: true,
        }
    }
}

/// Provenance of a V2 state root used during proof verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TrustedRootSource {
    /// Root anchored to a hardcoded or operator-configured checkpoint.
    Checkpoint { height: u64, block_hash_hex: String },
    /// Root derived from a locally verified header chain (PoW + cumulative work).
    VerifiedHeaderChain {
        tip_height: u64,
        cumulative_work: String,
    },
    /// Root attested by an independent multi-node quorum.
    QuorumAttestation { signers: usize },
    /// Root returned directly by an untrusted RPC server (NOT self-authenticating).
    UntrustedRpc,
}

impl TrustedRootSource {
    /// Returns `true` only if the root comes from an independent trust anchor.
    pub fn is_independently_trusted(&self) -> bool {
        !matches!(self, Self::UntrustedRpc)
    }
}

/// Experimental Core 2.0 state root commitment metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentalStateRootV2 {
    pub experimental: bool,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub smt_root_v2: [u8; 32],
    pub state_root_v2: [u8; 32],
    pub total_minted_pulse: u128,
    pub total_burned_pulse: u128,
    pub source: TrustedRootSource,
}

/// Conservation-of-supply accounting across transparent L1 and shielded pool.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SupplyConservationSnapshot {
    pub transparent_supply_pulse: u128,
    pub shielded_pool_pulse: u128,
    pub total_minted_pulse: u128,
    pub total_burned_pulse: u128,
}

impl SupplyConservationSnapshot {
    /// Checks `transparent + shielded + burned == minted` with overflow protection.
    pub fn is_conserved(&self) -> bool {
        self.transparent_supply_pulse
            .checked_add(self.shielded_pool_pulse)
            .and_then(|v| v.checked_add(self.total_burned_pulse))
            == Some(self.total_minted_pulse)
    }
}

/// Standardized verification outcome returned by Core 2.0 verifiers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerificationVerdict {
    pub valid: bool,
    pub trusted_root_used: bool,
    pub experimental: bool,
    pub warnings: Vec<String>,
}

/// Trait implemented by light clients or checkpoint stores that can supply trusted V2 anchors.
pub trait HeaderTrustAnchor {
    fn trusted_state_root_v2(
        &self,
        height: u64,
        block_hash: &[u8; 32],
    ) -> Option<ExperimentalStateRootV2>;
}

/// Trait for verifying state proofs against an independently trusted commitment.
pub trait StateProofVerifier {
    fn verify_account_proof(
        &self,
        address: &str,
        balance_pulse: u128,
        nonce: u64,
        proof_bytes: &[u8],
        trusted_anchor: &ExperimentalStateRootV2,
    ) -> Result<VerificationVerdict, String>;
}

/// Distinct verification stages for payment proofs (ZIP-0311 / Group B).
///
/// - `SignatureValid`: ML-DSA-65 proof signature & selective-disclosure commitments are valid.
/// - `InclusionVerified`: `tx_id`, canonical `SignedTransaction` payload, `tx_root`, and PoW `BlockHeader` match.
/// - `SettlementVerified`: `InclusionVerified` AND backed by an independent `ExperimentalStateRootV2` trust anchor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PaymentVerificationStage {
    SignatureValid,
    InclusionVerified,
    SettlementVerified,
}

/// Explicit separation of confidentiality (ZK hiding) vs authorization (spend auth)
/// for `takt-shield`.
pub trait ShieldedConfidentialityBackend {
    const BACKEND_NAME: &'static str;
    const IS_ZERO_KNOWLEDGE: bool;
    const IS_POST_QUANTUM: bool;

    fn verify_confidentiality_proof(&self, public_inputs: &[u8], proof_bytes: &[u8]) -> bool;
}

/// Node synchronization / storage modes for Phase 6 (`takt-pruning`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum NodeSyncMode {
    Archive,
    Full,
    Pruned,
    Light,
}

/// Proof version identifier for Phase 5 (`takt-fold`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ProofVersion {
    V1Experimental,
    Risc0PrototypeV1,
}

/// Verification key identifier for Phase 5 (`takt-fold`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct VerificationKeyId(pub String);

/// Deterministic 32-byte native asset identifier for Phase 7 (`takt-assets`, TAKT-30).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId(pub [u8; 32]);

/// Asset standard version tag for Phase 7 (`takt-assets`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AssetStandardVersion {
    Takt30V1,
}
