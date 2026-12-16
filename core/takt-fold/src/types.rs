use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::core2::{ProofVersion, VerificationKeyId};
use takt_core::wire::SignedTransaction;
use thiserror::Error;

pub const TAG_PUBLIC_INPUTS_V1: &[u8] = b"TAKT_FOLD_PUBLIC_INPUTS_V1";
pub const TAG_TX_COMMITMENT_V1: &[u8] = b"TAKT_FOLD_TX_COMMITMENT_V1";
pub const TAG_FOLD_CHAIN_V1: &[u8] = b"TAKT_FOLD_CHAIN_V1";

#[derive(Debug, Error)]
pub enum FoldError {
    #[error("missing RISC Zero toolchain or guest ELF: {0}")]
    MissingToolchain(String),

    #[error("RISC0_DEV_MODE proof rejected in production mode")]
    DevModeRejectedInProduction,

    #[error("invalid proof version or verification key: {0}")]
    InvalidVersionOrVk(String),

    #[error("public inputs binding mismatch: {0}")]
    PublicInputsMismatch(String),

    #[error("prior state membership proof failed for {0}")]
    PriorStateMembershipFailed(String),

    #[error("post state membership proof failed for {0}")]
    PostStateMembershipFailed(String),

    #[error("state root mismatch: expected {expected}, got {actual}")]
    StateRootMismatch { expected: String, actual: String },

    #[error("transaction authorization failed: {0}")]
    InvalidSignature(String),

    #[error("invalid transaction execution: {0}")]
    InvalidExecution(String),

    #[error("supply conservation violated: {0}")]
    SupplyConservationViolated(String),

    #[error("chaining / folding invariant failed: {0}")]
    ChainingFailed(String),

    #[error("serialization or decoding error: {0}")]
    Serialization(String),
}

/// All 11 consensus/transition fields bound by every `takt-fold` proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransitionPublicInputs {
    pub chain_id: u64,
    pub protocol_version: u32,
    pub previous_state_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub previous_block_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_height: u64,
    pub tx_commitment: [u8; 32],
    pub total_minted: u128,
    pub total_burned: u128,
    pub rules_hash: [u8; 32],
}

impl TransitionPublicInputs {
    /// Deterministic domain-separated SHA3-256 digest binding all 11 public fields.
    pub fn public_inputs_hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(TAG_PUBLIC_INPUTS_V1);
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(self.protocol_version.to_be_bytes());
        hasher.update(self.previous_state_root);
        hasher.update(self.next_state_root);
        hasher.update(self.previous_block_hash);
        hasher.update(self.block_hash);
        hasher.update(self.block_height.to_be_bytes());
        hasher.update(self.tx_commitment);
        hasher.update(self.total_minted.to_be_bytes());
        hasher.update(self.total_burned.to_be_bytes());
        hasher.update(self.rules_hash);
        hasher.finalize().into()
    }

    /// Validates that `next` immediately follows `self` in the same chain/rules context.
    pub fn verify_chaining(&self, next: &Self) -> Result<(), FoldError> {
        if self.chain_id != next.chain_id {
            return Err(FoldError::ChainingFailed(format!(
                "chain_id mismatch: {} vs {}",
                self.chain_id, next.chain_id
            )));
        }
        if self.protocol_version != next.protocol_version {
            return Err(FoldError::ChainingFailed(format!(
                "protocol_version mismatch: {} vs {}",
                self.protocol_version, next.protocol_version
            )));
        }
        if self.rules_hash != next.rules_hash {
            return Err(FoldError::ChainingFailed("rules_hash mismatch".into()));
        }
        if self.next_state_root != next.previous_state_root {
            return Err(FoldError::ChainingFailed(format!(
                "state root discontinuity: {} vs {}",
                hex::encode(self.next_state_root),
                hex::encode(next.previous_state_root)
            )));
        }
        if self.block_hash != next.previous_block_hash {
            return Err(FoldError::ChainingFailed(format!(
                "block hash discontinuity: {} vs {}",
                hex::encode(self.block_hash),
                hex::encode(next.previous_block_hash)
            )));
        }
        if self.block_height.checked_add(1) != Some(next.block_height) {
            return Err(FoldError::ChainingFailed(format!(
                "block height discontinuity: {} -> {}",
                self.block_height, next.block_height
            )));
        }
        if next.total_minted < self.total_minted {
            return Err(FoldError::SupplyConservationViolated(
                "total_minted decreased across chained transition".into(),
            ));
        }
        if next.total_burned < self.total_burned {
            return Err(FoldError::SupplyConservationViolated(
                "total_burned decreased across chained transition".into(),
            ));
        }
        Ok(())
    }
}

/// Witness for an account's state prior to a block transition, backed by an SMT proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountStateWitness {
    pub address: String,
    pub balance_pulse: u128,
    pub nonce: u64,
    pub exists: bool,
    pub smt_proof_bytes: Vec<u8>,
}

/// Complete input required to prove or deterministically verify a block state transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateTransitionInput {
    pub public_inputs: TransitionPublicInputs,
    pub previous_smt_root: [u8; 32],
    pub next_smt_root: [u8; 32],
    pub prev_total_minted: u128,
    pub prev_total_burned: u128,
    pub block_reward_pulse: u128,
    pub coinbase_address: Option<String>,
    pub transactions: Vec<SignedTransaction>,
    pub prior_accounts: Vec<AccountStateWitness>,
    pub post_accounts: Vec<AccountStateWitness>,
}

/// Verified output summary of a single state transition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateTransitionOutput {
    pub public_inputs: TransitionPublicInputs,
    pub public_inputs_digest: [u8; 32],
    pub tx_count: usize,
    pub total_fees_pulse: u128,
    pub minted_delta_pulse: u128,
    pub burned_delta_pulse: u128,
    pub supply_conserved: bool,
}

/// Proof envelope produced by a `ProofBackend`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateTransitionProof {
    pub version: ProofVersion,
    pub vk_id: VerificationKeyId,
    pub backend_name: String,
    pub is_cryptographic_zk_stark: bool,
    pub is_recursive_stark: bool,
    pub dev_mode: bool,
    pub output: StateTransitionOutput,
    pub proof_bytes: Vec<u8>,
}

/// Chained/folded bundle of consecutive `StateTransitionProof`s.
///
/// NOTE: When produced by `DeterministicTransitionBackend`, `is_recursive_stark` is `false`
/// and `fold_chain_digest` is a deterministic SHA3-256 chain commitment over the step outputs,
/// NOT a recursive cryptographic STARK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RecursiveProofBundle {
    pub version: ProofVersion,
    pub vk_id: VerificationKeyId,
    pub backend_name: String,
    pub is_cryptographic_zk_stark: bool,
    pub is_recursive_stark: bool,
    pub depth: usize,
    pub initial_public_inputs: TransitionPublicInputs,
    pub final_public_inputs: TransitionPublicInputs,
    pub step_proofs: Vec<StateTransitionProof>,
    pub fold_chain_digest: [u8; 32],
}

/// Modular proving & folding backend interface.
pub trait ProofBackend {
    const BACKEND_NAME: &'static str;
    const IS_CRYPTOGRAPHIC_ZK_STARK: bool;
    const IS_RECURSIVE_STARK: bool;

    fn proof_version(&self) -> ProofVersion;
    fn verification_key_id(&self) -> VerificationKeyId;

    fn prove_transition(
        &self,
        input: &StateTransitionInput,
    ) -> Result<StateTransitionProof, FoldError>;

    fn fold_proofs(
        &self,
        proofs: &[StateTransitionProof],
    ) -> Result<RecursiveProofBundle, FoldError>;
}

/// Modular proof verification interface.
pub trait ProofVerifier {
    fn verify_transition(
        &self,
        proof: &StateTransitionProof,
    ) -> Result<StateTransitionOutput, FoldError>;

    fn verify_bundle(
        &self,
        bundle: &RecursiveProofBundle,
    ) -> Result<TransitionPublicInputs, FoldError>;
}

/// Computes the deterministic SHA3-256 commitment over an ordered slice of `SignedTransaction`s.
pub fn compute_tx_commitment(txs: &[SignedTransaction]) -> Result<[u8; 32], FoldError> {
    let mut hasher = Sha3_256::new();
    hasher.update(TAG_TX_COMMITMENT_V1);
    hasher.update((txs.len() as u64).to_be_bytes());
    for tx in txs {
        let tx_hash = tx
            .tx_hash()
            .map_err(|e| FoldError::Serialization(e.to_string()))?;
        hasher.update(tx_hash);
    }
    Ok(hasher.finalize().into())
}

/// Computes the deterministic SHA3-256 fold-chain digest over a sequence of `StateTransitionOutput`s.
///
/// This is a hash-chain commitment used for deterministic transition bundling and MUST NOT
/// be confused with a recursive STARK proof.
pub fn compute_fold_chain_digest(outputs: &[&StateTransitionOutput]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(TAG_FOLD_CHAIN_V1);
    hasher.update((outputs.len() as u64).to_be_bytes());
    for out in outputs {
        hasher.update(out.public_inputs_digest);
    }
    hasher.finalize().into()
}
