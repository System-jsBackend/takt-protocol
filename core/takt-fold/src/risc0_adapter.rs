use serde::{Deserialize, Serialize};
use takt_core::core2::{ProofVersion, VerificationKeyId};

use crate::types::{
    FoldError, ProofBackend, ProofVerifier, RecursiveProofBundle, StateTransitionInput,
    StateTransitionOutput, StateTransitionProof, TransitionPublicInputs,
};

pub const DEFAULT_RISC0_VK_ID: &str = "risc0-prototype-v1-unprovisioned";

/// Configuration for the experimental RISC Zero zkVM adapter.
///
/// In production (`production_mode = true`), `RISC0_DEV_MODE` proofs are unconditionally
/// rejected and real proving/verification requires the `cargo-risczero` / `rzup` toolchain
/// and compiled `riscv32im-risc0-zkvm-elf` guest binary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Risc0AdapterConfig {
    /// When `true`, `dev_mode` (`RISC0_DEV_MODE`) proofs are strictly rejected.
    pub production_mode: bool,
    /// Must remain `false` in production; only honored if `production_mode == false`.
    pub allow_dev_mode: bool,
    /// Production-disabled flag until the RISC0 guest ELF & verifier key are provisioned.
    pub production_enabled: bool,
    /// Optional expected RISC Zero image ID (hex-encoded 32-byte digest).
    pub expected_image_id_hex: Option<String>,
    /// Optional path to the compiled RISC Zero guest ELF.
    pub guest_elf_path: Option<String>,
    /// Verification key identifier.
    pub vk_id: VerificationKeyId,
}

impl Default for Risc0AdapterConfig {
    fn default() -> Self {
        Self::production_default()
    }
}

impl Risc0AdapterConfig {
    /// Safe default: production mode enabled, `dev_mode` rejected, proving disabled until
    /// RISC Zero toolchain and guest ELF are provisioned.
    pub fn production_default() -> Self {
        Self {
            production_mode: true,
            allow_dev_mode: false,
            production_enabled: false,
            expected_image_id_hex: None,
            guest_elf_path: None,
            vk_id: VerificationKeyId(DEFAULT_RISC0_VK_ID.to_string()),
        }
    }

    /// Validates whether a proof's `dev_mode` flag is acceptable under this config.
    pub fn validate_dev_mode_policy(&self, proof_dev_mode: bool) -> Result<(), FoldError> {
        if proof_dev_mode && (self.production_mode || !self.allow_dev_mode) {
            return Err(FoldError::DevModeRejectedInProduction);
        }
        Ok(())
    }

    /// Checks whether the RISC Zero toolchain & guest ELF are provisioned.
    pub fn ensure_toolchain_ready(&self) -> Result<(), FoldError> {
        if !self.production_enabled || self.guest_elf_path.is_none() {
            return Err(FoldError::MissingToolchain(
                "cargo-risczero / rzup toolchain and riscv32im-risc0-zkvm-elf guest ELF are not installed; \
                 experimental RISC0 adapter is production-disabled"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Experimental RISC Zero zkVM backend & verifier adapter.
///
/// Explicitly rejects `RISC0_DEV_MODE` proofs in production mode and returns
/// `FoldError::MissingToolchain` when the RISC0 guest ELF / toolchain is absent.
#[derive(Debug, Clone)]
pub struct Risc0ExperimentalAdapter {
    pub config: Risc0AdapterConfig,
}

impl Risc0ExperimentalAdapter {
    pub fn new(config: Risc0AdapterConfig) -> Self {
        Self { config }
    }

    pub fn production_default() -> Self {
        Self::new(Risc0AdapterConfig::production_default())
    }
}

impl ProofBackend for Risc0ExperimentalAdapter {
    const BACKEND_NAME: &'static str = "risc0-zkvm-experimental-v1";
    const IS_CRYPTOGRAPHIC_ZK_STARK: bool = true;
    const IS_RECURSIVE_STARK: bool = true;

    fn proof_version(&self) -> ProofVersion {
        ProofVersion::Risc0PrototypeV1
    }

    fn verification_key_id(&self) -> VerificationKeyId {
        self.config.vk_id.clone()
    }

    fn prove_transition(
        &self,
        _input: &StateTransitionInput,
    ) -> Result<StateTransitionProof, FoldError> {
        let dev_mode_env = std::env::var("RISC0_DEV_MODE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        self.config.validate_dev_mode_policy(dev_mode_env)?;
        self.config.ensure_toolchain_ready()?;
        Err(FoldError::MissingToolchain(
            "RISC0 prover invocation requires compiled guest ELF".into(),
        ))
    }

    fn fold_proofs(
        &self,
        proofs: &[StateTransitionProof],
    ) -> Result<RecursiveProofBundle, FoldError> {
        for p in proofs {
            self.config.validate_dev_mode_policy(p.dev_mode)?;
        }
        self.config.ensure_toolchain_ready()?;
        Err(FoldError::MissingToolchain(
            "RISC0 recursive composition requires compiled guest ELF".into(),
        ))
    }
}

impl ProofVerifier for Risc0ExperimentalAdapter {
    fn verify_transition(
        &self,
        proof: &StateTransitionProof,
    ) -> Result<StateTransitionOutput, FoldError> {
        self.config.validate_dev_mode_policy(proof.dev_mode)?;
        if proof.version != self.proof_version() {
            return Err(FoldError::InvalidVersionOrVk(format!(
                "expected {:?}, got {:?}",
                self.proof_version(),
                proof.version
            )));
        }
        self.config.ensure_toolchain_ready()?;
        Err(FoldError::MissingToolchain(
            "RISC0 receipt verification requires risc0-zkvm verifier and expected ImageID".into(),
        ))
    }

    fn verify_bundle(
        &self,
        bundle: &RecursiveProofBundle,
    ) -> Result<TransitionPublicInputs, FoldError> {
        for step in &bundle.step_proofs {
            self.config.validate_dev_mode_policy(step.dev_mode)?;
        }
        if bundle.version != self.proof_version() {
            return Err(FoldError::InvalidVersionOrVk(format!(
                "expected {:?}, got {:?}",
                self.proof_version(),
                bundle.version
            )));
        }
        self.config.ensure_toolchain_ready()?;
        Err(FoldError::MissingToolchain(
            "RISC0 bundle verification requires risc0-zkvm verifier and expected ImageID".into(),
        ))
    }
}
