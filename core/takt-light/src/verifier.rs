use crate::error::LightClientError;
use takt_core::core2::{
    ExperimentalStateRootV2, HeaderTrustAnchor, StateProofVerifier, VerificationVerdict,
    CORE2_EXPERIMENTAL_NOTICE,
};
use takt_state_tree::{decode_hex_32, verify_account_proof_against_state_root_v2, AccountProof};

/// Independent local verifier for Core 2.0 experimental SMT account proofs
/// (both membership and non-membership).
///
/// By default, rejects any [`ExperimentalStateRootV2`] whose `source` is
/// [`takt_core::core2::TrustedRootSource::UntrustedRpc`].
#[derive(Debug, Clone, Default)]
pub struct LightVerifier {
    allow_untrusted_rpc_override: bool,
}

impl LightVerifier {
    /// Creates a strict verifier that rejects `TrustedRootSource::UntrustedRpc`.
    pub fn new() -> Self {
        Self {
            allow_untrusted_rpc_override: false,
        }
    }

    /// Creates a verifier with an explicit unsafe override that allows
    /// `TrustedRootSource::UntrustedRpc` (for diagnostics/testing only).
    ///
    /// Any verdict produced under `UntrustedRpc` sets `trusted_root_used: false`
    /// and emits a prominent warning.
    pub fn new_unsafe_allow_untrusted() -> Self {
        Self {
            allow_untrusted_rpc_override: true,
        }
    }

    /// Resolves a trusted anchor from `anchor_store` by `(proof.height, proof.tip_hash)`
    /// and verifies `proof` locally.
    pub fn verify_account_proof_from_store(
        &self,
        proof: &AccountProof,
        anchor_store: &dyn HeaderTrustAnchor,
    ) -> Result<VerificationVerdict, LightClientError> {
        let tip_hash = decode_hex_32(&proof.tip_hash)?;
        let anchor = anchor_store
            .trusted_state_root_v2(proof.height, &tip_hash)
            .ok_or_else(|| {
                LightClientError::AnchorMismatch(format!(
                    "no trusted anchor for height={} tip_hash={}",
                    proof.height, proof.tip_hash
                ))
            })?;
        self.verify_account_proof_with_anchor(proof, &anchor)
    }

    /// Determines the trust source **locally** from `anchor_store` — never trusting any
    /// `TrustedRootSource` label claimed by an untrusted RPC response.
    ///
    /// If `(proof.height, proof.tip_hash)` is not present in `anchor_store`, this method
    /// forces `TrustedRootSource::UntrustedRpc` and rejects unless `new_unsafe_allow_untrusted()`
    /// was explicitly constructed.
    pub fn verify_account_proof_local_trust(
        &self,
        proof: &AccountProof,
        rpc_claimed_anchor: &ExperimentalStateRootV2,
        anchor_store: &dyn HeaderTrustAnchor,
    ) -> Result<VerificationVerdict, LightClientError> {
        let tip_hash = decode_hex_32(&proof.tip_hash)?;
        if let Some(local_anchor) = anchor_store.trusted_state_root_v2(proof.height, &tip_hash) {
            return self.verify_account_proof_with_anchor(proof, &local_anchor);
        }
        let mut downgraded = rpc_claimed_anchor.clone();
        downgraded.source = takt_core::core2::TrustedRootSource::UntrustedRpc;
        self.verify_account_proof_with_anchor(proof, &downgraded)
    }

    /// Explicit single-thread verification helper (zero OS threads / zero rayon use) suitable
    /// for WASM (`wasm32-unknown-unknown`) and constrained mobile targets.
    pub fn verify_account_proof_single_thread(
        &self,
        proof: &AccountProof,
        trusted_anchor: &ExperimentalStateRootV2,
    ) -> Result<VerificationVerdict, LightClientError> {
        self.verify_account_proof_with_anchor(proof, trusted_anchor)
    }

    /// Verifies an [`AccountProof`] against an [`ExperimentalStateRootV2`] anchor.
    ///
    /// Rejects `TrustedRootSource::UntrustedRpc` unless `new_unsafe_allow_untrusted()`
    /// was explicitly used. Always marks `experimental: true`.
    pub fn verify_account_proof_with_anchor(
        &self,
        proof: &AccountProof,
        trusted_anchor: &ExperimentalStateRootV2,
    ) -> Result<VerificationVerdict, LightClientError> {
        let trusted_root_used = trusted_anchor.source.is_independently_trusted();
        if !trusted_root_used && !self.allow_untrusted_rpc_override {
            return Err(LightClientError::UntrustedRootSource);
        }

        let mut warnings = vec![CORE2_EXPERIMENTAL_NOTICE.to_string()];
        if !trusted_root_used {
            warnings.push(
                "UNSAFE OVERRIDE: TrustedRootSource::UntrustedRpc used; root is NOT independently authenticated."
                    .to_string(),
            );
        }

        let balance_pulse: u128 = proof.balance_pulse.parse().map_err(|_| {
            LightClientError::InvalidProof(format!(
                "invalid balance_pulse u128: {}",
                proof.balance_pulse
            ))
        })?;
        let total_minted_pulse: u128 = proof.total_minted_pulse.parse().map_err(|_| {
            LightClientError::InvalidProof(format!(
                "invalid total_minted_pulse u128: {}",
                proof.total_minted_pulse
            ))
        })?;
        let total_burned_pulse: u128 = proof.total_burned_pulse.parse().map_err(|_| {
            LightClientError::InvalidProof(format!(
                "invalid total_burned_pulse u128: {}",
                proof.total_burned_pulse
            ))
        })?;

        let claimed_smt_root = decode_hex_32(&proof.smt_root_v2)?;
        let claimed_state_root_v2 = decode_hex_32(&proof.state_root_v2)?;
        let tip_hash = decode_hex_32(&proof.tip_hash)?;
        let proof_hex_clean = proof
            .proof_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(proof.proof_hex.trim());
        let proof_bytes = hex::decode(proof_hex_clean)
            .map_err(|e| LightClientError::InvalidProof(format!("invalid proof_hex: {e}")))?;

        // Check anchor metadata consistency before Merkle verification.
        if proof.height != trusted_anchor.height
            || tip_hash != trusted_anchor.block_hash
            || claimed_smt_root != trusted_anchor.smt_root_v2
            || claimed_state_root_v2 != trusted_anchor.state_root_v2
            || total_minted_pulse != trusted_anchor.total_minted_pulse
            || total_burned_pulse != trusted_anchor.total_burned_pulse
        {
            warnings.push("proof metadata or roots do not match trusted anchor".to_string());
            return Ok(VerificationVerdict {
                valid: false,
                trusted_root_used,
                experimental: true,
                warnings,
            });
        }

        let valid = verify_account_proof_against_state_root_v2(
            &proof.address,
            balance_pulse,
            proof.nonce,
            Some(proof.exists),
            &proof_bytes,
            &claimed_smt_root,
            total_minted_pulse,
            total_burned_pulse,
            &trusted_anchor.state_root_v2,
        )?;

        if !valid {
            warnings.push("SMT membership/non-membership proof verification failed".to_string());
        }

        Ok(VerificationVerdict {
            valid,
            trusted_root_used,
            experimental: true,
            warnings,
        })
    }
}

impl StateProofVerifier for LightVerifier {
    fn verify_account_proof(
        &self,
        address: &str,
        balance_pulse: u128,
        nonce: u64,
        proof_bytes: &[u8],
        trusted_anchor: &ExperimentalStateRootV2,
    ) -> Result<VerificationVerdict, String> {
        let trusted_root_used = trusted_anchor.source.is_independently_trusted();
        if !trusted_root_used && !self.allow_untrusted_rpc_override {
            return Err(LightClientError::UntrustedRootSource.to_string());
        }

        let mut warnings = vec![CORE2_EXPERIMENTAL_NOTICE.to_string()];
        if !trusted_root_used {
            warnings.push(
                "UNSAFE OVERRIDE: TrustedRootSource::UntrustedRpc used; root is NOT independently authenticated."
                    .to_string(),
            );
        }

        let valid = verify_account_proof_against_state_root_v2(
            address,
            balance_pulse,
            nonce,
            None,
            proof_bytes,
            &trusted_anchor.smt_root_v2,
            trusted_anchor.total_minted_pulse,
            trusted_anchor.total_burned_pulse,
            &trusted_anchor.state_root_v2,
        )
        .map_err(|e| e.to_string())?;

        if !valid {
            warnings.push("SMT proof verification failed".to_string());
        }

        Ok(VerificationVerdict {
            valid,
            trusted_root_used,
            experimental: true,
            warnings,
        })
    }
}

/// Measures actual OS process Peak Working Set / Resident Set Size in bytes (`Some(bytes)` on
/// Windows via `K32GetProcessMemoryInfo` / `GetCurrentProcess`, or Linux `/proc/self/status`).
pub fn measure_process_peak_ram_bytes() -> Option<u64> {
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmemCounters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        let mut counters = ProcessMemoryCounters {
            cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
            PageFaultCount: 0,
            PeakWorkingSetSize: 0,
            WorkingSetSize: 0,
            QuotaPeakPagedPoolUsage: 0,
            QuotaPagedPoolUsage: 0,
            QuotaPeakNonPagedPoolUsage: 0,
            QuotaNonPagedPoolUsage: 0,
            PagefileUsage: 0,
            PeakPagefileUsage: 0,
        };
        // SAFETY: `counters.cb` matches `size_of::<ProcessMemoryCounters>()` and
        // `GetCurrentProcess()` returns the calling process pseudo-handle.
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok != 0 {
            Some(counters.PeakWorkingSetSize as u64)
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb * 1024);
            }
        }
        None
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        None
    }
}
