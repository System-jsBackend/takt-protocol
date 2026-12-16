use crate::commitment::{
    canonical_signing_bytes, compute_memo_commitment, compute_sender_commitment,
    compute_timestamp_commitment, decode_hex_32, decode_hex_vec, CanonicalProofFields,
    PAYMENT_PROOF_VERSION, PROVENANCE_DISCLAIMER,
};
use crate::error::ProofError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::constants::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use takt_core::core2::{
    ExperimentalStateRootV2, PaymentVerificationStage, VerificationVerdict,
    CORE2_EXPERIMENTAL_NOTICE,
};
use takt_core::crypto::{address_to_hash32, sign_message, verify_signature};
use takt_core::pow::hash_meets_difficulty;
use takt_core::state::{BlockHeader, ChainState};
use takt_core::wire::{SignedTransaction, TxPayload};
use takt_state_tree::{verify_account_proof_against_state_root_v2, AccountProof};

/// User-controlled selective disclosure policy for `PaymentProof` (ZIP-0311 inspired).
///
/// Redacted fields are omitted from the exported proof together with their blinding factors,
/// while their cryptographic commitments remain bound inside the ML-DSA-65 signature.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DisclosurePolicy {
    pub disclose_sender: bool,
    pub disclose_memo: bool,
    pub disclose_timestamp: bool,
}

impl DisclosurePolicy {
    /// Discloses all optional fields (`sender_address`, `memo`, `timestamp`).
    pub const fn full() -> Self {
        Self {
            disclose_sender: true,
            disclose_memo: true,
            disclose_timestamp: true,
        }
    }

    /// Redacts all optional fields (`sender_address`, `memo`, `timestamp`).
    pub const fn minimal() -> Self {
        Self {
            disclose_sender: false,
            disclose_memo: false,
            disclose_timestamp: false,
        }
    }

    /// Creates a custom selective disclosure policy.
    pub const fn new(disclose_sender: bool, disclose_memo: bool, disclose_timestamp: bool) -> Self {
        Self {
            disclose_sender,
            disclose_memo,
            disclose_timestamp,
        }
    }
}

/// Input parameters used to construct and sign a [`PaymentProof`].
#[derive(Debug, Clone)]
pub struct PaymentProofInput {
    pub chain_id: u64,
    pub tx_id: [u8; 32],
    pub sender_address: String,
    pub recipient: String,
    pub amount_pulse: u128,
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub tx_root: [u8; 32],
    pub state_root_v2: [u8; 32],
    pub memo: Option<String>,
    pub timestamp: u64,
    pub sender_blinding: [u8; 32],
    pub memo_blinding: [u8; 32],
    pub timestamp_blinding: [u8; 32],
    pub disclosure: DisclosurePolicy,
    pub account_proof: Option<AccountProof>,
}

/// Multi-stage verification report separating signature, inclusion, and settlement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PaymentVerificationReport {
    pub signature_valid: bool,
    pub inclusion_verified: bool,
    pub settlement_verified: bool,
    pub confirmations: u64,
    pub canonical_chain_verified: bool,
    pub stage: PaymentVerificationStage,
    pub verdict: VerificationVerdict,
}

/// Canonical settlement policy enforcing minimum confirmation depth and continuous header linkage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SettlementPolicy {
    pub min_confirmations: u64,
    pub require_canonical_tip: bool,
}

impl Default for SettlementPolicy {
    fn default() -> Self {
        Self {
            min_confirmations: 1,
            require_canonical_tip: true,
        }
    }
}

/// Verifiable single-payment receipt for Takt Protocol Core 2.0 (ZIP-0311 inspired).
///
/// # Security & Provenance
/// - Verification uses only the prover's ML-DSA-65 public key (`prover_pubkey_hex`) and an
///   optional independent `ExperimentalStateRootV2` trust anchor. The spending key is
///   **never** included or required.
/// - Proves **payment execution/delivery**, **NOT** the economic source of funds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PaymentProof {
    pub version: u8,
    pub experimental: bool,
    pub provenance_disclaimer: String,
    pub chain_id: u64,
    pub tx_id: String,
    pub recipient: String,
    pub amount_pulse: u128,
    pub block_height: u64,
    pub block_hash: String,
    pub tx_root: String,
    pub state_root_v2: String,
    pub disclosure: DisclosurePolicy,
    pub sender_commitment: String,
    pub memo_commitment: String,
    pub timestamp_commitment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_blinding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_blinding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_blinding: Option<String>,
    pub prover_pubkey_hex: String,
    pub signature_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_proof: Option<AccountProof>,
}

impl PaymentProof {
    /// Constructs and signs a [`PaymentProof`] using the prover's ML-DSA-65 keypair.
    ///
    /// The `secret_key` is used solely to produce the ML-DSA-65 signature and is never
    /// stored in the returned `PaymentProof`.
    pub fn create(
        input: &PaymentProofInput,
        secret_key: &[u8],
        public_key: &[u8],
    ) -> Result<Self, ProofError> {
        if public_key.len() != ML_DSA_65_PK_LEN {
            return Err(ProofError::Crypto(format!(
                "invalid ML-DSA-65 public key length: expected {ML_DSA_65_PK_LEN}, got {}",
                public_key.len()
            )));
        }
        if input.amount_pulse == 0 {
            return Err(ProofError::InvalidField("amount_pulse"));
        }

        let sender_hash32 = address_to_hash32(&input.sender_address)
            .map_err(|e| ProofError::InvalidAddress(e.to_string()))?;
        let recipient_hash32 = address_to_hash32(&input.recipient)
            .map_err(|e| ProofError::InvalidAddress(e.to_string()))?;

        let sender_commitment = compute_sender_commitment(&sender_hash32, &input.sender_blinding);
        let memo_commitment = compute_memo_commitment(input.memo.as_deref(), &input.memo_blinding);
        let timestamp_commitment =
            compute_timestamp_commitment(input.timestamp, &input.timestamp_blinding);

        let canonical_fields = CanonicalProofFields {
            version: PAYMENT_PROOF_VERSION,
            chain_id: input.chain_id,
            tx_id: input.tx_id,
            recipient_hash32,
            amount_pulse: input.amount_pulse,
            block_height: input.block_height,
            block_hash: input.block_hash,
            tx_root: input.tx_root,
            state_root_v2: input.state_root_v2,
            sender_commitment,
            memo_commitment,
            timestamp_commitment,
        };
        let payload = canonical_signing_bytes(&canonical_fields);
        let sig =
            sign_message(&payload, secret_key).map_err(|e| ProofError::Crypto(e.to_string()))?;

        let (sender_address, sender_blinding) = if input.disclosure.disclose_sender {
            (
                Some(input.sender_address.clone()),
                Some(hex::encode(input.sender_blinding)),
            )
        } else {
            (None, None)
        };

        let (memo, memo_blinding) = if input.disclosure.disclose_memo {
            (input.memo.clone(), Some(hex::encode(input.memo_blinding)))
        } else {
            (None, None)
        };

        let (timestamp, timestamp_blinding) = if input.disclosure.disclose_timestamp {
            (
                Some(input.timestamp),
                Some(hex::encode(input.timestamp_blinding)),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            version: PAYMENT_PROOF_VERSION,
            experimental: true,
            provenance_disclaimer: PROVENANCE_DISCLAIMER.to_string(),
            chain_id: input.chain_id,
            tx_id: hex::encode(input.tx_id),
            recipient: input.recipient.clone(),
            amount_pulse: input.amount_pulse,
            block_height: input.block_height,
            block_hash: hex::encode(input.block_hash),
            tx_root: hex::encode(input.tx_root),
            state_root_v2: hex::encode(input.state_root_v2),
            disclosure: input.disclosure,
            sender_commitment: hex::encode(sender_commitment),
            memo_commitment: hex::encode(memo_commitment),
            timestamp_commitment: hex::encode(timestamp_commitment),
            sender_address,
            sender_blinding,
            memo,
            memo_blinding,
            timestamp,
            timestamp_blinding,
            prover_pubkey_hex: hex::encode(public_key),
            signature_hex: hex::encode(sig),
            account_proof: input.account_proof.clone(),
        })
    }

    /// Produces a further-redacted copy of this proof without needing the spending key.
    ///
    /// Returns an error if `policy` requests disclosing a field that was already redacted.
    pub fn redact(&self, policy: DisclosurePolicy) -> Result<Self, ProofError> {
        let mut next = self.clone();

        if policy.disclose_sender && !self.disclosure.disclose_sender {
            return Err(ProofError::InvalidField("sender_address"));
        }
        if policy.disclose_memo && !self.disclosure.disclose_memo {
            return Err(ProofError::InvalidField("memo"));
        }
        if policy.disclose_timestamp && !self.disclosure.disclose_timestamp {
            return Err(ProofError::InvalidField("timestamp"));
        }

        if !policy.disclose_sender {
            next.sender_address = None;
            next.sender_blinding = None;
        }
        if !policy.disclose_memo {
            next.memo = None;
            next.memo_blinding = None;
        }
        if !policy.disclose_timestamp {
            next.timestamp = None;
            next.timestamp_blinding = None;
        }
        next.disclosure = policy;
        Ok(next)
    }

    /// Computes the canonical `TAKT_PROOF_V1:` signing bytes for this proof.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ProofError> {
        if self.version != PAYMENT_PROOF_VERSION {
            return Err(ProofError::UnsupportedVersion(self.version));
        }
        let recipient_hash32 = address_to_hash32(&self.recipient)
            .map_err(|e| ProofError::InvalidAddress(e.to_string()))?;
        let fields = CanonicalProofFields {
            version: self.version,
            chain_id: self.chain_id,
            tx_id: decode_hex_32("tx_id", &self.tx_id)?,
            recipient_hash32,
            amount_pulse: self.amount_pulse,
            block_height: self.block_height,
            block_hash: decode_hex_32("block_hash", &self.block_hash)?,
            tx_root: decode_hex_32("tx_root", &self.tx_root)?,
            state_root_v2: decode_hex_32("state_root_v2", &self.state_root_v2)?,
            sender_commitment: decode_hex_32("sender_commitment", &self.sender_commitment)?,
            memo_commitment: decode_hex_32("memo_commitment", &self.memo_commitment)?,
            timestamp_commitment: decode_hex_32(
                "timestamp_commitment",
                &self.timestamp_commitment,
            )?,
        };
        Ok(canonical_signing_bytes(&fields))
    }

    /// Returns the SHA3-256 digest of the canonical `TAKT_PROOF_V1:` signing payload.
    pub fn proof_digest_sha3_256(&self) -> Result<[u8; 32], ProofError> {
        let payload = self.canonical_bytes()?;
        let mut h = Sha3_256::new();
        h.update(&payload);
        Ok(h.finalize().into())
    }

    /// Verifies the payment proof without any spending key.
    ///
    /// - Rejects wrong `chain_id`, wrong `expected_recipient`, zero `amount_pulse`,
    ///   tampered commitments, invalid ML-DSA-65 signatures, and `TrustedRootSource::UntrustedRpc`.
    /// - If `trusted_anchor` is `Some(anchor)`, verifies `block_height`, `block_hash`,
    ///   `state_root_v2`, and any attached `takt_state_tree::AccountProof` against `anchor`.
    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_recipient: Option<&str>,
        trusted_anchor: Option<&ExperimentalStateRootV2>,
    ) -> Result<VerificationVerdict, ProofError> {
        if self.version != PAYMENT_PROOF_VERSION {
            return Err(ProofError::UnsupportedVersion(self.version));
        }
        if self.chain_id != expected_chain_id {
            return Err(ProofError::NetworkMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            });
        }
        if self.amount_pulse == 0 {
            return Err(ProofError::InvalidField("amount_pulse"));
        }
        if self.provenance_disclaimer.trim().is_empty() {
            return Err(ProofError::InvalidField("provenance_disclaimer"));
        }

        // Validate recipient address and optional expected recipient match.
        let _ = address_to_hash32(&self.recipient)
            .map_err(|e| ProofError::InvalidAddress(e.to_string()))?;
        if let Some(expected) = expected_recipient {
            if self.recipient != expected {
                return Err(ProofError::RecipientMismatch {
                    expected: expected.to_string(),
                    actual: self.recipient.clone(),
                });
            }
        }

        // Verify selective disclosure commitments and ensure redacted fields are absent.
        self.verify_selective_disclosure()?;

        // Verify ML-DSA-65 signature over domain-separated canonical bytes.
        let canonical = self.canonical_bytes()?;
        let pubkey_bytes = decode_hex_vec("prover_pubkey_hex", &self.prover_pubkey_hex)?;
        if pubkey_bytes.len() != ML_DSA_65_PK_LEN {
            return Err(ProofError::Crypto(format!(
                "invalid ML-DSA-65 public key length: expected {ML_DSA_65_PK_LEN}, got {}",
                pubkey_bytes.len()
            )));
        }
        let sig_bytes = decode_hex_vec("signature_hex", &self.signature_hex)?;
        if sig_bytes.len() != ML_DSA_65_SIG_LEN {
            return Err(ProofError::Crypto(format!(
                "invalid ML-DSA-65 signature length: expected {ML_DSA_65_SIG_LEN}, got {}",
                sig_bytes.len()
            )));
        }
        if !verify_signature(&canonical, &sig_bytes, &pubkey_bytes) {
            return Err(ProofError::InvalidSignature);
        }

        let mut warnings = vec![CORE2_EXPERIMENTAL_NOTICE.to_string()];
        let trusted_root_used = match trusted_anchor {
            Some(anchor) => {
                self.verify_against_anchor(anchor)?;
                true
            }
            None => {
                warnings.push(
                    "No independent ExperimentalStateRootV2 trust anchor supplied; signature and commitments verified, but block/state inclusion is unanchored."
                        .to_string(),
                );
                false
            }
        };

        Ok(VerificationVerdict {
            valid: true,
            trusted_root_used,
            experimental: self.experimental,
            warnings,
        })
    }

    /// Strict offline verification requiring an independently trusted [`ExperimentalStateRootV2`].
    pub fn verify_with_trusted_anchor(
        &self,
        expected_chain_id: u64,
        expected_recipient: Option<&str>,
        trusted_anchor: &ExperimentalStateRootV2,
    ) -> Result<VerificationVerdict, ProofError> {
        self.verify(expected_chain_id, expected_recipient, Some(trusted_anchor))
    }

    /// Full multi-stage verification separating `SignatureValid`, `InclusionVerified`, and
    /// `SettlementVerified`.
    ///
    /// - Verifies ML-DSA-65 signature & selective disclosure (`SignatureValid`).
    /// - Verifies `tx.tx_hash() == proof.tx_id`, canonical `Transfer` payload (`recipient`,
    ///   `amount_pulse`, optional `sender`), `ChainState::compute_tx_root(block_txs) == header.tx_root == proof.tx_root`,
    ///   `header.block_hash_hex() == proof.block_hash`, and PoW target (`InclusionVerified`).
    /// - Marks `SettlementVerified` **only** when `InclusionVerified` AND `trusted_anchor` is
    ///   present, independently trusted, and matches `(block_height, block_hash, state_root_v2)`.
    pub fn verify_with_tx_inclusion(
        &self,
        expected_chain_id: u64,
        expected_recipient: Option<&str>,
        tx: &SignedTransaction,
        block_txs: &[SignedTransaction],
        header: &BlockHeader,
        trusted_anchor: Option<&ExperimentalStateRootV2>,
    ) -> Result<PaymentVerificationReport, ProofError> {
        // Stage 1: Signature + selective disclosure
        let sig_verdict = self.verify(expected_chain_id, expected_recipient, None)?;

        // Stage 2: Transaction inclusion + block header binding
        if tx.chain_id != self.chain_id || header.chain_id != self.chain_id {
            return Err(ProofError::NetworkMismatch {
                expected: self.chain_id,
                actual: tx.chain_id,
            });
        }
        let tx_hash = tx
            .tx_hash()
            .map_err(|_| ProofError::InvalidField("tx_id"))?;
        if hex::encode(tx_hash) != self.tx_id {
            return Err(ProofError::InvalidField("tx_id"));
        }
        match &tx.payload {
            TxPayload::Transfer {
                sender,
                recipient,
                amount_pulse,
                ..
            } => {
                if recipient != &self.recipient {
                    return Err(ProofError::RecipientMismatch {
                        expected: self.recipient.clone(),
                        actual: recipient.clone(),
                    });
                }
                let amt: u128 = amount_pulse
                    .parse()
                    .map_err(|_| ProofError::InvalidField("amount_pulse"))?;
                if amt != self.amount_pulse {
                    return Err(ProofError::InvalidField("amount_pulse"));
                }
                if let Some(disclosed_sender) = &self.sender_address {
                    if disclosed_sender != sender {
                        return Err(ProofError::CommitmentMismatch("sender_address"));
                    }
                }
            }
            _ => return Err(ProofError::InvalidField("tx_payload")),
        }

        if !block_txs
            .iter()
            .any(|candidate| candidate.tx_hash().ok() == Some(tx_hash))
        {
            return Err(ProofError::InvalidField("tx_inclusion"));
        }
        let computed_tx_root = ChainState::compute_tx_root(block_txs)
            .map_err(|_| ProofError::InvalidField("tx_root"))?;
        if computed_tx_root != header.tx_root || header.tx_root != self.tx_root {
            return Err(ProofError::InvalidField("tx_root"));
        }
        if header.height != self.block_height || header.block_hash_hex() != self.block_hash {
            return Err(ProofError::RootAnchorMismatch);
        }
        if !hash_meets_difficulty(&header.pow_hash(), header.difficulty) {
            return Err(ProofError::InvalidField("header_pow"));
        }

        // Stage 3: Settlement verification requires independent trust root
        let mut warnings = sig_verdict.warnings;
        let settlement_verified = match trusted_anchor {
            Some(anchor) => {
                self.verify_against_anchor(anchor)?;
                true
            }
            None => {
                warnings.push(
                    "Inclusion verified against supplied header, but no independent trust anchor supplied; SettlementVerified is false."
                        .to_string(),
                );
                false
            }
        };

        let stage = if settlement_verified {
            PaymentVerificationStage::SettlementVerified
        } else {
            PaymentVerificationStage::InclusionVerified
        };

        Ok(PaymentVerificationReport {
            signature_valid: true,
            inclusion_verified: true,
            settlement_verified,
            confirmations: if settlement_verified { 1 } else { 0 },
            canonical_chain_verified: settlement_verified,
            stage,
            verdict: VerificationVerdict {
                valid: true,
                trusted_root_used: settlement_verified,
                experimental: self.experimental,
                warnings,
            },
        })
    }

    /// Canonical chain-linkage & confirmation-depth enforced payment verification.
    ///
    /// - `header_window` must contain consecutive canonical headers ending at the tip whose
    ///   `prev_hash` links are intact (`window[i].prev_hash == window[i-1].block_hash_hex()`),
    ///   containing `header` (at `self.block_height`).
    /// - Requires `confirmations = (tip.height - header.height) + 1 >= policy.min_confirmations`
    ///   and an independent `trusted_anchor` at the tip or payment height before returning
    ///   `SettlementVerified`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_tx_inclusion_policy(
        &self,
        expected_chain_id: u64,
        expected_recipient: Option<&str>,
        tx: &SignedTransaction,
        block_txs: &[SignedTransaction],
        header: &BlockHeader,
        header_window: &[BlockHeader],
        trusted_anchor: Option<&ExperimentalStateRootV2>,
        policy: SettlementPolicy,
    ) -> Result<PaymentVerificationReport, ProofError> {
        let mut report = self.verify_with_tx_inclusion(
            expected_chain_id,
            expected_recipient,
            tx,
            block_txs,
            header,
            None,
        )?;

        let mut canonical_chain_verified = !header_window.is_empty();
        for w in header_window.windows(2) {
            if w[1].height != w[0].height + 1 || w[1].prev_hash != w[0].block_hash_hex() {
                canonical_chain_verified = false;
                break;
            }
            if !hash_meets_difficulty(&w[1].pow_hash(), w[1].difficulty) {
                canonical_chain_verified = false;
                break;
            }
        }
        let in_window = header_window
            .iter()
            .any(|h| h.height == header.height && h.block_hash_hex() == header.block_hash_hex());
        canonical_chain_verified &= in_window;

        let confirmations = if canonical_chain_verified {
            header_window
                .last()
                .map(|tip| tip.height.saturating_sub(header.height) + 1)
                .unwrap_or(0)
        } else {
            0
        };

        let mut warnings = report.verdict.warnings.clone();
        let settlement_verified = if !canonical_chain_verified && policy.require_canonical_tip {
            warnings.push(
                "Header is not linked into canonical header_window; SettlementVerified is false."
                    .to_string(),
            );
            false
        } else if confirmations < policy.min_confirmations {
            warnings.push(format!(
                "Insufficient confirmation depth: have {confirmations}, need {}.",
                policy.min_confirmations
            ));
            false
        } else if let Some(anchor) = trusted_anchor {
            if !anchor.source.is_independently_trusted() {
                return Err(ProofError::UntrustedRootSource);
            }
            // Anchor may pin either the canonical tip in header_window or the block itself.
            let anchor_matches_window = header_window
                .iter()
                .any(|h| h.height == anchor.height && h.block_hash() == anchor.block_hash);
            if !anchor_matches_window {
                return Err(ProofError::RootAnchorMismatch);
            }
            if anchor.height == self.block_height {
                self.verify_against_anchor(anchor)?;
            }
            true
        } else {
            warnings.push(
                "No independent trust anchor supplied; SettlementVerified is false.".to_string(),
            );
            false
        };

        report.confirmations = confirmations;
        report.canonical_chain_verified = canonical_chain_verified;
        report.settlement_verified = settlement_verified;
        report.verdict.trusted_root_used = settlement_verified;
        report.verdict.warnings = warnings;
        report.stage = if settlement_verified {
            PaymentVerificationStage::SettlementVerified
        } else {
            PaymentVerificationStage::InclusionVerified
        };
        Ok(report)
    }

    fn verify_selective_disclosure(&self) -> Result<(), ProofError> {
        // Sender
        if self.disclosure.disclose_sender {
            let sender = self
                .sender_address
                .as_deref()
                .ok_or(ProofError::InvalidField("sender_address"))?;
            let blinding_hex = self
                .sender_blinding
                .as_deref()
                .ok_or(ProofError::InvalidField("sender_blinding"))?;
            let sender_hash32 =
                address_to_hash32(sender).map_err(|e| ProofError::InvalidAddress(e.to_string()))?;
            let blinding = decode_hex_32("sender_blinding", blinding_hex)?;
            let expected = decode_hex_32("sender_commitment", &self.sender_commitment)?;
            if compute_sender_commitment(&sender_hash32, &blinding) != expected {
                return Err(ProofError::CommitmentMismatch("sender_address"));
            }
        } else if self.sender_address.is_some() || self.sender_blinding.is_some() {
            return Err(ProofError::InvalidField("sender_address"));
        }

        // Memo
        if self.disclosure.disclose_memo {
            let blinding_hex = self
                .memo_blinding
                .as_deref()
                .ok_or(ProofError::InvalidField("memo_blinding"))?;
            let blinding = decode_hex_32("memo_blinding", blinding_hex)?;
            let expected = decode_hex_32("memo_commitment", &self.memo_commitment)?;
            if compute_memo_commitment(self.memo.as_deref(), &blinding) != expected {
                return Err(ProofError::CommitmentMismatch("memo"));
            }
        } else if self.memo.is_some() || self.memo_blinding.is_some() {
            return Err(ProofError::InvalidField("memo"));
        }

        // Timestamp
        if self.disclosure.disclose_timestamp {
            let ts = self
                .timestamp
                .ok_or(ProofError::InvalidField("timestamp"))?;
            let blinding_hex = self
                .timestamp_blinding
                .as_deref()
                .ok_or(ProofError::InvalidField("timestamp_blinding"))?;
            let blinding = decode_hex_32("timestamp_blinding", blinding_hex)?;
            let expected = decode_hex_32("timestamp_commitment", &self.timestamp_commitment)?;
            if compute_timestamp_commitment(ts, &blinding) != expected {
                return Err(ProofError::CommitmentMismatch("timestamp"));
            }
        } else if self.timestamp.is_some() || self.timestamp_blinding.is_some() {
            return Err(ProofError::InvalidField("timestamp"));
        }

        Ok(())
    }

    fn verify_against_anchor(&self, anchor: &ExperimentalStateRootV2) -> Result<(), ProofError> {
        if !anchor.source.is_independently_trusted() {
            return Err(ProofError::UntrustedRootSource);
        }

        let block_hash = decode_hex_32("block_hash", &self.block_hash)?;
        let state_root_v2 = decode_hex_32("state_root_v2", &self.state_root_v2)?;

        if anchor.height != self.block_height
            || anchor.block_hash != block_hash
            || anchor.state_root_v2 != state_root_v2
        {
            return Err(ProofError::RootAnchorMismatch);
        }

        if let Some(ap) = &self.account_proof {
            verify_attached_account_proof(ap, anchor)?;
        }

        Ok(())
    }
}

fn verify_attached_account_proof(
    ap: &AccountProof,
    anchor: &ExperimentalStateRootV2,
) -> Result<(), ProofError> {
    let proof_bytes = decode_hex_vec("account_proof.proof_hex", &ap.proof_hex)?;
    let claimed_smt_root = decode_hex_32("account_proof.smt_root_v2", &ap.smt_root_v2)?;
    let balance_pulse: u128 = ap
        .balance_pulse
        .parse()
        .map_err(|_| ProofError::StateTree("invalid account_proof.balance_pulse".to_string()))?;
    let total_minted: u128 = ap.total_minted_pulse.parse().map_err(|_| {
        ProofError::StateTree("invalid account_proof.total_minted_pulse".to_string())
    })?;
    let total_burned: u128 = ap.total_burned_pulse.parse().map_err(|_| {
        ProofError::StateTree("invalid account_proof.total_burned_pulse".to_string())
    })?;

    let valid = verify_account_proof_against_state_root_v2(
        &ap.address,
        balance_pulse,
        ap.nonce,
        Some(ap.exists),
        &proof_bytes,
        &claimed_smt_root,
        total_minted,
        total_burned,
        &anchor.state_root_v2,
    )
    .map_err(|e| ProofError::StateTree(e.to_string()))?;

    if !valid {
        return Err(ProofError::StateTree(
            "attached AccountProof failed verification against trusted state_root_v2".to_string(),
        ));
    }
    Ok(())
}
