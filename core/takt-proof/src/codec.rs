use crate::error::ProofError;
use crate::proof::PaymentProof;
use qrcode::{Color, EcLevel, QrCode};
use serde::{Deserialize, Serialize};

/// URI prefix for full lossless `PaymentProof` QR/URI transport.
pub const QR_URI_PREFIX: &str = "taktproof1:";

/// URI prefix for compact single-QR receipt commitment (used when full ML-DSA-65
/// pubkey + signature exceeds QR v40-L single-symbol capacity of 2,953 bytes).
pub const QR_COMPACT_URI_PREFIX: &str = "taktproof1c:";

/// URI prefix for multi-part lossless QR transport (`taktproof1p:<idx>/<total>:<chunk>`).
pub const QR_PART_URI_PREFIX: &str = "taktproof1p:";

/// Compact single-QR receipt summary bound to the full proof via `proof_digest_sha3_256`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompactQrReceipt {
    pub version: u8,
    pub chain_id: u64,
    pub tx_id: String,
    pub recipient: String,
    pub amount_pulse: u128,
    pub block_height: u64,
    pub state_root_v2: String,
    pub proof_digest_hex: String,
}

impl PaymentProof {
    /// Serializes this `PaymentProof` to pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, ProofError> {
        serde_json::to_string_pretty(self).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Deserializes a `PaymentProof` from JSON.
    pub fn from_json(json: &str) -> Result<Self, ProofError> {
        serde_json::from_str(json).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Exports this `PaymentProof` as a `taktproof1:...` URI.
    pub fn to_qr_uri(&self) -> Result<String, ProofError> {
        let compact_json =
            serde_json::to_vec(self).map_err(|e| ProofError::Serialization(e.to_string()))?;
        Ok(format!("{QR_URI_PREFIX}{}", hex::encode(compact_json)))
    }

    /// Imports a `PaymentProof` from a `taktproof1:...` URI.
    pub fn from_qr_uri(uri: &str) -> Result<Self, ProofError> {
        let trimmed = uri.trim();
        let hex_payload = trimmed
            .strip_prefix(QR_URI_PREFIX)
            .ok_or_else(|| ProofError::QrDecoding("missing 'taktproof1:' prefix".to_string()))?;
        let raw = hex::decode(hex_payload)
            .map_err(|e| ProofError::QrDecoding(format!("invalid hex payload: {e}")))?;
        serde_json::from_slice(&raw)
            .map_err(|e| ProofError::QrDecoding(format!("invalid proof JSON: {e}")))
    }

    /// Builds a compact single-QR receipt commitment URI (`taktproof1c:...`).
    pub fn to_compact_qr_uri(&self) -> Result<String, ProofError> {
        let digest = self.proof_digest_sha3_256()?;
        let compact = CompactQrReceipt {
            version: self.version,
            chain_id: self.chain_id,
            tx_id: self.tx_id.clone(),
            recipient: self.recipient.clone(),
            amount_pulse: self.amount_pulse,
            block_height: self.block_height,
            state_root_v2: self.state_root_v2.clone(),
            proof_digest_hex: hex::encode(digest),
        };
        let bytes =
            serde_json::to_vec(&compact).map_err(|e| ProofError::Serialization(e.to_string()))?;
        Ok(format!("{QR_COMPACT_URI_PREFIX}{}", hex::encode(bytes)))
    }

    /// Decodes a compact single-QR receipt commitment URI (`taktproof1c:...`).
    pub fn from_compact_qr_uri(uri: &str) -> Result<CompactQrReceipt, ProofError> {
        let trimmed = uri.trim();
        let hex_payload = trimmed
            .strip_prefix(QR_COMPACT_URI_PREFIX)
            .ok_or_else(|| ProofError::QrDecoding("missing 'taktproof1c:' prefix".to_string()))?;
        let raw = hex::decode(hex_payload)
            .map_err(|e| ProofError::QrDecoding(format!("invalid hex payload: {e}")))?;
        serde_json::from_slice(&raw)
            .map_err(|e| ProofError::QrDecoding(format!("invalid compact receipt JSON: {e}")))
    }

    /// Renders a QR code as a 2D boolean matrix (`true` = dark module).
    ///
    /// Encodes the full `taktproof1:...` URI when it fits within QR v40-L capacity;
    /// otherwise falls back to the compact `taktproof1c:...` commitment URI (since
    /// ML-DSA-65 public keys + signatures are 5,261 raw bytes).
    pub fn to_qr_modules(&self) -> Result<Vec<Vec<bool>>, ProofError> {
        let code = self.build_single_qr()?;
        let width = code.width();
        let colors = code.to_colors();
        let mut matrix = Vec::with_capacity(width);
        for row in colors.chunks(width) {
            matrix.push(row.iter().map(|c| *c == Color::Dark).collect());
        }
        Ok(matrix)
    }

    /// Renders a QR code as an ASCII/Unicode string suitable for terminal display.
    ///
    /// Uses the full `taktproof1:...` URI when it fits in a single QR symbol, or
    /// the compact `taktproof1c:...` commitment URI otherwise.
    pub fn to_qr_ascii(&self) -> Result<String, ProofError> {
        let code = self.build_single_qr()?;
        Ok(code
            .render::<char>()
            .quiet_zone(true)
            .module_dimensions(2, 1)
            .build())
    }

    /// Splits the full `taktproof1:...` URI into multi-part QR frames (`taktproof1p:<idx>/<total>:<chunk>`)
    /// so even full 5.2 KB+ ML-DSA-65 proofs can be transferred losslessly over QR codes.
    pub fn to_qr_uri_parts(&self, max_chunk_chars: usize) -> Result<Vec<String>, ProofError> {
        if max_chunk_chars < 64 {
            return Err(ProofError::QrEncoding(
                "max_chunk_chars must be at least 64".to_string(),
            ));
        }
        let full = self.to_qr_uri()?;
        let payload = full
            .strip_prefix(QR_URI_PREFIX)
            .ok_or_else(|| ProofError::QrEncoding("internal URI prefix error".to_string()))?;
        let chunks: Vec<&str> = payload
            .as_bytes()
            .chunks(max_chunk_chars)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect();
        let total = chunks.len();
        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| format!("{QR_PART_URI_PREFIX}{}/{total}:{chunk}", i + 1))
            .collect())
    }

    /// Reconstructs a `PaymentProof` from multi-part QR URI frames (`taktproof1p:<idx>/<total>:<chunk>`).
    pub fn from_qr_uri_parts(parts: &[String]) -> Result<Self, ProofError> {
        if parts.is_empty() {
            return Err(ProofError::QrDecoding("no QR parts provided".to_string()));
        }

        let mut expected_total: Option<usize> = None;
        let mut indexed: Vec<(usize, &str)> = Vec::with_capacity(parts.len());

        for part in parts {
            let body = part
                .trim()
                .strip_prefix(QR_PART_URI_PREFIX)
                .ok_or_else(|| {
                    ProofError::QrDecoding("missing 'taktproof1p:' prefix".to_string())
                })?;
            let (header, chunk) = body
                .split_once(':')
                .ok_or_else(|| ProofError::QrDecoding("malformed QR part header".to_string()))?;
            let (idx_str, total_str) = header.split_once('/').ok_or_else(|| {
                ProofError::QrDecoding("malformed QR part index/total".to_string())
            })?;
            let idx: usize = idx_str
                .parse()
                .map_err(|_| ProofError::QrDecoding("invalid part index".to_string()))?;
            let total: usize = total_str
                .parse()
                .map_err(|_| ProofError::QrDecoding("invalid part total".to_string()))?;
            if total == 0 || idx == 0 || idx > total {
                return Err(ProofError::QrDecoding(
                    "QR part index out of bounds".to_string(),
                ));
            }
            match expected_total {
                None => expected_total = Some(total),
                Some(t) if t != total => {
                    return Err(ProofError::QrDecoding(
                        "inconsistent QR part total".to_string(),
                    ))
                }
                _ => {}
            }
            indexed.push((idx, chunk));
        }

        let total = expected_total.unwrap_or(0);
        if indexed.len() != total {
            return Err(ProofError::QrDecoding(format!(
                "expected {total} QR parts, got {}",
                indexed.len()
            )));
        }

        indexed.sort_by_key(|(idx, _)| *idx);
        for (expected_idx, (idx, _)) in indexed.iter().enumerate() {
            if *idx != expected_idx + 1 {
                return Err(ProofError::QrDecoding(format!(
                    "missing or duplicate QR part {}",
                    expected_idx + 1
                )));
            }
        }

        let mut full_uri = String::from(QR_URI_PREFIX);
        for (_, chunk) in indexed {
            full_uri.push_str(chunk);
        }
        Self::from_qr_uri(&full_uri)
    }

    /// Renders each multi-part QR URI frame as an ASCII QR code.
    pub fn to_qr_ascii_parts(&self, max_chunk_chars: usize) -> Result<Vec<String>, ProofError> {
        let parts = self.to_qr_uri_parts(max_chunk_chars)?;
        parts
            .into_iter()
            .map(|p| {
                let code = QrCode::with_error_correction_level(p.as_bytes(), EcLevel::L)
                    .map_err(|e| ProofError::QrEncoding(e.to_string()))?;
                Ok(code
                    .render::<char>()
                    .quiet_zone(true)
                    .module_dimensions(2, 1)
                    .build())
            })
            .collect()
    }

    fn build_single_qr(&self) -> Result<QrCode, ProofError> {
        let full = self.to_qr_uri()?;
        if let Ok(code) = QrCode::with_error_correction_level(full.as_bytes(), EcLevel::L) {
            return Ok(code);
        }
        let compact = self.to_compact_qr_uri()?;
        QrCode::with_error_correction_level(compact.as_bytes(), EcLevel::L)
            .map_err(|e| ProofError::QrEncoding(e.to_string()))
    }
}
