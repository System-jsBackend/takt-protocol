use crate::error::AssetError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::constants::MAINNET_CHAIN_ID;
use takt_core::core2::{AssetId, AssetStandardVersion};
use takt_core::crypto::address_to_hash32;

/// Domain tag for deterministic TAKT-30 AssetId derivation.
pub const TAG_ASSET_ID_V1: &[u8] = b"TAKT30_ASSET_ID_V1:";

/// Maximum allowed length for asset `name`.
pub const MAX_ASSET_NAME_LEN: usize = 64;

/// Maximum allowed length for asset `symbol`.
pub const MAX_ASSET_SYMBOL_LEN: usize = 16;

/// Maximum allowed length for `metadata_uri`.
pub const MAX_METADATA_URI_LEN: usize = 512;

/// Maximum allowed `decimals`.
pub const MAX_ASSET_DECIMALS: u8 = 18;

/// Explicit warning that `metadata_uri` is off-chain and untrusted.
pub const METADATA_URI_UNTRUSTED_NOTICE: &str =
    "UNTRUSTED: metadata_uri is an off-chain pointer and MUST NOT be treated as consensus-verified; verify metadata_hash independently.";

/// Reserved symbols that cannot be registered to prevent native asset impersonation.
pub const RESERVED_SYMBOLS: &[&str] = &["takt", "wtakt"];

/// Reserved names that cannot be registered to prevent native asset impersonation.
pub const RESERVED_NAMES: &[&str] = &[
    "takt",
    "wtakt",
    "takt protocol",
    "wrapped takt",
    "native takt",
    "takt coin",
];

/// Minting policy for a TAKT-30 native asset.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MintPolicy {
    /// Total supply is fixed at creation (`initial_supply == max_supply`).
    FixedSupply,
    /// Issuer may mint up to `max_supply` while authority is `Active`.
    Capped,
    /// Unlimited minting (disabled by default in `AssetRegistryConfig`).
    Unlimited,
}

/// Burning policy for a TAKT-30 native asset.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum BurnPolicy {
    /// Any token holder may burn their own balance.
    HolderCanBurn,
    /// Only the issuer may burn from their own balance.
    IssuerOnly,
    /// Burning is permanently disabled.
    NonBurnable,
}

/// Mint authority lifecycle status.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AuthorityStatus {
    /// Issuer still holds mint authority (subject to `MintPolicy`).
    Active,
    /// Mint authority has been permanently and irreversibly renounced.
    Renounced,
}

/// Configuration for `AssetRegistry` enforcing sandbox/testnet-only and safety defaults.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetRegistryConfig {
    /// Unlimited minting is disabled by default (`false`).
    pub allow_unlimited_mint: bool,
}

/// Canonical metadata for a TAKT-30 native asset.
///
/// Note: `metadata_uri` is strictly **untrusted** off-chain data; clients must
/// validate fetched content against `metadata_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetMetadata {
    pub asset_id: AssetId,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub max_supply: u128,
    pub circulating_supply: u128,
    pub issuer: String,
    pub metadata_uri: String,
    pub metadata_hash: [u8; 32],
    pub creation_height: u64,
    pub mint_policy: MintPolicy,
    pub burn_policy: BurnPolicy,
    pub authority_status: AuthorityStatus,
    pub standard_version: AssetStandardVersion,
}

impl AssetMetadata {
    /// Always returns `true`: `metadata_uri` is never protocol-verified and is always untrusted.
    #[inline]
    pub fn is_metadata_uri_untrusted(&self) -> bool {
        true
    }
}

/// Rejects `MAINNET_CHAIN_ID` (71400) because TAKT-30 is experimental sandbox/testnet-only.
#[inline]
pub fn ensure_non_mainnet_chain(chain_id: u64) -> Result<(), AssetError> {
    if chain_id == MAINNET_CHAIN_ID {
        return Err(AssetError::MainnetRejected(chain_id));
    }
    Ok(())
}

/// Validates a `takt1...` Bech32m address and returns its 32-byte hash.
#[inline]
pub fn validate_takt_address(address: &str) -> Result<[u8; 32], AssetError> {
    address_to_hash32(address).map_err(|e| AssetError::InvalidAddress(e.to_string()))
}

/// Normalizes a string for reserved-name/symbol impersonation checks by trimming and
/// stripping non-alphanumeric ASCII characters, then lowercasing.
fn normalize_impersonation_check(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-' && *c != '.')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Returns `true` if `name` or `symbol` attempts to impersonate native `TAKT` or `wTAKT`.
pub fn is_reserved_name_or_symbol(name: &str, symbol: &str) -> bool {
    let norm_sym = normalize_impersonation_check(symbol);
    let norm_name = normalize_impersonation_check(name);
    let trimmed_name_lower = name.trim().to_lowercase();

    RESERVED_SYMBOLS.iter().any(|r| norm_sym == *r)
        || RESERVED_NAMES
            .iter()
            .any(|r| norm_name == normalize_impersonation_check(r) || trimmed_name_lower == *r)
}

/// Validates asset name, symbol, decimals, and metadata URI.
pub fn validate_asset_metadata_inputs(
    name: &str,
    symbol: &str,
    decimals: u8,
    metadata_uri: &str,
) -> Result<(), AssetError> {
    let name_trimmed = name.trim();
    let symbol_trimmed = symbol.trim();

    if name_trimmed.is_empty() || name_trimmed.len() > MAX_ASSET_NAME_LEN {
        return Err(AssetError::InvalidMetadata(format!(
            "name must be 1..={MAX_ASSET_NAME_LEN} bytes"
        )));
    }
    if symbol_trimmed.is_empty() || symbol_trimmed.len() > MAX_ASSET_SYMBOL_LEN {
        return Err(AssetError::InvalidMetadata(format!(
            "symbol must be 1..={MAX_ASSET_SYMBOL_LEN} bytes"
        )));
    }
    if name.chars().any(|c| c.is_control()) || symbol.chars().any(|c| c.is_control()) {
        return Err(AssetError::InvalidMetadata(
            "name and symbol must not contain control characters".to_string(),
        ));
    }
    if decimals > MAX_ASSET_DECIMALS {
        return Err(AssetError::InvalidMetadata(format!(
            "decimals {decimals} exceeds max {MAX_ASSET_DECIMALS}"
        )));
    }
    if metadata_uri.len() > MAX_METADATA_URI_LEN {
        return Err(AssetError::InvalidMetadata(format!(
            "metadata_uri exceeds max {MAX_METADATA_URI_LEN} bytes"
        )));
    }
    if metadata_uri.chars().any(|c| c.is_control()) {
        return Err(AssetError::InvalidMetadata(
            "metadata_uri must not contain control characters".to_string(),
        ));
    }
    if is_reserved_name_or_symbol(name_trimmed, symbol_trimmed) {
        return Err(AssetError::ReservedNameOrSymbol(format!(
            "name='{name_trimmed}', symbol='{symbol_trimmed}'"
        )));
    }

    Ok(())
}

/// Derives a deterministic 32-byte `AssetId` from creation parameters.
///
/// Symbols are NOT unique identifiers; two assets with identical non-reserved symbols
/// created by different issuers or nonces produce distinct `AssetId`s.
pub fn derive_asset_id(
    chain_id: u64,
    issuer: &str,
    creator_nonce: u64,
    name: &str,
    symbol: &str,
    decimals: u8,
    metadata_hash: &[u8; 32],
) -> AssetId {
    let mut h = Sha3_256::new();
    h.update(TAG_ASSET_ID_V1);
    h.update(chain_id.to_le_bytes());
    h.update((issuer.len() as u32).to_le_bytes());
    h.update(issuer.as_bytes());
    h.update(creator_nonce.to_le_bytes());
    h.update((name.len() as u32).to_le_bytes());
    h.update(name.as_bytes());
    h.update((symbol.len() as u32).to_le_bytes());
    h.update(symbol.as_bytes());
    h.update([decimals]);
    h.update(metadata_hash);
    AssetId(h.finalize().into())
}

/// Formats an `AssetId` as lowercase 64-char hex.
#[inline]
pub fn asset_id_to_hex(asset_id: &AssetId) -> String {
    hex::encode(asset_id.0)
}

/// Parses an `AssetId` from a 64-char hex string (optional `0x` prefix).
pub fn asset_id_from_hex(s: &str) -> Result<AssetId, AssetError> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(clean)
        .map_err(|e| AssetError::InvalidMetadata(format!("invalid asset_id hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        AssetError::InvalidMetadata("asset_id must be exactly 32 bytes (64 hex chars)".to_string())
    })?;
    Ok(AssetId(arr))
}
