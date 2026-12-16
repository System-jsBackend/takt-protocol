use crate::error::AssetError;
use crate::ops::{compute_asset_op_sighash, AssetOp};
use crate::registry::AssetRegistry;
use crate::types::{
    asset_id_from_hex, asset_id_to_hex, derive_asset_id, ensure_non_mainnet_chain,
    validate_asset_metadata_inputs, validate_takt_address, AssetMetadata, BurnPolicy, MintPolicy,
    METADATA_URI_UNTRUSTED_NOTICE,
};
use serde_json::{json, Value};

fn rpc_err(code: i64, message: impl Into<String>) -> AssetError {
    AssetError::RpcError {
        code,
        message: message.into(),
    }
}

fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, AssetError> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| rpc_err(-32602, format!("missing or invalid string param '{key}'")))
}

fn req_u128(params: &Value, key: &str) -> Result<u128, AssetError> {
    match params.get(key) {
        Some(Value::String(s)) => s
            .parse::<u128>()
            .map_err(|_| rpc_err(-32602, format!("invalid u128 string '{key}'"))),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| rpc_err(-32602, format!("invalid u128 number '{key}'"))),
        _ => Err(rpc_err(-32602, format!("missing u128 param '{key}'"))),
    }
}

fn req_u8(params: &Value, key: &str) -> Result<u8, AssetError> {
    let v = params
        .get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_err(-32602, format!("missing or invalid u8 param '{key}'")))?;
    u8::try_from(v).map_err(|_| rpc_err(-32602, format!("'{key}' out of u8 range")))
}

fn req_u64_opt(params: &Value, key: &str) -> Result<Option<u64>, AssetError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| rpc_err(-32602, format!("invalid u64 param '{key}'"))),
        Some(Value::String(s)) => s
            .parse::<u64>()
            .map(Some)
            .map_err(|_| rpc_err(-32602, format!("invalid u64 string '{key}'"))),
        _ => Err(rpc_err(-32602, format!("invalid u64 param '{key}'"))),
    }
}

fn asset_metadata_to_json(meta: &AssetMetadata) -> Value {
    json!({
        "assetId": asset_id_to_hex(&meta.asset_id),
        "name": meta.name,
        "symbol": meta.symbol,
        "decimals": meta.decimals,
        "maxSupply": meta.max_supply.to_string(),
        "circulatingSupply": meta.circulating_supply.to_string(),
        "issuer": meta.issuer,
        "metadataUri": meta.metadata_uri,
        "metadataUriUntrusted": meta.is_metadata_uri_untrusted(),
        "metadataUriWarning": METADATA_URI_UNTRUSTED_NOTICE,
        "metadataHash": hex::encode(meta.metadata_hash),
        "creationHeight": meta.creation_height,
        "mintPolicy": meta.mint_policy,
        "burnPolicy": meta.burn_policy,
        "authorityStatus": meta.authority_status,
        "standardVersion": meta.standard_version,
    })
}

fn parse_hash32_hex(raw: &str) -> Result<[u8; 32], AssetError> {
    let clean = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(clean).map_err(|e| rpc_err(-32602, format!("invalid hex: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| rpc_err(-32602, "expected 32-byte hex string"))?;
    Ok(arr)
}

/// Dispatches TAKT-30 JSON-RPC methods against an `AssetRegistry`.
pub fn dispatch_takt30_rpc(
    method: &str,
    params: &Value,
    registry: &AssetRegistry,
) -> Result<Value, AssetError> {
    match method {
        "takt30_getAsset" => {
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            let meta = registry
                .get_asset(&asset_id)
                .ok_or_else(|| AssetError::AssetNotFound(asset_id_to_hex(&asset_id)))?;
            Ok(asset_metadata_to_json(meta))
        }
        "takt30_listAssets" => {
            let items: Vec<Value> = registry
                .list_assets()
                .into_iter()
                .map(asset_metadata_to_json)
                .collect();
            Ok(json!({
                "experimental": true,
                "chainId": registry.chain_id(),
                "count": items.len(),
                "assets": items,
            }))
        }
        "takt30_balanceOf" => {
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            let address = req_str(params, "address")?;
            validate_takt_address(address)?;
            if registry.get_asset(&asset_id).is_none() {
                return Err(AssetError::AssetNotFound(asset_id_to_hex(&asset_id)));
            }
            let bal = registry.balance_of(&asset_id, address);
            Ok(json!({
                "assetId": asset_id_to_hex(&asset_id),
                "address": address,
                "balance": bal.to_string(),
            }))
        }
        "takt30_totalSupply" => {
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            let supply = registry
                .total_supply(&asset_id)
                .ok_or_else(|| AssetError::AssetNotFound(asset_id_to_hex(&asset_id)))?;
            Ok(json!({
                "assetId": asset_id_to_hex(&asset_id),
                "totalSupply": supply.to_string(),
            }))
        }
        "takt30_allowance" => {
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            let owner = req_str(params, "owner")?;
            let spender = req_str(params, "spender")?;
            validate_takt_address(owner)?;
            validate_takt_address(spender)?;
            if registry.get_asset(&asset_id).is_none() {
                return Err(AssetError::AssetNotFound(asset_id_to_hex(&asset_id)));
            }
            let allowed = registry.allowance(&asset_id, owner, spender);
            Ok(json!({
                "assetId": asset_id_to_hex(&asset_id),
                "owner": owner,
                "spender": spender,
                "allowance": allowed.to_string(),
            }))
        }
        "takt30_getAssetProof" => {
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            let address = req_str(params, "address")?;
            let proof = registry.get_asset_proof(&asset_id, address)?;
            serde_json::to_value(proof).map_err(|e| rpc_err(-32603, e.to_string()))
        }
        "takt30_buildTransfer" => {
            let chain_id = req_u64_opt(params, "chainId")?.unwrap_or_else(|| registry.chain_id());
            ensure_non_mainnet_chain(chain_id)?;
            if chain_id != registry.chain_id() {
                return Err(AssetError::ChainIdMismatch {
                    expected: registry.chain_id(),
                    got: chain_id,
                });
            }
            let signer = req_str(params, "signer")?.to_string();
            validate_takt_address(&signer)?;
            let to = req_str(params, "to")?.to_string();
            validate_takt_address(&to)?;
            let asset_id = asset_id_from_hex(req_str(params, "assetId")?)?;
            if registry.get_asset(&asset_id).is_none() {
                return Err(AssetError::AssetNotFound(asset_id_to_hex(&asset_id)));
            }
            let amount = req_u128(params, "amount")?;
            if amount == 0 {
                return Err(AssetError::InvalidAmount(
                    "transfer amount must be > 0".to_string(),
                ));
            }
            let nonce = req_u64_opt(params, "nonce")?.unwrap_or_else(|| registry.nonce_of(&signer));
            let op = AssetOp::TransferAsset {
                asset_id,
                to,
                amount,
            };
            let sighash = compute_asset_op_sighash(chain_id, &signer, nonce, &op);
            Ok(json!({
                "experimental": true,
                "chainId": chain_id,
                "signer": signer,
                "nonce": nonce,
                "sighashHex": hex::encode(sighash),
                "op": op,
            }))
        }
        "takt30_buildCreateAsset" => {
            let chain_id = req_u64_opt(params, "chainId")?.unwrap_or_else(|| registry.chain_id());
            ensure_non_mainnet_chain(chain_id)?;
            if chain_id != registry.chain_id() {
                return Err(AssetError::ChainIdMismatch {
                    expected: registry.chain_id(),
                    got: chain_id,
                });
            }
            let signer = req_str(params, "signer")?.to_string();
            validate_takt_address(&signer)?;
            let nonce = req_u64_opt(params, "nonce")?.unwrap_or_else(|| registry.nonce_of(&signer));
            let name = req_str(params, "name")?.trim().to_string();
            let symbol = req_str(params, "symbol")?.trim().to_string();
            let decimals = req_u8(params, "decimals")?;
            let initial_supply = req_u128(params, "initialSupply")?;
            let max_supply = req_u128(params, "maxSupply")?;
            let metadata_uri = params
                .get("metadataUri")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let metadata_hash = match params.get("metadataHash").and_then(|v| v.as_str()) {
                Some(h) => parse_hash32_hex(h)?,
                None => [0u8; 32],
            };
            let creation_height = req_u64_opt(params, "creationHeight")?.unwrap_or(0);
            let mint_policy: MintPolicy = match params.get("mintPolicy") {
                Some(v) => serde_json::from_value(v.clone())
                    .map_err(|e| rpc_err(-32602, format!("invalid mintPolicy: {e}")))?,
                None => MintPolicy::Capped,
            };
            let burn_policy: BurnPolicy = match params.get("burnPolicy") {
                Some(v) => serde_json::from_value(v.clone())
                    .map_err(|e| rpc_err(-32602, format!("invalid burnPolicy: {e}")))?,
                None => BurnPolicy::HolderCanBurn,
            };

            validate_asset_metadata_inputs(&name, &symbol, decimals, &metadata_uri)?;
            if mint_policy == MintPolicy::Unlimited && !registry.config().allow_unlimited_mint {
                return Err(AssetError::UnlimitedMintDisabled);
            }

            let predicted_asset_id = derive_asset_id(
                chain_id,
                &signer,
                nonce,
                &name,
                &symbol,
                decimals,
                &metadata_hash,
            );
            let op = AssetOp::CreateAsset {
                name,
                symbol,
                decimals,
                initial_supply,
                max_supply,
                metadata_uri,
                metadata_hash,
                creation_height,
                mint_policy,
                burn_policy,
            };
            let sighash = compute_asset_op_sighash(chain_id, &signer, nonce, &op);
            Ok(json!({
                "experimental": true,
                "chainId": chain_id,
                "signer": signer,
                "nonce": nonce,
                "predictedAssetId": asset_id_to_hex(&predicted_asset_id),
                "sighashHex": hex::encode(sighash),
                "op": op,
            }))
        }
        other => Err(rpc_err(-32601, format!("method not found: {other}"))),
    }
}
