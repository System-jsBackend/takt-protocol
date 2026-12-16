use serde_json::json;
use takt_assets::{
    asset_id_to_hex, dispatch_takt30_rpc, sign_asset_op, verify_asset_balance_proof, AssetError,
    AssetOp, AssetRegistry, AssetRegistryConfig, AuthorityStatus, BurnPolicy, MintPolicy,
    MultiAssetShieldInterface, SandboxMultiAssetShield,
};
use takt_core::constants::{MAINNET_CHAIN_ID, TESTNET_CHAIN_ID};
use takt_core::core2::AssetStandardVersion;
use takt_core::crypto::generate_keypair_from_seed;

fn kp(seed_byte: u8) -> takt_core::crypto::TaktKeypair {
    generate_keypair_from_seed([seed_byte; 32]).expect("keypair generation")
}

#[test]
fn test_all_8_operations_and_supply_separation() {
    let issuer = kp(1);
    let alice = kp(2);
    let bob = kp(3);
    let spender = kp(4);

    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    // 1. CreateAsset
    let create_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Sandbox USD".to_string(),
            symbol: "sUSD".to_string(),
            decimals: 6,
            initial_supply: 1_000_000,
            max_supply: 5_000_000,
            metadata_uri: "https://example.invalid/susd.json".to_string(),
            metadata_hash: [0xAB; 32],
            creation_height: 42,
            mint_policy: MintPolicy::Capped,
            burn_policy: BurnPolicy::HolderCanBurn,
        },
    )
    .expect("sign create");

    let receipt = reg.apply_signed_op(&create_op).expect("apply create");
    assert_eq!(receipt.native_takt_minted, 0);
    let asset_id = receipt.asset_id;

    let meta = reg.get_asset(&asset_id).expect("asset exists");
    assert_eq!(meta.symbol, "sUSD");
    assert_eq!(meta.circulating_supply, 1_000_000);
    assert_eq!(meta.max_supply, 5_000_000);
    assert_eq!(meta.standard_version, AssetStandardVersion::Takt30V1);
    assert!(meta.is_metadata_uri_untrusted());
    assert_eq!(reg.balance_of(&asset_id, &issuer.address), 1_000_000);

    // 2. MintAsset
    let mint_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        1,
        AssetOp::MintAsset {
            asset_id,
            to: alice.address.clone(),
            amount: 500_000,
        },
    )
    .expect("sign mint");
    let mint_receipt = reg.apply_signed_op(&mint_op).expect("apply mint");
    assert_eq!(mint_receipt.native_takt_minted, 0);
    assert_eq!(reg.balance_of(&asset_id, &alice.address), 500_000);
    assert_eq!(reg.total_supply(&asset_id), Some(1_500_000));

    // 3. TransferAsset
    let transfer_op = sign_asset_op(
        &alice,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::TransferAsset {
            asset_id,
            to: bob.address.clone(),
            amount: 200_000,
        },
    )
    .expect("sign transfer");
    reg.apply_signed_op(&transfer_op).expect("apply transfer");
    assert_eq!(reg.balance_of(&asset_id, &alice.address), 300_000);
    assert_eq!(reg.balance_of(&asset_id, &bob.address), 200_000);

    // 4. BurnAsset
    let burn_op = sign_asset_op(
        &bob,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::BurnAsset {
            asset_id,
            amount: 50_000,
        },
    )
    .expect("sign burn");
    reg.apply_signed_op(&burn_op).expect("apply burn");
    assert_eq!(reg.balance_of(&asset_id, &bob.address), 150_000);
    assert_eq!(reg.total_supply(&asset_id), Some(1_450_000));

    // 5. ApproveAllowance
    let approve_op = sign_asset_op(
        &alice,
        TESTNET_CHAIN_ID,
        1,
        AssetOp::ApproveAllowance {
            asset_id,
            spender: spender.address.clone(),
            amount: 120_000,
        },
    )
    .expect("sign approve");
    reg.apply_signed_op(&approve_op).expect("apply approve");
    assert_eq!(
        reg.allowance(&asset_id, &alice.address, &spender.address),
        120_000
    );

    // 6. TransferFrom
    let transfer_from_op = sign_asset_op(
        &spender,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::TransferFrom {
            asset_id,
            owner: alice.address.clone(),
            to: bob.address.clone(),
            amount: 70_000,
        },
    )
    .expect("sign transfer_from");
    reg.apply_signed_op(&transfer_from_op)
        .expect("apply transfer_from");
    assert_eq!(reg.balance_of(&asset_id, &alice.address), 230_000);
    assert_eq!(reg.balance_of(&asset_id, &bob.address), 220_000);
    assert_eq!(
        reg.allowance(&asset_id, &alice.address, &spender.address),
        50_000
    );

    // 7. RevokeAllowance
    let revoke_op = sign_asset_op(
        &alice,
        TESTNET_CHAIN_ID,
        2,
        AssetOp::RevokeAllowance {
            asset_id,
            spender: spender.address.clone(),
        },
    )
    .expect("sign revoke");
    reg.apply_signed_op(&revoke_op).expect("apply revoke");
    assert_eq!(
        reg.allowance(&asset_id, &alice.address, &spender.address),
        0
    );

    // 8. RenounceMintAuthority (irreversible)
    let renounce_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        2,
        AssetOp::RenounceMintAuthority { asset_id },
    )
    .expect("sign renounce");
    reg.apply_signed_op(&renounce_op).expect("apply renounce");
    let meta_after = reg.get_asset(&asset_id).expect("asset exists");
    assert_eq!(meta_after.authority_status, AuthorityStatus::Renounced);

    // Subsequent mint fails permanently
    let mint_after_renounce = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        3,
        AssetOp::MintAsset {
            asset_id,
            to: alice.address.clone(),
            amount: 1,
        },
    )
    .expect("sign mint after renounce");
    assert!(matches!(
        reg.apply_signed_op(&mint_after_renounce),
        Err(AssetError::MintAuthorityRenounced)
    ));

    // Second renounce also fails
    let renounce_again = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        3,
        AssetOp::RenounceMintAuthority { asset_id },
    )
    .expect("sign renounce again");
    assert!(matches!(
        reg.apply_signed_op(&renounce_again),
        Err(AssetError::MintAuthorityAlreadyRenounced)
    ));
}

#[test]
fn test_symbol_not_unique_and_no_cross_asset_conversion() {
    let issuer1 = kp(10);
    let issuer2 = kp(11);
    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    let op1 = sign_asset_op(
        &issuer1,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Alpha Gold".to_string(),
            symbol: "GOLD".to_string(),
            decimals: 8,
            initial_supply: 100,
            max_supply: 100,
            metadata_uri: String::new(),
            metadata_hash: [1u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::FixedSupply,
            burn_policy: BurnPolicy::NonBurnable,
        },
    )
    .unwrap();

    let op2 = sign_asset_op(
        &issuer2,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Beta Gold".to_string(),
            symbol: "GOLD".to_string(),
            decimals: 8,
            initial_supply: 200,
            max_supply: 200,
            metadata_uri: String::new(),
            metadata_hash: [2u8; 32],
            creation_height: 2,
            mint_policy: MintPolicy::FixedSupply,
            burn_policy: BurnPolicy::NonBurnable,
        },
    )
    .unwrap();

    let id1 = reg.apply_signed_op(&op1).unwrap().asset_id;
    let id2 = reg.apply_signed_op(&op2).unwrap().asset_id;
    assert_ne!(id1, id2);
    assert_eq!(reg.balance_of(&id1, &issuer2.address), 0);
    assert_eq!(reg.balance_of(&id2, &issuer1.address), 0);
}

#[test]
fn test_unauthorized_mint_and_unlimited_disabled_by_default() {
    let issuer = kp(20);
    let attacker = kp(21);
    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    // Unlimited mint disabled by default
    let unlimited_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Infinite".to_string(),
            symbol: "INF".to_string(),
            decimals: 6,
            initial_supply: 100,
            max_supply: 0,
            metadata_uri: String::new(),
            metadata_hash: [0u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::Unlimited,
            burn_policy: BurnPolicy::HolderCanBurn,
        },
    )
    .unwrap();
    assert!(matches!(
        reg.apply_signed_op(&unlimited_op),
        Err(AssetError::UnlimitedMintDisabled)
    ));

    // Create valid Capped asset
    let create_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Test Coin".to_string(),
            symbol: "TST".to_string(),
            decimals: 6,
            initial_supply: 100,
            max_supply: 1_000,
            metadata_uri: String::new(),
            metadata_hash: [0u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::Capped,
            burn_policy: BurnPolicy::HolderCanBurn,
        },
    )
    .unwrap();
    let asset_id = reg.apply_signed_op(&create_op).unwrap().asset_id;

    // Attacker tries to mint
    let bad_mint = sign_asset_op(
        &attacker,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::MintAsset {
            asset_id,
            to: attacker.address.clone(),
            amount: 50,
        },
    )
    .unwrap();
    assert!(matches!(
        reg.apply_signed_op(&bad_mint),
        Err(AssetError::Unauthorized(_))
    ));
}

#[test]
fn test_impersonation_protection() {
    let issuer = kp(30);
    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    for (name, sym) in [
        ("Takt Token", "TAKT"),
        ("Wrapped TAKT", "wTAKT"),
        ("Fake", "W_TAKT"),
        ("Native TAKT", "FAKT"),
    ] {
        let op = sign_asset_op(
            &issuer,
            TESTNET_CHAIN_ID,
            0,
            AssetOp::CreateAsset {
                name: name.to_string(),
                symbol: sym.to_string(),
                decimals: 12,
                initial_supply: 1000,
                max_supply: 1000,
                metadata_uri: String::new(),
                metadata_hash: [0u8; 32],
                creation_height: 1,
                mint_policy: MintPolicy::FixedSupply,
                burn_policy: BurnPolicy::NonBurnable,
            },
        )
        .unwrap();
        assert!(
            matches!(
                reg.apply_signed_op(&op),
                Err(AssetError::ReservedNameOrSymbol(_))
            ),
            "expected impersonation rejection for ({name}, {sym})"
        );
    }
}

#[test]
fn test_mainnet_and_wrong_chain_and_replay_rejected() {
    let issuer = kp(40);
    assert!(matches!(
        AssetRegistry::new(MAINNET_CHAIN_ID, AssetRegistryConfig::default()),
        Err(AssetError::MainnetRejected(MAINNET_CHAIN_ID))
    ));
    assert!(matches!(
        sign_asset_op(
            &issuer,
            MAINNET_CHAIN_ID,
            0,
            AssetOp::BurnAsset {
                asset_id: takt_core::core2::AssetId([0u8; 32]),
                amount: 1,
            }
        ),
        Err(AssetError::MainnetRejected(MAINNET_CHAIN_ID))
    ));

    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    // Wrong chain_id
    let wrong_chain_op = sign_asset_op(
        &issuer,
        99999,
        0,
        AssetOp::CreateAsset {
            name: "Other".to_string(),
            symbol: "OTH".to_string(),
            decimals: 6,
            initial_supply: 10,
            max_supply: 10,
            metadata_uri: String::new(),
            metadata_hash: [0u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::FixedSupply,
            burn_policy: BurnPolicy::NonBurnable,
        },
    )
    .unwrap();
    assert!(matches!(
        reg.apply_signed_op(&wrong_chain_op),
        Err(AssetError::ChainIdMismatch { .. })
    ));

    // Replay protection (nonce 0 succeeds, replaying nonce 0 fails)
    let valid_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Valid".to_string(),
            symbol: "VLD".to_string(),
            decimals: 6,
            initial_supply: 100,
            max_supply: 100,
            metadata_uri: String::new(),
            metadata_hash: [0u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::FixedSupply,
            burn_policy: BurnPolicy::NonBurnable,
        },
    )
    .unwrap();
    reg.apply_signed_op(&valid_op).unwrap();
    assert!(matches!(
        reg.apply_signed_op(&valid_op),
        Err(AssetError::InvalidNonce {
            expected: 1,
            got: 0,
            ..
        })
    ));
}

#[test]
fn test_smt_asset_proof_and_rpc_dispatch() {
    let issuer = kp(50);
    let alice = kp(51);
    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    // Test takt30_buildCreateAsset RPC
    let build_create = dispatch_takt30_rpc(
        "takt30_buildCreateAsset",
        &json!({
            "signer": issuer.address,
            "name": "Proof Token",
            "symbol": "PRF",
            "decimals": 6,
            "initialSupply": "5000",
            "maxSupply": "10000",
            "metadataUri": "ipfs://untrusted-pointer",
        }),
        &reg,
    )
    .expect("buildCreateAsset");
    let predicted_id = build_create["predictedAssetId"]
        .as_str()
        .unwrap()
        .to_string();

    let create_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Proof Token".to_string(),
            symbol: "PRF".to_string(),
            decimals: 6,
            initial_supply: 5000,
            max_supply: 10000,
            metadata_uri: "ipfs://untrusted-pointer".to_string(),
            metadata_hash: [0u8; 32],
            creation_height: 0,
            mint_policy: MintPolicy::Capped,
            burn_policy: BurnPolicy::HolderCanBurn,
        },
    )
    .unwrap();
    let asset_id = reg.apply_signed_op(&create_op).unwrap().asset_id;
    assert_eq!(asset_id_to_hex(&asset_id), predicted_id);

    // SMT membership proof for issuer (5000) & non-membership proof for alice (0)
    let root = reg.smt_root();
    let issuer_proof = reg.get_asset_proof(&asset_id, &issuer.address).unwrap();
    assert!(issuer_proof.exists);
    assert_eq!(issuer_proof.namespace, "TAKT30_SMT_V1:BAL:");
    let proof_bytes = hex::decode(&issuer_proof.proof_hex).unwrap();
    assert!(
        verify_asset_balance_proof(&asset_id, &issuer.address, 5000, &proof_bytes, &root).unwrap()
    );
    assert!(
        !verify_asset_balance_proof(&asset_id, &issuer.address, 4999, &proof_bytes, &root).unwrap()
    );

    let alice_proof = reg.get_asset_proof(&asset_id, &alice.address).unwrap();
    assert!(!alice_proof.exists);
    let alice_proof_bytes = hex::decode(&alice_proof.proof_hex).unwrap();
    assert!(
        verify_asset_balance_proof(&asset_id, &alice.address, 0, &alice_proof_bytes, &root)
            .unwrap()
    );

    // RPC read endpoints
    let get_asset =
        dispatch_takt30_rpc("takt30_getAsset", &json!({ "assetId": predicted_id }), &reg)
            .expect("getAsset");
    assert_eq!(get_asset["symbol"], "PRF");
    assert_eq!(get_asset["metadataUriUntrusted"], true);

    let list_assets =
        dispatch_takt30_rpc("takt30_listAssets", &json!({}), &reg).expect("listAssets");
    assert_eq!(list_assets["count"], 1);

    let bal = dispatch_takt30_rpc(
        "takt30_balanceOf",
        &json!({ "assetId": predicted_id, "address": issuer.address }),
        &reg,
    )
    .expect("balanceOf");
    assert_eq!(bal["balance"], "5000");

    let supply = dispatch_takt30_rpc(
        "takt30_totalSupply",
        &json!({ "assetId": predicted_id }),
        &reg,
    )
    .expect("totalSupply");
    assert_eq!(supply["totalSupply"], "5000");

    let allow = dispatch_takt30_rpc(
        "takt30_allowance",
        &json!({ "assetId": predicted_id, "owner": issuer.address, "spender": alice.address }),
        &reg,
    )
    .expect("allowance");
    assert_eq!(allow["allowance"], "0");

    let rpc_proof = dispatch_takt30_rpc(
        "takt30_getAssetProof",
        &json!({ "assetId": predicted_id, "address": issuer.address }),
        &reg,
    )
    .expect("getAssetProof");
    assert_eq!(rpc_proof["balance"], "5000");

    let build_tx = dispatch_takt30_rpc(
        "takt30_buildTransfer",
        &json!({
            "signer": issuer.address,
            "to": alice.address,
            "assetId": predicted_id,
            "amount": "250"
        }),
        &reg,
    )
    .expect("buildTransfer");
    assert_eq!(build_tx["nonce"], 1);
}

#[test]
fn test_multi_asset_shield_interface_sandbox() {
    let issuer = kp(60);
    let mut reg =
        AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).expect("testnet reg");

    let create_op = sign_asset_op(
        &issuer,
        TESTNET_CHAIN_ID,
        0,
        AssetOp::CreateAsset {
            name: "Shieldable".to_string(),
            symbol: "SHLD".to_string(),
            decimals: 6,
            initial_supply: 1000,
            max_supply: 1000,
            metadata_uri: String::new(),
            metadata_hash: [0u8; 32],
            creation_height: 1,
            mint_policy: MintPolicy::FixedSupply,
            burn_policy: BurnPolicy::NonBurnable,
        },
    )
    .unwrap();
    let asset_id = reg.apply_signed_op(&create_op).unwrap().asset_id;
    let meta = reg.get_asset(&asset_id).unwrap();

    let mut shield = SandboxMultiAssetShield::default();
    assert!(shield.can_shield_asset(meta));
    let cm = shield.asset_commitment_tag(&asset_id, 400, &[9u8; 32]);
    shield
        .shield_asset_note(&asset_id, &issuer.address, 400, cm)
        .unwrap();
    assert_eq!(shield.shielded_pool_balance(&asset_id), 400);

    shield
        .unshield_asset_note(&asset_id, &issuer.address, 150, [7u8; 32])
        .unwrap();
    assert_eq!(shield.shielded_pool_balance(&asset_id), 250);
}
