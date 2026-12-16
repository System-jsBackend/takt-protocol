# TAKT-30 Native Asset Standard (Core 2.0 — Phase 7)

> **Status:** Experimental / Non-Consensus (Sandbox & Testnet Only)  
> **Durum:** Deneysel / Konsensüs-Dışı (Yalnızca Sandbox ve Testnet)  
> **Crate:** `core/takt-assets`  
> **Standard Version:** `AssetStandardVersion::Takt30V1`

---

## 1. Overview / Genel Bakış

### English
TAKT-30 is the native asset standard for Takt Protocol Core 2.0. It enables deterministic, post-quantum (ML-DSA-65) authorized token creation, minting, transfers, burning, allowances, and irreversible mint authority renunciation without modifying L1 consensus rules (`constants.rs`, `pow.rs`, `state.rs`, `wire.rs`, `crypto.rs`).

### Türkçe
TAKT-30, Takt Protocol Core 2.0 için yerel varlık (native asset) standardıdır. L1 konsensüs kurallarına (`constants.rs`, `pow.rs`, `state.rs`, `wire.rs`, `crypto.rs`) dokunmadan deterministik, kuantum-sonrası (ML-DSA-65) yetkili varlık oluşturma, basım (mint), transfer, yakma (burn), harcama izni (allowance) ve geri döndürülemez basım yetkisi feragati sağlar.

---

## 2. Security & Invariants / Güvenlik ve Değişmezler

1. **Sandbox / Testnet Gate:** `MAINNET_CHAIN_ID` (`71400`) is strictly rejected by `AssetRegistry::new`, `sign_asset_op`, and `dispatch_takt30_rpc`.
   *Ana ağ (`71400`) kesinlikle reddedilir.*
2. **Strict Native TAKT Separation:** Creating or minting a TAKT-30 asset mints **0 TAKT** (`native_takt_minted == 0`). Native TAKT and TAKT-30 balances never mix, and cross-asset conversion is prohibited.
   *Yerel TAKT ile TAKT-30 bakiyeleri tamamen ayrıdır; varlık oluşturma 0 TAKT basar ve varlıklar arası dönüşüm yoktur.*
3. **Deterministic `AssetId` (Symbol Is Not Unique):** `AssetId` is a 32-byte SHA3-256 digest (`TAKT30_ASSET_ID_V1:`) over `chain_id`, `issuer`, `nonce`, `name`, `symbol`, `decimals`, and `metadata_hash`. Two assets can share a non-reserved symbol while having distinct `AssetId`s.
   *Sembol benzersiz kimlik değildir; her varlık 32-byte deterministik `AssetId` ile tanımlanır.*
4. **Impersonation Protection:** Reserved names/symbols (`TAKT`, `wTAKT`, `Wrapped TAKT`, `Native TAKT`, etc.) are rejected.
   *Taklit koruması: `TAKT` ve `wTAKT` gibi ayrılmış ad/semboller reddedilir.*
5. **Untrusted `metadata_uri`:** `metadata_uri` is an off-chain pointer and is always marked untrusted (`is_metadata_uri_untrusted() == true`). Clients must verify fetched content against `metadata_hash`.
   *`metadata_uri` güvenilmez (untrusted) olarak işaretlenir; istemciler içeriği `metadata_hash` ile doğrulamalıdır.*
6. **Integer-Only Checked Arithmetic & Unlimited Mint Disabled:** All balance and supply math uses `checked_add` / `checked_sub` on `u128`. `MintPolicy::Unlimited` is disabled by default (`AssetRegistryConfig::default().allow_unlimited_mint == false`).
   *Yalnızca tam sayı (`u128`) taşma-kontrollü aritmetik kullanılır; sınırsız basım varsayılan olarak kapalıdır.*
7. **ML-DSA-65 + Replay Protection:** Every operation is signed with ML-DSA-65 over `TAKT30_OP_V1:` including `chain_id` and sequential `nonce`.
   *Her işlem `chain_id` ve sıralı `nonce` içeren ML-DSA-65 imzası ile doğrulanır.*
8. **Experimental SMT Namespace:** Asset balance proofs use `TAKT30_SMT_V1:BAL:` in `AssetSmtTree` and must be verified against an independently trusted SMT root.
   *Deneysel SMT bakiye kanıtları `TAKT30_SMT_V1:BAL:` ad alanını kullanır.*

---

## 3. Supported Operations / Desteklenen İşlemler

| Operation | Description (EN) | Açıklama (TR) |
|---|---|---|
| `CreateAsset` | Create new TAKT-30 asset with deterministic `AssetId` | Deterministik `AssetId` ile yeni TAKT-30 varlığı oluşturur |
| `MintAsset` | Issuer mints supply (respecting policy & `max_supply`) | İhraççı, politika ve `max_supply` sınırında yeni arz basar |
| `TransferAsset` | Transfer asset balance to another `takt1` address | Başka bir `takt1` adresine varlık bakiyesi transfer eder |
| `BurnAsset` | Burn asset balance (respecting `BurnPolicy`) | `BurnPolicy` kuralına göre varlık bakiyesini yakar |
| `ApproveAllowance` | Grant spender allowance up to `amount` | Harcayıcıya (`spender`) belirli tutara kadar izin verir |
| `TransferFrom` | Spender transfers from `owner` within allowance | Harcayıcı, izin dahilinde `owner` hesabından transfer yapar |
| `RevokeAllowance` | Revoke spender allowance to `0` | Harcayıcı iznini `0` olarak iptal eder |
| `RenounceMintAuthority` | **Irreversibly** set `authority_status = Renounced` | Basım yetkisini **geri döndürülemez** şekilde sonlandırır |

---

## 4. Usage Examples / Kullanım Örnekleri

### English (Rust)

```rust
use takt_assets::{
    AssetOp, AssetRegistry, AssetRegistryConfig, BurnPolicy, MintPolicy, sign_asset_op,
};
use takt_core::constants::TESTNET_CHAIN_ID;
use takt_core::crypto::generate_keypair_from_seed;

let issuer = generate_keypair_from_seed([1u8; 32]).unwrap();
let alice = generate_keypair_from_seed([2u8; 32]).unwrap();

let mut registry = AssetRegistry::new(TESTNET_CHAIN_ID, AssetRegistryConfig::default()).unwrap();

// 1. Create a capped TAKT-30 asset
let create = sign_asset_op(
    &issuer,
    TESTNET_CHAIN_ID,
    0,
    AssetOp::CreateAsset {
        name: "Sandbox USD".into(),
        symbol: "sUSD".into(),
        decimals: 6,
        initial_supply: 1_000_000,
        max_supply: 10_000_000,
        metadata_uri: "https://example.invalid/susd.json".into(),
        metadata_hash: [0xAB; 32],
        creation_height: 1,
        mint_policy: MintPolicy::Capped,
        burn_policy: BurnPolicy::HolderCanBurn,
    },
).unwrap();

let receipt = registry.apply_signed_op(&create).unwrap();
let asset_id = receipt.asset_id;

// 2. Transfer to Alice
let transfer = sign_asset_op(
    &issuer,
    TESTNET_CHAIN_ID,
    1,
    AssetOp::TransferAsset {
        asset_id,
        to: alice.address.clone(),
        amount: 250_000,
    },
).unwrap();
registry.apply_signed_op(&transfer).unwrap();
```

### Türkçe (JSON-RPC Kullanım Örneği)

`dispatch_takt30_rpc` fonksiyonu aşağıdaki 8 RPC metodunu destekler:

- `takt30_getAsset`: Varlık metaverisini döndürür (`metadataUriUntrusted: true` uyarısı ile).
- `takt30_listAssets`: Kayıtlı tüm TAKT-30 varlıklarını listeler.
- `takt30_balanceOf`: Belirli bir `(assetId, address)` bakiyesini sorgular.
- `takt30_totalSupply`: Varlığın güncel dolaşımdaki arzını (`circulatingSupply`) döndürür.
- `takt30_allowance`: `(assetId, owner, spender)` harcama iznini sorgular.
- `takt30_getAssetProof`: `TAKT30_SMT_V1:BAL:` SMT üyelik/üyelik-dışı kanıtını döndürür.
- `takt30_buildTransfer`: İstemci tarafında ML-DSA-65 ile imzalanacak transfer zarfını ve `sighashHex` değerini hazırlar.
- `takt30_buildCreateAsset`: İstemci tarafında imzalanacak varlık oluşturma zarfını ve `predictedAssetId` değerini hazırlar.

```json
// Örnek istek: takt30_balanceOf
{
  "method": "takt30_balanceOf",
  "params": {
    "assetId": "0x...",
    "address": "takt1..."
  }
}

// Örnek yanıt
{
  "assetId": "...",
  "address": "takt1...",
  "balance": "250000"
}
```
