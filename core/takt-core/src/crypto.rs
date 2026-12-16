use crate::constants::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN};
use bech32::{Bech32m, Hrp};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rand::rngs::StdRng;
use rand::{CryptoRng, Error as RandError, RngCore, SeedableRng};
use sha3::{Digest, Keccak256, Sha3_256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key length or encoding")]
    InvalidPublicKey,
    #[error("invalid secret key length or encoding")]
    InvalidSecretKey,
    #[error("invalid signature length")]
    InvalidSignature,
    #[error("invalid takt1 Bech32m address: {0}")]
    InvalidAddress(String),
    #[error("key generation or signing failed")]
    KeyOrSignFailed,
}

#[derive(Clone)]
pub struct TaktKeypair {
    pub public_key: [u8; ML_DSA_65_PK_LEN],
    pub secret_key: [u8; ML_DSA_65_SK_LEN],
    pub address: String,
    pub hash32: [u8; 32],
}

struct SeededCryptoRng(StdRng);

impl RngCore for SeededCryptoRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for SeededCryptoRng {}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

pub fn keccak_256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

pub fn generate_keypair_random() -> Result<TaktKeypair, CryptoError> {
    let (pk, sk) = ml_dsa_65::try_keygen().map_err(|_| CryptoError::KeyOrSignFailed)?;
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    let hash32 = sha3_256(&pk_bytes);
    let address = hash32_to_address(&hash32)?;
    Ok(TaktKeypair {
        public_key: pk_bytes,
        secret_key: sk_bytes,
        address,
        hash32,
    })
}

pub fn generate_keypair_from_seed(seed32: [u8; 32]) -> Result<TaktKeypair, CryptoError> {
    let mut rng = SeededCryptoRng(StdRng::from_seed(seed32));
    let (pk, sk) =
        ml_dsa_65::try_keygen_with_rng(&mut rng).map_err(|_| CryptoError::KeyOrSignFailed)?;
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    let hash32 = sha3_256(&pk_bytes);
    let address = hash32_to_address(&hash32)?;
    Ok(TaktKeypair {
        public_key: pk_bytes,
        secret_key: sk_bytes,
        address,
        hash32,
    })
}

pub fn hash32_to_address(hash32: &[u8; 32]) -> Result<String, CryptoError> {
    let hrp = Hrp::parse("takt").map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
    bech32::encode::<Bech32m>(hrp, hash32).map_err(|e| CryptoError::InvalidAddress(e.to_string()))
}

pub fn derive_address_from_pubkey(pubkey: &[u8]) -> Result<String, CryptoError> {
    if pubkey.len() != ML_DSA_65_PK_LEN {
        return Err(CryptoError::InvalidPublicKey);
    }
    let digest = sha3_256(pubkey);
    hash32_to_address(&digest)
}

pub fn address_to_hash32(addr: &str) -> Result<[u8; 32], CryptoError> {
    let parsed = bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(addr)
        .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
    if parsed.hrp().as_str() != "takt" {
        return Err(CryptoError::InvalidAddress(format!(
            "expected 'takt' hrp, got '{}'",
            parsed.hrp()
        )));
    }
    let bytes: Vec<u8> = parsed.byte_iter().collect();
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidAddress(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn sign_message(
    msg: &[u8],
    secret_key_bytes: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], CryptoError> {
    let sk_arr: [u8; ML_DSA_65_SK_LEN] = secret_key_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSecretKey)?;
    let sk =
        ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).map_err(|_| CryptoError::InvalidSecretKey)?;
    sk.try_sign(msg, &[])
        .map_err(|_| CryptoError::KeyOrSignFailed)
}

pub fn verify_signature(msg: &[u8], sig_bytes: &[u8], pubkey_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ML_DSA_65_PK_LEN]>::try_from(pubkey_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ML_DSA_65_SIG_LEN]>::try_from(sig_bytes) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(msg, &sig_arr, &[])
}

pub fn verify_keccak_chain(root_hash: &[u8; 32], final_preimage: &[u8; 32], steps: u32) -> bool {
    if steps == 0 {
        return false;
    }
    let mut cur = *final_preimage;
    for _ in 0..steps {
        cur = keccak_256(&cur);
    }
    &cur == root_hash
}
