use crate::error::PruningError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

pub const WALLET_BACKUP_VERSION: u32 = 1;
pub const SHIELDED_HISTORY_BACKUP_NOTICE: &str =
    "Seed/recovery words alone cannot reconstruct shielded history; retain this encrypted backup and scan from birthday_height.";

/// Encrypted wallet backup storing shielded notes/viewing metadata and `birthday_height`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedWalletBackup {
    pub version: u32,
    pub chain_id: u64,
    pub birthday_height: u64,
    pub created_at_height: u64,
    pub kdf_salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub mac_hex: String,
    pub shielded_history_notice: String,
}

impl EncryptedWalletBackup {
    /// Seals `plaintext_payload` with `passphrase`, binding `chain_id` and `birthday_height` into the MAC.
    pub fn seal(
        chain_id: u64,
        birthday_height: u64,
        created_at_height: u64,
        plaintext_payload: &[u8],
        passphrase: &[u8],
        salt: [u8; 16],
        nonce: [u8; 16],
    ) -> Result<Self, PruningError> {
        if passphrase.is_empty() {
            return Err(PruningError::WalletBackup(
                "passphrase must not be empty".to_string(),
            ));
        }
        if created_at_height < birthday_height {
            return Err(PruningError::WalletBackup(format!(
                "created_at_height ({created_at_height}) cannot be less than birthday_height ({birthday_height})"
            )));
        }

        let (enc_key, mac_key) = derive_keys(passphrase, &salt);
        let ciphertext = xor_keystream(&enc_key, &nonce, plaintext_payload);
        let mac = compute_mac(
            &mac_key,
            chain_id,
            birthday_height,
            created_at_height,
            &salt,
            &nonce,
            &ciphertext,
        );

        Ok(Self {
            version: WALLET_BACKUP_VERSION,
            chain_id,
            birthday_height,
            created_at_height,
            kdf_salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            mac_hex: hex::encode(mac),
            shielded_history_notice: SHIELDED_HISTORY_BACKUP_NOTICE.to_string(),
        })
    }

    /// Verifies the MAC and decrypts the backup payload.
    pub fn open(&self, passphrase: &[u8]) -> Result<Vec<u8>, PruningError> {
        if self.version != WALLET_BACKUP_VERSION {
            return Err(PruningError::WalletBackup(format!(
                "unsupported wallet backup version {}",
                self.version
            )));
        }
        let salt = hex::decode(&self.kdf_salt_hex)?;
        let nonce = hex::decode(&self.nonce_hex)?;
        let ciphertext = hex::decode(&self.ciphertext_hex)?;
        let expected_mac = hex::decode(&self.mac_hex)?;

        if salt.len() != 16 || nonce.len() != 16 || expected_mac.len() != 32 {
            return Err(PruningError::WalletBackup(
                "invalid salt, nonce, or MAC length".to_string(),
            ));
        }

        let (enc_key, mac_key) = derive_keys(passphrase, &salt);
        let actual_mac = compute_mac(
            &mac_key,
            self.chain_id,
            self.birthday_height,
            self.created_at_height,
            &salt,
            &nonce,
            &ciphertext,
        );

        if !constant_time_eq(&actual_mac, &expected_mac) {
            return Err(PruningError::WalletBackup(
                "authentication failed: wrong passphrase or tampered backup".to_string(),
            ));
        }

        Ok(xor_keystream(&enc_key, &nonce, &ciphertext))
    }
}

fn derive_keys(passphrase: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut state = [0u8; 32];
    let mut hasher = Sha3_256::new();
    hasher.update(b"TAKT_WALLET_BACKUP_KDF_V1");
    hasher.update(salt);
    hasher.update(passphrase);
    state.copy_from_slice(&hasher.finalize());

    for round in 0u32..1024 {
        let mut h = Sha3_256::new();
        h.update(state);
        h.update(round.to_le_bytes());
        state.copy_from_slice(&h.finalize());
    }

    let mut enc_key = [0u8; 32];
    let mut eh = Sha3_256::new();
    eh.update(b"ENC");
    eh.update(state);
    enc_key.copy_from_slice(&eh.finalize());

    let mut mac_key = [0u8; 32];
    let mut mh = Sha3_256::new();
    mh.update(b"MAC");
    mh.update(state);
    mac_key.copy_from_slice(&mh.finalize());

    (enc_key, mac_key)
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (block_idx, chunk) in input.chunks(32).enumerate() {
        let mut h = Sha3_256::new();
        h.update(b"TAKT_WALLET_STREAM_V1");
        h.update(enc_key);
        h.update(nonce);
        h.update((block_idx as u64).to_le_bytes());
        let mask = h.finalize();
        for (b, m) in chunk.iter().zip(mask.iter()) {
            out.push(b ^ m);
        }
    }
    out
}

fn compute_mac(
    mac_key: &[u8; 32],
    chain_id: u64,
    birthday_height: u64,
    created_at_height: u64,
    salt: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"TAKT_WALLET_BACKUP_MAC_V1");
    h.update(mac_key);
    h.update(chain_id.to_be_bytes());
    h.update(birthday_height.to_be_bytes());
    h.update(created_at_height.to_be_bytes());
    h.update(salt);
    h.update(nonce);
    h.update(ciphertext);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
