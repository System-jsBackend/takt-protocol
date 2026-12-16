use sha3::{Digest, Sha3_256};
use sparse_merkle_tree::{traits::Hasher, H256};

/// Domain-separated SHA3-256 hasher for `sparse-merkle-tree`.
#[derive(Clone)]
pub struct Sha3_256Hasher(Sha3_256);

impl Default for Sha3_256Hasher {
    fn default() -> Self {
        Self(Sha3_256::new())
    }
}

impl Hasher for Sha3_256Hasher {
    #[inline]
    fn write_h256(&mut self, h: &H256) {
        self.0.update(h.as_slice());
    }

    #[inline]
    fn write_byte(&mut self, b: u8) {
        self.0.update([b]);
    }

    #[inline]
    fn finish(self) -> H256 {
        let digest: [u8; 32] = self.0.finalize().into();
        H256::from(digest)
    }
}

#[inline]
pub fn sha3_256_tagged(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(tag);
    h.update(payload);
    h.finalize().into()
}
