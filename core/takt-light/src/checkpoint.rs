use crate::error::LightClientError;
use std::collections::BTreeMap;
use takt_core::core2::{ExperimentalStateRootV2, HeaderTrustAnchor, TrustedRootSource};

/// Stores independently trusted `ExperimentalStateRootV2` anchors keyed by
/// `(height, block_hash)`.
///
/// Implements [`HeaderTrustAnchor`] so light clients and proof verifiers can
/// resolve trusted V2 roots without trusting an RPC server's self-reported root.
#[derive(Debug, Clone, Default)]
pub struct CheckpointStore {
    anchors: BTreeMap<(u64, [u8; 32]), ExperimentalStateRootV2>,
}

impl CheckpointStore {
    /// Creates an empty [`CheckpointStore`].
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Inserts an independently trusted [`ExperimentalStateRootV2`] anchor.
    ///
    /// Rejects [`TrustedRootSource::UntrustedRpc`] and enforces `experimental = true`.
    pub fn insert_trusted(
        &mut self,
        mut anchor: ExperimentalStateRootV2,
    ) -> Result<(), LightClientError> {
        if !anchor.source.is_independently_trusted() {
            return Err(LightClientError::UntrustedRootSource);
        }
        anchor.experimental = true;
        self.anchors
            .insert((anchor.height, anchor.block_hash), anchor);
        Ok(())
    }

    /// Convenience constructor and inserter for an operator-configured checkpoint.
    pub fn insert_checkpoint(
        &mut self,
        height: u64,
        block_hash: [u8; 32],
        smt_root_v2: [u8; 32],
        state_root_v2: [u8; 32],
        total_minted_pulse: u128,
        total_burned_pulse: u128,
    ) -> ExperimentalStateRootV2 {
        let anchor = ExperimentalStateRootV2 {
            experimental: true,
            height,
            block_hash,
            smt_root_v2,
            state_root_v2,
            total_minted_pulse,
            total_burned_pulse,
            source: TrustedRootSource::Checkpoint {
                height,
                block_hash_hex: hex::encode(block_hash),
            },
        };
        self.anchors.insert((height, block_hash), anchor.clone());
        anchor
    }

    /// Returns a reference to the anchor at `(height, block_hash)`, if present.
    pub fn get(&self, height: u64, block_hash: &[u8; 32]) -> Option<&ExperimentalStateRootV2> {
        self.anchors.get(&(height, *block_hash))
    }

    /// Returns the highest-height anchor in the store, if any.
    pub fn latest(&self) -> Option<&ExperimentalStateRootV2> {
        self.anchors.values().next_back()
    }

    /// Number of stored trusted anchors.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Returns `true` if no anchors are stored.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

impl HeaderTrustAnchor for CheckpointStore {
    fn trusted_state_root_v2(
        &self,
        height: u64,
        block_hash: &[u8; 32],
    ) -> Option<ExperimentalStateRootV2> {
        self.anchors.get(&(height, *block_hash)).cloned()
    }
}
