use crate::error::ShieldError;
use crate::note::NoteCommitment;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;

/// Merkle tree depth for shielded note commitments (supports up to 2^32 notes).
pub const TREE_DEPTH: usize = 32;

/// Domain separator for internal Merkle tree nodes.
pub const DOMAIN_NODE: &[u8] = b"TAKT_SHIELD_V1:NODE:";

/// Domain separator for empty leaf slots.
pub const DOMAIN_EMPTY_LEAF: &[u8] = b"TAKT_SHIELD_V1:EMPTY_LEAF:";

/// Computes the domain-separated SHA3-256 hash of two Merkle child nodes.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_NODE);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Computes the precomputed empty subtree roots for levels `0..=TREE_DEPTH`.
fn compute_empty_roots() -> [[u8; 32]; TREE_DEPTH + 1] {
    let mut roots = [[0u8; 32]; TREE_DEPTH + 1];
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_EMPTY_LEAF);
    roots[0] = hasher.finalize().into();
    for level in 1..=TREE_DEPTH {
        roots[level] = hash_node(&roots[level - 1], &roots[level - 1]);
    }
    roots
}

/// Merkle authentication path and incremental update state for a committed note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Witness {
    pub position: u64,
    pub leaf: NoteCommitment,
    pub auth_path: Vec<[u8; 32]>,
    right_frontier: Vec<Option<[u8; 32]>>,
    last_appended_pos: u64,
}

impl Witness {
    /// Computes the Merkle root implied by this witness.
    pub fn root(&self) -> [u8; 32] {
        let mut cur = self.leaf.0;
        for (level, sibling) in self.auth_path.iter().enumerate() {
            if (self.position >> level) & 1 == 0 {
                cur = hash_node(&cur, sibling);
            } else {
                cur = hash_node(sibling, &cur);
            }
        }
        cur
    }

    /// Verifies that this witness resolves to `expected_root`.
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.auth_path.len() != TREE_DEPTH {
            return false;
        }
        &self.root() == expected_root
    }

    /// Incrementally updates this witness when a new leaf is appended at `new_position`.
    ///
    /// Requires `new_position == self.last_appended_pos + 1`.
    pub fn update_with_append(
        &mut self,
        new_leaf: NoteCommitment,
        new_position: u64,
    ) -> Result<(), ShieldError> {
        if new_position != self.last_appended_pos + 1 {
            return Err(ShieldError::PositionOutOfBounds {
                position: new_position,
                leaf_count: self.last_appended_pos + 1,
            });
        }
        if new_position >= (1u64 << TREE_DEPTH) {
            return Err(ShieldError::TreeFull { depth: TREE_DEPTH });
        }

        let empty_roots = compute_empty_roots();
        let diff = self.position ^ new_position;
        let k = (63 - diff.leading_zeros()) as usize;

        let mut cur = new_leaf.0;
        let mut stop_level: Option<usize> = None;

        for level in 0..k {
            if (new_position >> level) & 1 == 0 {
                self.right_frontier[level] = Some(cur);
                stop_level = Some(level);
                break;
            } else {
                let left = self.right_frontier[level]
                    .take()
                    .unwrap_or(empty_roots[level]);
                cur = hash_node(&left, &cur);
            }
        }

        match stop_level {
            None => {
                self.auth_path[k] = cur;
            }
            Some(start) => {
                let mut acc = cur;
                for level in start..k {
                    if (new_position >> level) & 1 == 0 {
                        acc = hash_node(&acc, &empty_roots[level]);
                    } else {
                        let left = self.right_frontier[level].unwrap_or(empty_roots[level]);
                        acc = hash_node(&left, &acc);
                    }
                }
                self.auth_path[k] = acc;
            }
        }

        self.last_appended_pos = new_position;
        Ok(())
    }
}

/// Reorg checkpoint capturing the tree state at a given block height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Checkpoint {
    pub height: u64,
    pub leaf_count: u64,
    pub root: [u8; 32],
}

/// Depth-32 incremental Merkle commitment tree with witness generation and reorg rollback.
#[derive(Debug, Clone)]
pub struct IncrementalCommitmentTree {
    leaves: Vec<NoteCommitment>,
    nodes: HashMap<(usize, u64), [u8; 32]>,
    empty_roots: [[u8; 32]; TREE_DEPTH + 1],
    current_root: [u8; 32],
    checkpoints: Vec<Checkpoint>,
}

impl Default for IncrementalCommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalCommitmentTree {
    /// Creates an empty depth-32 commitment tree.
    pub fn new() -> Self {
        let empty_roots = compute_empty_roots();
        let current_root = empty_roots[TREE_DEPTH];
        Self {
            leaves: Vec::new(),
            nodes: HashMap::new(),
            empty_roots,
            current_root,
            checkpoints: Vec::new(),
        }
    }

    /// Returns the current Merkle root.
    pub fn root(&self) -> [u8; 32] {
        self.current_root
    }

    /// Returns the number of committed leaves.
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Returns `true` if no commitments have been appended.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    fn get_node(&self, level: usize, index: u64) -> [u8; 32] {
        if level == 0 {
            return self
                .leaves
                .get(index as usize)
                .map(|c| c.0)
                .unwrap_or(self.empty_roots[0]);
        }
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or(self.empty_roots[level])
    }

    /// Appends a new `NoteCommitment` and returns its 0-based leaf position.
    pub fn append(&mut self, commitment: NoteCommitment) -> Result<u64, ShieldError> {
        let pos = self.leaves.len() as u64;
        if pos >= (1u64 << TREE_DEPTH) {
            return Err(ShieldError::TreeFull { depth: TREE_DEPTH });
        }
        self.leaves.push(commitment);

        let mut cur = commitment.0;
        let mut idx = pos;
        for level in 0..TREE_DEPTH {
            let parent_idx = idx >> 1;
            let (left, right) = if idx & 1 == 0 {
                (cur, self.get_node(level, idx + 1))
            } else {
                (self.get_node(level, idx - 1), cur)
            };
            cur = hash_node(&left, &right);
            self.nodes.insert((level + 1, parent_idx), cur);
            idx = parent_idx;
        }
        self.current_root = cur;
        Ok(pos)
    }

    /// Generates a Merkle `Witness` for the leaf at `position`.
    pub fn witness(&self, position: u64) -> Result<Witness, ShieldError> {
        let leaf_count = self.leaves.len() as u64;
        if position >= leaf_count {
            return Err(ShieldError::PositionOutOfBounds {
                position,
                leaf_count,
            });
        }

        let leaf = self.leaves[position as usize];
        let mut auth_path = Vec::with_capacity(TREE_DEPTH);
        let mut idx = position;
        for level in 0..TREE_DEPTH {
            let sibling_idx = idx ^ 1;
            auth_path.push(self.get_node(level, sibling_idx));
            idx >>= 1;
        }

        // Initialize `right_frontier` for incremental updates if more leaves already exist.
        // We build it cleanly by replaying the incremental frontier from `position + 1`..`leaf_count`,
        // or if `position == leaf_count - 1` it is all `None`.
        let mut witness = Witness {
            position,
            leaf,
            auth_path: auth_path.clone(),
            right_frontier: vec![None; TREE_DEPTH],
            last_appended_pos: position,
        };
        if position + 1 < leaf_count {
            // Reset auth_path to the state at `position` and replay `position + 1 .. leaf_count`
            // so `right_frontier` is exact for future `update_with_append` calls.
            for (level, slot) in witness.auth_path.iter_mut().enumerate() {
                if (position >> level) & 1 == 0 {
                    *slot = self.empty_roots[level];
                }
            }
            for p in (position + 1)..leaf_count {
                witness.update_with_append(self.leaves[p as usize], p)?;
            }
            debug_assert_eq!(witness.auth_path, auth_path);
        }

        Ok(witness)
    }

    /// Verifies a `Witness` against `expected_root`.
    pub fn verify_witness(witness: &Witness, expected_root: &[u8; 32]) -> bool {
        witness.verify(expected_root)
    }

    /// Records a reorg checkpoint at `height`.
    pub fn checkpoint(&mut self, height: u64) -> Result<Checkpoint, ShieldError> {
        if let Some(last) = self.checkpoints.last() {
            if height <= last.height {
                return Err(ShieldError::CheckpointHeightNotMonotonic {
                    latest: last.height,
                    requested: height,
                });
            }
        }
        let cp = Checkpoint {
            height,
            leaf_count: self.leaves.len() as u64,
            root: self.current_root,
        };
        self.checkpoints.push(cp);
        Ok(cp)
    }

    /// Rolls the commitment tree back to a previously recorded `Checkpoint` at `height`.
    pub fn rollback_to(&mut self, height: u64) -> Result<(), ShieldError> {
        let cp_idx = self
            .checkpoints
            .iter()
            .position(|cp| cp.height == height)
            .ok_or(ShieldError::CheckpointNotFound(height))?;
        let cp = self.checkpoints[cp_idx];

        let target_leaves: Vec<NoteCommitment> = self
            .leaves
            .iter()
            .take(cp.leaf_count as usize)
            .copied()
            .collect();
        let kept_checkpoints = self.checkpoints[..=cp_idx].to_vec();

        self.leaves.clear();
        self.nodes.clear();
        self.current_root = self.empty_roots[TREE_DEPTH];
        for leaf in target_leaves {
            self.append(leaf)?;
        }
        self.checkpoints = kept_checkpoints;

        debug_assert_eq!(self.current_root, cp.root);
        Ok(())
    }
}
