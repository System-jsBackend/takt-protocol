use crate::encoding::{
    account_key, account_leaf_value, account_state_leaf_value, channel_key, channel_leaf_value,
    compute_state_commitment_v2, StateTreeError,
};
use crate::hasher::Sha3_256Hasher;
use crate::proof::{verify_account_proof_against_smt_root, AccountProof};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sparse_merkle_tree::{
    default_store::DefaultStore,
    merge::{merge, MergeValue},
    traits::StoreWriteOps,
    BranchKey, BranchNode, SparseMerkleTree, H256,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use takt_core::{AccountState, ChainState, ChannelState};

const PARALLEL_SHARD_BITS: u8 = 6;
const PARALLEL_SHARD_COUNT: usize = 1 << PARALLEL_SHARD_BITS; // 64
const PARALLEL_SPLIT_HEIGHT: u8 = (256u16 - PARALLEL_SHARD_BITS as u16) as u8; // 250
const PARALLEL_BATCH_THRESHOLD: usize = 128;
pub const DEFAULT_MAX_UNDO_FRAMES: usize = 256;

pub const UNTRUSTED_PROOF_SERVER_WARNING: &str =
    "SECURITY NOTICE: A stateRootV2 / smtRootV2 returned by an RPC or proof server alongside \
     a proof is NOT independently trustworthy on its own. Verifiers MUST check the root against \
     an independently obtained block header, light-client commitment, or trusted checkpoint.";

/// Reorg rollback delta for a single applied block height.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UndoEntry {
    pub height: u64,
    pub prev_tip_hash: String,
    pub prev_minted_pulse: String,
    pub prev_burned_pulse: String,
    pub prev_accounts: Vec<(String, Option<AccountState>)>,
    pub prev_channels: Vec<(String, Option<ChannelState>)>,
}

/// Persisted integrity checkpoint saved in `takt-node` sled DB (`meta:state_tree_v2`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateTreeCheckpoint {
    pub version: u32,
    pub height: u64,
    pub tip_hash: String,
    pub smt_root_v2: String,
    pub state_root_v2: String,
    pub total_minted_pulse: String,
    pub total_burned_pulse: String,
}

#[derive(Debug, Clone)]
pub struct AccountDelta<'a> {
    pub address: &'a str,
    pub previous: Option<AccountState>,
    pub updated: Option<AccountState>,
}

#[derive(Debug, Clone)]
pub struct ChannelDelta<'a> {
    pub channel_id: &'a str,
    pub previous: Option<ChannelState>,
    pub updated: Option<ChannelState>,
}

struct ShardTrieOutput {
    leaves: Vec<(H256, H256)>,
    branches: Vec<(BranchKey, BranchNode)>,
    root_item: ShardRootItem,
}

#[derive(Clone)]
enum ShardRootItem {
    SingleLeaf(H256, H256),
    Subtree(H256, MergeValue),
}

impl ShardRootItem {
    fn key(&self) -> &H256 {
        match self {
            ShardRootItem::SingleLeaf(k, _) => k,
            ShardRootItem::Subtree(k, _) => k,
        }
    }
}

pub struct TaktStateTree {
    pub height: u64,
    pub tip_hash: String,
    pub total_minted_pulse: u128,
    pub total_burned_pulse: u128,
    smt: SparseMerkleTree<Sha3_256Hasher, H256, DefaultStore<H256>>,
    state_root_v2: [u8; 32],
    undo_log: VecDeque<UndoEntry>,
    max_undo_frames: usize,
}

impl Default for TaktStateTree {
    fn default() -> Self {
        Self::new(0, "00".repeat(32), 0, 0)
    }
}

impl TaktStateTree {
    pub fn new(
        height: u64,
        tip_hash: String,
        total_minted_pulse: u128,
        total_burned_pulse: u128,
    ) -> Self {
        let smt = SparseMerkleTree::default();
        let smt_root = *smt.root();
        let state_root_v2 = compute_state_commitment_v2(
            &<[u8; 32]>::from(smt_root),
            total_minted_pulse,
            total_burned_pulse,
        );
        Self {
            height,
            tip_hash,
            total_minted_pulse,
            total_burned_pulse,
            smt,
            state_root_v2,
            undo_log: VecDeque::new(),
            max_undo_frames: DEFAULT_MAX_UNDO_FRAMES,
        }
    }

    pub fn set_max_undo_frames(&mut self, max_frames: usize) {
        self.max_undo_frames = max_frames;
        while self.undo_log.len() > self.max_undo_frames {
            self.undo_log.pop_front();
        }
    }

    pub fn smt_root(&self) -> [u8; 32] {
        (*self.smt.root()).into()
    }

    pub fn smt_root_hex(&self) -> String {
        hex::encode(self.smt_root())
    }

    pub fn state_root_v2(&self) -> [u8; 32] {
        self.state_root_v2
    }

    pub fn state_root_v2_hex(&self) -> String {
        hex::encode(self.state_root_v2)
    }

    pub fn undo_len(&self) -> usize {
        self.undo_log.len()
    }

    pub fn can_rollback_to(&self, target_height: u64) -> bool {
        if target_height == self.height {
            return true;
        }
        if target_height > self.height {
            return false;
        }
        let needed = (self.height - target_height) as usize;
        if self.undo_log.len() < needed {
            return false;
        }
        // Verify contiguous descending heights at tail of undo_log
        let mut expected = self.height;
        for entry in self.undo_log.iter().rev().take(needed) {
            if entry.height != expected {
                return false;
            }
            expected = expected.saturating_sub(1);
        }
        true
    }

    pub fn export_undo_entries(&self) -> Vec<UndoEntry> {
        self.undo_log.iter().cloned().collect()
    }

    pub fn import_undo_entries(&mut self, entries: Vec<UndoEntry>) {
        self.undo_log = entries.into_iter().collect();
        while self.undo_log.len() > self.max_undo_frames {
            self.undo_log.pop_front();
        }
    }

    pub fn checkpoint(&self) -> StateTreeCheckpoint {
        StateTreeCheckpoint {
            version: 2,
            height: self.height,
            tip_hash: self.tip_hash.clone(),
            smt_root_v2: self.smt_root_hex(),
            state_root_v2: self.state_root_v2_hex(),
            total_minted_pulse: self.total_minted_pulse.to_string(),
            total_burned_pulse: self.total_burned_pulse.to_string(),
        }
    }

    /// Verifies that a stored checkpoint matches this tree's reconstructed state.
    pub fn verify_checkpoint(&self, cp: &StateTreeCheckpoint) -> Result<(), StateTreeError> {
        if cp.version != 2 {
            return Err(StateTreeError::StartupVerificationFailed(format!(
                "unsupported checkpoint version {}",
                cp.version
            )));
        }
        if cp.height != self.height {
            return Err(StateTreeError::StartupVerificationFailed(format!(
                "height mismatch: checkpoint {} != chain {}",
                cp.height, self.height
            )));
        }
        if cp.tip_hash != self.tip_hash {
            return Err(StateTreeError::StartupVerificationFailed(format!(
                "tip_hash mismatch: checkpoint {} != chain {}",
                cp.tip_hash, self.tip_hash
            )));
        }
        if cp.total_minted_pulse != self.total_minted_pulse.to_string() {
            return Err(StateTreeError::StartupVerificationFailed(
                "total_minted_pulse mismatch".into(),
            ));
        }
        if cp.total_burned_pulse != self.total_burned_pulse.to_string() {
            return Err(StateTreeError::StartupVerificationFailed(
                "total_burned_pulse mismatch".into(),
            ));
        }
        if cp.smt_root_v2 != self.smt_root_hex() {
            return Err(StateTreeError::StartupVerificationFailed(format!(
                "smt_root_v2 mismatch: checkpoint {} != recomputed {}",
                cp.smt_root_v2,
                self.smt_root_hex()
            )));
        }
        if cp.state_root_v2 != self.state_root_v2_hex() {
            return Err(StateTreeError::StartupVerificationFailed(format!(
                "state_root_v2 mismatch: checkpoint {} != recomputed {}",
                cp.state_root_v2,
                self.state_root_v2_hex()
            )));
        }
        Ok(())
    }

    /// Rebuilds the full Sparse Merkle Tree from `ChainState` in parallel using `rayon`.
    pub fn from_chain_state(state: &ChainState) -> Result<Self, StateTreeError> {
        let acct_vec: Vec<(&String, &AccountState)> = state.accounts.iter().collect();
        let acct_leaves: Vec<(H256, H256)> = acct_vec
            .par_iter()
            .map(|(addr, acc)| {
                let k = account_key(addr)?;
                let v = account_leaf_value(acc.balance_pulse, acc.nonce);
                Ok((k, v))
            })
            .collect::<Result<Vec<_>, StateTreeError>>()?;

        let chan_vec: Vec<(&String, &ChannelState)> = state.channels.iter().collect();
        let chan_leaves: Vec<(H256, H256)> = chan_vec
            .par_iter()
            .map(|(cid, ch)| {
                let k = channel_key(cid);
                let v = channel_leaf_value(Some(ch))?;
                Ok((k, v))
            })
            .collect::<Result<Vec<_>, StateTreeError>>()?;

        let mut all_leaves = Vec::with_capacity(acct_leaves.len() + chan_leaves.len());
        all_leaves.extend(acct_leaves);
        all_leaves.extend(chan_leaves);

        let mut tree = Self::new(
            state.height,
            state.tip_hash.clone(),
            state.total_minted_pulse,
            state.total_burned_pulse,
        );
        tree.apply_raw_leaves(all_leaves)?;
        Ok(tree)
    }

    /// Reconstructs and verifies a `ChainState` snapshot against an existing checkpoint (if present).
    pub fn load_and_verify_from_chain_state(
        state: &ChainState,
        checkpoint: Option<&StateTreeCheckpoint>,
        undo_entries: Vec<UndoEntry>,
    ) -> Result<Self, StateTreeError> {
        let mut tree = Self::from_chain_state(state)?;
        if let Some(cp) = checkpoint {
            tree.verify_checkpoint(cp)?;
        }
        tree.import_undo_entries(undo_entries);
        Ok(tree)
    }

    /// Updates ONLY the touched accounts & channels for a newly applied block, and records an
    /// `UndoEntry` for O(k) reorg rollback.
    pub fn apply_block_delta(
        &mut self,
        next_height: u64,
        next_tip_hash: String,
        account_deltas: &[AccountDelta<'_>],
        channel_deltas: &[ChannelDelta<'_>],
        next_minted_pulse: u128,
        next_burned_pulse: u128,
    ) -> Result<(), StateTreeError> {
        let prev_accounts: Vec<(String, Option<AccountState>)> = account_deltas
            .iter()
            .map(|d| (d.address.to_string(), d.previous.clone()))
            .collect();
        let prev_channels: Vec<(String, Option<ChannelState>)> = channel_deltas
            .iter()
            .map(|d| (d.channel_id.to_string(), d.previous.clone()))
            .collect();

        let undo = UndoEntry {
            height: next_height,
            prev_tip_hash: self.tip_hash.clone(),
            prev_minted_pulse: self.total_minted_pulse.to_string(),
            prev_burned_pulse: self.total_burned_pulse.to_string(),
            prev_accounts,
            prev_channels,
        };

        let mut leaves = Vec::with_capacity(account_deltas.len() + channel_deltas.len());
        if account_deltas.len() >= PARALLEL_BATCH_THRESHOLD {
            let acc_leaves = account_deltas
                .par_iter()
                .map(|d| {
                    Ok((
                        account_key(d.address)?,
                        account_state_leaf_value(d.updated.as_ref()),
                    ))
                })
                .collect::<Result<Vec<_>, StateTreeError>>()?;
            leaves.extend(acc_leaves);
        } else {
            for d in account_deltas {
                leaves.push((
                    account_key(d.address)?,
                    account_state_leaf_value(d.updated.as_ref()),
                ));
            }
        }
        for d in channel_deltas {
            leaves.push((
                channel_key(d.channel_id),
                channel_leaf_value(d.updated.as_ref())?,
            ));
        }

        self.apply_raw_leaves(leaves)?;
        self.height = next_height;
        self.tip_hash = next_tip_hash;
        self.total_minted_pulse = next_minted_pulse;
        self.total_burned_pulse = next_burned_pulse;
        self.recompute_commitment();

        if self.max_undo_frames > 0 {
            if self.undo_log.len() == self.max_undo_frames {
                self.undo_log.pop_front();
            }
            self.undo_log.push_back(undo);
        }
        Ok(())
    }

    /// Incrementally rolls back the Sparse Merkle Tree down to `target_height` using stored undo logs.
    pub fn rollback_to(&mut self, target_height: u64) -> Result<(), StateTreeError> {
        if !self.can_rollback_to(target_height) {
            return Err(StateTreeError::InvalidRollback {
                current: self.height,
                target: target_height,
            });
        }
        while self.height > target_height {
            let entry = self
                .undo_log
                .pop_back()
                .ok_or(StateTreeError::InvalidRollback {
                    current: self.height,
                    target: target_height,
                })?;
            let mut leaves =
                Vec::with_capacity(entry.prev_accounts.len() + entry.prev_channels.len());
            for (addr, prev_acc) in &entry.prev_accounts {
                leaves.push((
                    account_key(addr)?,
                    account_state_leaf_value(prev_acc.as_ref()),
                ));
            }
            for (cid, prev_ch) in &entry.prev_channels {
                leaves.push((channel_key(cid), channel_leaf_value(prev_ch.as_ref())?));
            }
            self.apply_raw_leaves(leaves)?;
            self.height = entry.height.saturating_sub(1);
            self.tip_hash = entry.prev_tip_hash;
            self.total_minted_pulse = entry
                .prev_minted_pulse
                .parse::<u128>()
                .map_err(|e| StateTreeError::Smt(e.to_string()))?;
            self.total_burned_pulse = entry
                .prev_burned_pulse
                .parse::<u128>()
                .map_err(|e| StateTreeError::Smt(e.to_string()))?;
            self.recompute_commitment();
        }
        Ok(())
    }

    /// Generates an experimental membership or non-membership proof for `address`.
    pub fn get_account_proof(
        &self,
        address: &str,
        account: Option<&AccountState>,
    ) -> Result<AccountProof, StateTreeError> {
        let key = account_key(address)?;
        let (bal, nonce) = match account {
            Some(a) => (a.balance_pulse, a.nonce),
            None => (0u128, 0u64),
        };
        let exists = bal > 0 || nonce > 0;
        let expected_leaf = account_leaf_value(bal, nonce);

        // Sanity invariant: leaf stored in SMT must match the caller's AccountState
        let stored_leaf = self
            .smt
            .get(&key)
            .map_err(|e| StateTreeError::Smt(e.to_string()))?;
        if stored_leaf != expected_leaf {
            return Err(StateTreeError::Smt(format!(
                "internal leaf mismatch for {address}: tree={stored_leaf:?} vs state={expected_leaf:?}"
            )));
        }

        let proof = self
            .smt
            .merkle_proof(vec![key])
            .map_err(|e| StateTreeError::Smt(e.to_string()))?;
        let compiled = proof
            .compile(vec![key])
            .map_err(|e| StateTreeError::Smt(e.to_string()))?;

        // Quick self-check that proof verifies against our smt_root
        let smt_root_bytes = self.smt_root();
        let ok = verify_account_proof_against_smt_root(
            address,
            bal,
            nonce,
            Some(exists),
            &compiled.0,
            &smt_root_bytes,
        )?;
        if !ok {
            return Err(StateTreeError::Smt(
                "generated proof failed self-verification".into(),
            ));
        }

        Ok(AccountProof {
            experimental: true,
            address: address.to_string(),
            account_key_hex: hex::encode(key.as_slice()),
            exists,
            balance_pulse: bal.to_string(),
            nonce,
            height: self.height,
            tip_hash: self.tip_hash.clone(),
            smt_root_v2: self.smt_root_hex(),
            state_root_v2: self.state_root_v2_hex(),
            total_minted_pulse: self.total_minted_pulse.to_string(),
            total_burned_pulse: self.total_burned_pulse.to_string(),
            proof_hex: hex::encode(&compiled.0),
            trust_warning: UNTRUSTED_PROOF_SERVER_WARNING.to_string(),
        })
    }

    /// Updates a batch of pre-hashed `(H256 key, H256 value)` leaves.
    /// Uses 64-shard `rayon` parallelism and path-compressed `trie` construction when batch
    /// size >= `PARALLEL_BATCH_THRESHOLD`, yielding bit-identical roots and proofs to `trie_tree`.
    pub fn apply_raw_leaves(
        &mut self,
        mut leaves: Vec<(H256, H256)>,
    ) -> Result<[u8; 32], StateTreeError> {
        if leaves.is_empty() {
            return Ok(self.smt_root());
        }

        // Deduplicate (keeping last write for duplicate keys) and sort in H256 tree order.
        leaves.reverse();
        leaves.sort_by_key(|(k, _)| *k);
        leaves.dedup_by_key(|(k, _)| *k);

        if leaves.len() < PARALLEL_BATCH_THRESHOLD {
            self.smt
                .update_all(leaves)
                .map_err(|e| StateTreeError::Smt(e.to_string()))?;
            self.recompute_commitment();
            return Ok(self.smt_root());
        }

        // Large batch path: merge delta into current non-zero leaf set (if any),
        // then construct a clean path-compressed SMT in parallel across 64 top-6-bit shards.
        let merged_sorted: Vec<(H256, H256)> = if self.smt.store().leaves_map().is_empty() {
            leaves.into_iter().filter(|(_, v)| !v.is_zero()).collect()
        } else {
            let mut full_map: HashMap<H256, H256> = self.smt.store().leaves_map().clone();
            for (k, v) in leaves {
                if v.is_zero() {
                    full_map.remove(&k);
                } else {
                    full_map.insert(k, v);
                }
            }
            let mut all: Vec<(H256, H256)> = full_map.into_iter().collect();
            all.par_sort_unstable_by_key(|(k, _)| *k);
            all
        };

        if merged_sorted.is_empty() {
            self.smt = SparseMerkleTree::default();
            self.recompute_commitment();
            return Ok(self.smt_root());
        }

        // Partition into 64 disjoint shards by the top 6 bits of H256 (bits 250..=255, byte 31 >> 2).
        let mut shards: Vec<Vec<(H256, H256)>> = vec![Vec::new(); PARALLEL_SHARD_COUNT];
        for (k, v) in merged_sorted {
            let shard_idx = (k.as_slice()[31] >> 2) as usize;
            shards[shard_idx].push((k, v));
        }

        let non_empty_shards: Vec<Vec<(H256, H256)>> =
            shards.into_iter().filter(|s| !s.is_empty()).collect();

        // Construct compressed shard tries (heights 0..249) in parallel across CPU cores.
        let shard_results: Vec<ShardTrieOutput> = non_empty_shards
            .into_par_iter()
            .map(build_shard_trie)
            .collect();

        let mut store = DefaultStore::<H256>::default();
        let mut top_items: Vec<ShardRootItem> = Vec::with_capacity(shard_results.len());
        let mut top_branches: Vec<(BranchKey, BranchNode)> = Vec::new();

        for res in shard_results {
            for (k, v) in res.leaves {
                store
                    .insert_leaf(k, v)
                    .map_err(|e| StateTreeError::Smt(e.to_string()))?;
            }
            for (bk, bn) in res.branches {
                store
                    .insert_branch(bk, bn)
                    .map_err(|e| StateTreeError::Smt(e.to_string()))?;
            }
            top_items.push(res.root_item);
        }

        let root_mv = build_top_levels(&top_items, 256, &mut top_branches);
        for (bk, bn) in top_branches {
            store
                .insert_branch(bk, bn)
                .map_err(|e| StateTreeError::Smt(e.to_string()))?;
        }
        let new_root = root_mv.hash::<Sha3_256Hasher>();

        self.smt = SparseMerkleTree::new(new_root, store);
        self.recompute_commitment();
        Ok(self.smt_root())
    }

    fn recompute_commitment(&mut self) {
        self.state_root_v2 = compute_state_commitment_v2(
            &self.smt_root(),
            self.total_minted_pulse,
            self.total_burned_pulse,
        );
    }
}

fn build_shard_trie(shard_leaves: Vec<(H256, H256)>) -> ShardTrieOutput {
    let mut branches = Vec::new();
    let root_item = if shard_leaves.len() == 1 {
        let (k, v) = shard_leaves[0];
        ShardRootItem::SingleLeaf(k, v)
    } else {
        let mv =
            build_subtree_at_parent(&shard_leaves, PARALLEL_SPLIT_HEIGHT as u16, &mut branches);
        ShardRootItem::Subtree(shard_leaves[0].0, mv)
    };
    ShardTrieOutput {
        leaves: shard_leaves,
        branches,
        root_item,
    }
}

fn build_subtree_at_parent(
    slice: &[(H256, H256)],
    target_parent_h: u16,
    branches: &mut Vec<(BranchKey, BranchNode)>,
) -> MergeValue {
    debug_assert!(!slice.is_empty());
    if slice.len() == 1 {
        let (k, v) = slice[0];
        return MergeValue::shortcut_or_value(k, v, target_parent_h as u8);
    }
    let h = slice[0].0.fork_height(&slice[slice.len() - 1].0);
    let mid = slice.partition_point(|(k, _)| !k.is_right(h));
    debug_assert!(mid > 0 && mid < slice.len());

    let left_mv = build_subtree_at_parent(&slice[..mid], h as u16, branches);
    let right_mv = build_subtree_at_parent(&slice[mid..], h as u16, branches);

    let pkey = slice[0].0.parent_path(h);
    branches.push((
        BranchKey::new(h, pkey),
        BranchNode {
            left: left_mv.clone(),
            right: right_mv.clone(),
        },
    ));
    let mut cur_mv = merge::<Sha3_256Hasher>(h, &pkey, &left_mv, &right_mv);

    for sh_u16 in (h as u16 + 1)..target_parent_h {
        let sh = sh_u16 as u8;
        let step_pkey = slice[0].0.parent_path(sh);
        let (l, r) = if slice[0].0.is_right(sh) {
            (MergeValue::zero(), cur_mv)
        } else {
            (cur_mv, MergeValue::zero())
        };
        branches.push((
            BranchKey::new(sh, step_pkey),
            BranchNode {
                left: l.clone(),
                right: r.clone(),
            },
        ));
        cur_mv = merge::<Sha3_256Hasher>(sh, &step_pkey, &l, &r);
    }
    cur_mv
}

fn build_top_levels(
    items: &[ShardRootItem],
    target_parent_h: u16,
    branches: &mut Vec<(BranchKey, BranchNode)>,
) -> MergeValue {
    if items.is_empty() {
        return MergeValue::zero();
    }
    if items.len() == 1 {
        match &items[0] {
            ShardRootItem::SingleLeaf(k, v) => {
                if target_parent_h == 256 {
                    let shortcut = MergeValue::shortcut_or_value(*k, *v, 255);
                    let (l, r) = if k.is_right(255) {
                        (MergeValue::zero(), shortcut)
                    } else {
                        (shortcut, MergeValue::zero())
                    };
                    let pkey = H256::zero();
                    branches.push((
                        BranchKey::new(255, pkey),
                        BranchNode {
                            left: l.clone(),
                            right: r.clone(),
                        },
                    ));
                    return merge::<Sha3_256Hasher>(255, &pkey, &l, &r);
                } else {
                    return MergeValue::shortcut_or_value(*k, *v, target_parent_h as u8);
                }
            }
            ShardRootItem::Subtree(rep_k, mv_at_250) => {
                let mut cur_mv = mv_at_250.clone();
                for sh_u16 in (PARALLEL_SPLIT_HEIGHT as u16)..target_parent_h {
                    let sh = sh_u16 as u8;
                    let pkey = rep_k.parent_path(sh);
                    let (l, r) = if rep_k.is_right(sh) {
                        (MergeValue::zero(), cur_mv)
                    } else {
                        (cur_mv, MergeValue::zero())
                    };
                    branches.push((
                        BranchKey::new(sh, pkey),
                        BranchNode {
                            left: l.clone(),
                            right: r.clone(),
                        },
                    ));
                    cur_mv = merge::<Sha3_256Hasher>(sh, &pkey, &l, &r);
                }
                return cur_mv;
            }
        }
    }

    let first_k = items[0].key();
    let last_k = items[items.len() - 1].key();
    let h = first_k.fork_height(last_k);
    debug_assert!(h >= PARALLEL_SPLIT_HEIGHT);
    let mid = items.partition_point(|it| !it.key().is_right(h));
    debug_assert!(mid > 0 && mid < items.len());

    let left_mv = build_top_levels(&items[..mid], h as u16, branches);
    let right_mv = build_top_levels(&items[mid..], h as u16, branches);

    let pkey = first_k.parent_path(h);
    branches.push((
        BranchKey::new(h, pkey),
        BranchNode {
            left: left_mv.clone(),
            right: right_mv.clone(),
        },
    ));
    let mut cur_mv = merge::<Sha3_256Hasher>(h, &pkey, &left_mv, &right_mv);

    for sh_u16 in (h as u16 + 1)..target_parent_h {
        let sh = sh_u16 as u8;
        let step_pkey = first_k.parent_path(sh);
        let (l, r) = if first_k.is_right(sh) {
            (MergeValue::zero(), cur_mv)
        } else {
            (cur_mv, MergeValue::zero())
        };
        branches.push((
            BranchKey::new(sh, step_pkey),
            BranchNode {
                left: l.clone(),
                right: r.clone(),
            },
        ));
        cur_mv = merge::<Sha3_256Hasher>(sh, &step_pkey, &l, &r);
    }
    cur_mv
}

/// Helper to collect touched account and channel addresses directly from a block before applying it,
/// avoiding full-state scans when computing incremental `TaktStateTree` deltas.
pub fn collect_block_touched_keys(
    state: &ChainState,
    block: &takt_core::Block,
) -> (Vec<String>, Vec<String>) {
    let mut accts: BTreeMap<String, ()> = BTreeMap::new();
    let mut chans: BTreeMap<String, ()> = BTreeMap::new();
    accts.insert(block.header.miner_address.clone(), ());

    for tx in &block.txs {
        match &tx.payload {
            takt_core::TxPayload::Transfer {
                sender, recipient, ..
            } => {
                accts.insert(sender.clone(), ());
                accts.insert(recipient.clone(), ());
            }
            takt_core::TxPayload::OpenChannel {
                sender,
                recipient,
                root_hash_hex,
                ..
            } => {
                accts.insert(sender.clone(), ());
                accts.insert(recipient.clone(), ());
                if let Ok(root32) = takt_core::wire::decode_hex32(root_hash_hex) {
                    if let Ok(cid) = takt_core::derive_channel_id(
                        tx.chain_id,
                        sender,
                        recipient,
                        tx.nonce,
                        &root32,
                    ) {
                        chans.insert(hex::encode(cid), ());
                    }
                }
            }
            takt_core::TxPayload::CloseChannel { channel_id_hex, .. }
            | takt_core::TxPayload::RefundChannel { channel_id_hex, .. } => {
                let clean = channel_id_hex
                    .strip_prefix("0x")
                    .unwrap_or(channel_id_hex)
                    .to_lowercase();
                if let Some(ch) = state.channels.get(&clean) {
                    accts.insert(ch.sender.clone(), ());
                    accts.insert(ch.recipient.clone(), ());
                }
                chans.insert(clean, ());
            }
        }
    }

    (accts.into_keys().collect(), chans.into_keys().collect())
}
