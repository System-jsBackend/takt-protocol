use crate::constants::BLOCK_TIME_SEC;
use crate::crypto::sha3_256;

/// Pure-Rust deterministic memory-hard CPU Proof-of-Work (`TaktRxPoW`).
/// Uses integer-only arithmetic (zero floats -> bit-identical across x86_64/ARM64).
/// Scratchpad = 32,768 x u64 (256 KiB per evaluation) with 2,048 dependent random lookups.
const SCRATCHPAD_U64_LEN: usize = 32_768;
const MIX_ROUNDS: usize = 2_048;

pub fn eval_takt_rx_pow(header_pow_input: &[u8], nonce: u64) -> [u8; 32] {
    let mut seed_buf = Vec::with_capacity(header_pow_input.len() + 8);
    seed_buf.extend_from_slice(header_pow_input);
    seed_buf.extend_from_slice(&nonce.to_le_bytes());
    let init = sha3_256(&seed_buf);

    let mut scratch = vec![0u64; SCRATCHPAD_U64_LEN];
    let mut state = [
        u64::from_le_bytes(init[0..8].try_into().unwrap()),
        u64::from_le_bytes(init[8..16].try_into().unwrap()),
        u64::from_le_bytes(init[16..24].try_into().unwrap()),
        u64::from_le_bytes(init[24..32].try_into().unwrap()),
    ];

    for (i, slot) in scratch.iter_mut().enumerate() {
        let mut x = state[i & 3]
            .wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .rotate_left(((i as u32) & 31) + 1);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        *slot = x;
        state[i & 3] = state[i & 3].wrapping_add(x);
    }

    let mut r0 = state[0] ^ state[2];
    let mut r1 = state[1] ^ state[3];
    for step in 0..MIX_ROUNDS {
        let idx = ((r0 as usize) ^ step) & (SCRATCHPAD_U64_LEN - 1);
        let loaded = scratch[idx];
        r0 = r0.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(loaded).rotate_left(13);
        r1 ^= loaded.wrapping_add(step as u64);
        let write_idx = (r1 as usize) & (SCRATCHPAD_U64_LEN - 1);
        scratch[write_idx] = r0 ^ r1;
        r0 ^= r1.rotate_right(7);
    }

    let mut out_input = [0u8; 64];
    out_input[0..32].copy_from_slice(&init);
    out_input[32..40].copy_from_slice(&r0.to_le_bytes());
    out_input[40..48].copy_from_slice(&r1.to_le_bytes());
    out_input[48..56].copy_from_slice(&(state[0] ^ state[1]).to_le_bytes());
    out_input[56..64].copy_from_slice(&(state[2] ^ state[3]).to_le_bytes());
    sha3_256(&out_input)
}

/// Convert a compact `difficulty` (expected hashes needed, >= 1) into a 32-byte big-endian target.
pub fn difficulty_to_target(difficulty: u64) -> [u8; 32] {
    let d = difficulty.max(1) as u128;
    // Approximate 2^256 / d by splitting into top 128 bits and scaling
    let max_hi = u128::MAX;
    let q_hi = max_hi / d;
    let rem = max_hi % d;
    let q_lo = ((rem << 64) / d) << 64;
    let mut target = [0u8; 32];
    target[0..16].copy_from_slice(&q_hi.to_be_bytes());
    target[16..32].copy_from_slice(&q_lo.to_be_bytes());
    target
}

pub fn hash_meets_difficulty(pow_hash: &[u8; 32], difficulty: u64) -> bool {
    let target = difficulty_to_target(difficulty);
    pow_hash <= &target
}

/// Integer-only proportional difficulty retarget toward `BLOCK_TIME_SEC = 20`.
pub fn next_difficulty(prev_difficulty: u64, recent_timestamps: &[u64]) -> u64 {
    let prev = prev_difficulty.max(4);
    if recent_timestamps.len() < 2 {
        return prev;
    }
    let first = recent_timestamps[0];
    let last = *recent_timestamps.last().unwrap();
    let intervals = (recent_timestamps.len() - 1) as u128;
    let expected = intervals * (BLOCK_TIME_SEC as u128);
    let actual = last.saturating_sub(first).max(1) as u128;

    // Clamp adjustment factor to [0.5x, 2.0x] per step for stability
    let mut next = (prev as u128) * expected / actual;
    let min_d = (prev as u128 / 2).max(4);
    let max_d = (prev as u128).saturating_mul(2).max(8);
    next = next.clamp(min_d, max_d);
    next.min(u64::MAX as u128) as u64
}
