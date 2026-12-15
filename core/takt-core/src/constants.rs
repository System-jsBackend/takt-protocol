//! Exact integer consensus constants matching MASTER_SPEC_v1.3.txt (zero floats!).

pub const PULSE_PER_TAKT: u128 = 1_000_000_000_000;
/// Approximate primary halving-curve target (~97.76M TAKT over the first 20 years),
/// followed by perpetual `TAIL_EMISSION_PULSE` (0.3 TAKT/block, Monero-style) + 50% fee burn.
pub const PRIMARY_EMISSION_TARGET_TAKT: u128 = 100_000_000;

pub const TESTNET_CHAIN_ID: u64 = 71401;
pub const MAINNET_CHAIN_ID: u64 = 71400;

pub const BLOCK_TIME_SEC: u64 = 20;
pub const BLOCKS_PER_YEAR: u64 = 1_576_800; // 365 * 86400 / 20
pub const HALVING_INTERVAL_BLOCKS: u64 = 6_307_200; // 4 consensus years

pub const INITIAL_REWARD_PULSE: u128 = 8_000_000_000_000; // 8 TAKT
pub const TAIL_EMISSION_PULSE: u128 = 300_000_000_000; // 0.3 TAKT
pub const BASE_TX_FEE_PULSE: u128 = 100_000_000; // 0.0001 TAKT
pub const FEE_BURN_BPS: u128 = 5_000; // 50.00% of fee burned
pub const CLOSE_SAFETY_WINDOW_SEC: u64 = 300;

pub const PROTOCOL_MAGIC: &[u8; 5] = b"TAKT1";
pub const CHANNEL_ID_DOMAIN: &[u8; 7] = b"TAKT_CH";

pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SK_LEN: usize = 4032;
pub const ML_DSA_65_SIG_LEN: usize = 3309;

pub const LWMA_WINDOW: usize = 12;

/// Consensus hardening: maximum number of transactions a single block may carry.
/// Bounds block size (and therefore P2P frame memory) deterministically for every node.
pub const MAX_BLOCK_TXS: usize = 200;

/// Consensus hardening: Bitcoin-style median-time-past window. A block timestamp must be
/// strictly greater than the median of the previous `MEDIAN_TIME_PAST_WINDOW` timestamps,
/// which prevents a miner from driving the retarget clock backwards to cheapen difficulty.
pub const MEDIAN_TIME_PAST_WINDOW: usize = 11;

/// Consensus hardening: how far in the future (seconds) a block timestamp may be.
pub const MAX_FUTURE_BLOCK_DRIFT_SEC: u64 = 7_200;

/// Consensus v1.5: time-decay difficulty safeguard activates for blocks whose timestamp is
/// at or after this unix second (2026-12-15 06:00:00 sunucu saati). Every historical block
/// is older than this instant, so past blocks (including long stalls such as #5489 with a
/// 398 s gap) replay exactly as before; from here on a stalled chain lowers its own
/// difficulty deterministically instead of deadlocking on a difficulty nobody can reach.
pub const DIFFICULTY_DECAY_ACTIVATION_TS: u64 = 1_797_303_600;

/// Consensus v1.5: a block older than this many seconds past its predecessor starts decaying.
pub const DIFFICULTY_DECAY_GRACE_SEC: u64 = 60;
/// Consensus v1.5: difficulty halves every `STEP_SEC` past the grace window.
pub const DIFFICULTY_DECAY_STEP_SEC: u64 = 30;
/// Consensus v1.5: decay never goes below this floor (and never raises the base difficulty).
pub const DIFFICULTY_DECAY_FLOOR: u64 = 16;
/// Consensus v1.5: cap on halvings per block (integer shift guard).
pub const DIFFICULTY_DECAY_MAX_HALVINGS: u32 = 24;

/// Mempool hardening: cap on queued (unconfirmed) transactions per node.
pub const MAX_MEMPOOL_TXS: usize = 4_096;

/// Mempool hardening: cap on the JSON size of a single signed transaction.
pub const MAX_TX_BYTES: usize = 64 * 1024;

/// Compute deterministic block reward in `pulse` (exact u128 bit-shift halving + tail floor).
pub fn compute_block_reward_pulse(block_height: u64) -> u128 {
    let era = block_height / HALVING_INTERVAL_BLOCKS;
    let halved = if era >= 128 {
        0
    } else {
        INITIAL_REWARD_PULSE >> era
    };
    halved.max(TAIL_EMISSION_PULSE)
}

/// Split fee deterministically into (burned_fee, miner_fee) using integer basis points.
pub fn compute_fee_split(fee_pulse: u128) -> (u128, u128) {
    let burned = (fee_pulse.saturating_mul(FEE_BURN_BPS)) / 10_000;
    (burned, fee_pulse - burned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integer_consensus_rewards() {
        assert_eq!(compute_block_reward_pulse(0), INITIAL_REWARD_PULSE);
        assert_eq!(
            compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS - 1),
            INITIAL_REWARD_PULSE
        );
        assert_eq!(
            compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS),
            4_000_000_000_000
        );
        assert_eq!(
            compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS * 2),
            2_000_000_000_000
        );
        assert_eq!(
            compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS * 10),
            TAIL_EMISSION_PULSE
        );
        assert_eq!(
            compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS * 200),
            TAIL_EMISSION_PULSE
        );
        let (burned, miner) = compute_fee_split(BASE_TX_FEE_PULSE);
        assert_eq!(burned, 50_000_000);
        assert_eq!(miner, 50_000_000);
        assert_eq!(burned + miner, BASE_TX_FEE_PULSE);
    }
}
