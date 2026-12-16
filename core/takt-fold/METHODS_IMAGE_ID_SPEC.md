# `takt-fold` RISC Zero Guest Methods & `ImageID` Specification

> **Host Build Status (Windows `x86_64-pc-windows-gnu`):** **BLOCKED** for real RISC Zero ELF compilation & STARK receipt generation on this host toolchain. See Section 1 for exact observed host verification results.

---

## 1. Honest Windows Host Toolchain Check

Checked on `C:\Users\Administrator\Desktop\06-Tasinma\wt-crypto`:

| Check | Command | Observed Result |
|---|---|---|
| `rzup` | `rzup --version` | **NOT INSTALLED** (`The term 'rzup' is not recognized...`) |
| `cargo-risczero` | `cargo risczero --version` | **NOT INSTALLED** (`error: no such command: risczero`) |
| Installed Rust targets | `rustup target list --installed` | `x86_64-pc-windows-gnu` only |
| Guest target | `riscv32im-risc0-zkvm-elf` | **UNAVAILABLE** (not in `rustup target list --installed`, no `rzup` C++/RV32IM toolchain) |
| Host Rust toolchain | `rustc --version` / `cargo --version` | `rustc 1.100.1` / `cargo 1.100.1` |
| Free Disk (`C:\`) | `Get-PSDrive C` | `4.20 GB` free (`45.26 GB` used) |
| Host RAM | `Win32_OperatingSystem` | `~4.00 GB` total (`4,193,756 KB`), `~1.25 GB` free (`1,315,824 KB`) |

**Conclusion:**
- `risc0-zkvm` is intentionally **NOT** added as a broken default dependency in `core/takt-fold/Cargo.toml` or `core/Cargo.toml`.
- The real RISC Zero guest program crate lives in `core/takt-fold/risc0-guest/` as an isolated package (`[workspace]`) so the main workspace builds and tests cleanly on Windows.
- Real ELF compilation, `ImageID` extraction, and `RISC0_DEV_MODE=0` receipt generation are **BLOCKED** on this Windows host until built on an isolated Linux / WSL2 host with `rzup` and `cargo-risczero`.
- Meanwhile, `DeterministicTransitionBackend` remains clearly marked `IS_CRYPTOGRAPHIC_ZK_STARK = false` and `IS_RECURSIVE_STARK = false`.

---

## 2. Guest Crate & `StateTransitionJournal` Layout

Guest crate: [`core/takt-fold/risc0-guest/`](./risc0-guest/Cargo.toml) (`takt-fold-risc0-guest`, entry point [`src/main.rs`](./risc0-guest/src/main.rs)).

### Inputs Read via `risc0_zkvm::guest::env::read()`
- `GuestBatchInput`:
  - `prior_journal_chain_digest: Option<[u8; 32]>`
  - `prior_final_inputs: Option<TransitionPublicInputs>`
  - `steps: Vec<GuestTransitionInput>` (1 or more consecutive blocks)
- Each `GuestTransitionInput` supplies:
  - `public_inputs: TransitionPublicInputs` (all 11 fields)
  - `previous_smt_root`, `next_smt_root`, `prev_total_minted`, `prev_total_burned`
  - `block_reward_pulse`, `coinbase_hash32`
  - `transactions: Vec<GuestTransferTx>` (including ML-DSA-65 public keys, signatures, signing preimages)
  - `prior_accounts: Vec<GuestAccountWitness>`, `post_accounts: Vec<GuestAccountWitness>`

### Verified Invariants Inside Guest
1. **Prior State Membership:** Every prior account witness verifies against `previous_smt_root` (`TAKT_SMT_V2:ACCT_KEY:` / `TAKT_SMT_V2:ACCT_VAL:`) and `compute_state_commitment_v2` equals `public_inputs.previous_state_root`.
2. **Transfer Authorization & Digest:** Each transaction's `chain_id` matches, `sha3_256(&public_key) == sender_hash32`, ML-DSA-65 signature (`fips204::ml_dsa_65::PublicKey::verify`) passes, `tx_commitment` (`TAKT_FOLD_TX_COMMITMENT_V1`) matches, and `transfer_auth_digest` (`TAKT_FOLD_TRANSFER_AUTH_V1`) binds all verified transactions.
3. **Balance & Nonce Rules:** Exact nonce equality (`sender_nonce == tx.nonce`), sufficient balance (`sender_bal >= amount + fee`), checked updates, fee burn (`FEE_BURN_BPS = 2500`), and coinbase reward + miner fee credit.
4. **Supply Conservation:** `total_minted == prev_total_minted + block_reward_pulse`, `total_burned == prev_total_burned + burned_delta`, and `sum_prior + block_reward_pulse == sum_post + burned_delta`.
5. **Post State Root:** All updated accounts match post witnesses, pass `CompiledMerkleProof` verification against `next_smt_root`, and `compute_state_commitment_v2` equals `public_inputs.next_state_root`.
6. **Consecutive Chaining:** Adjacent steps (and optional `prior_final_inputs`) verify matching `chain_id`, `protocol_version`, `rules_hash`, `prev.next_state_root == next.previous_state_root`, `prev.block_hash == next.previous_block_hash`, `prev.block_height + 1 == next.block_height`, and monotonic `total_minted` / `total_burned`.

### Committed Journal (`env::commit(&journal)`)
```rust
pub struct StateTransitionJournal {
    pub initial_public_inputs: TransitionPublicInputs,
    pub final_public_inputs: TransitionPublicInputs,
    pub public_inputs_digest: [u8; 32],
    pub prior_state_membership_verified: bool,
    pub transfer_auth_digest: [u8; 32],
    pub balance_and_nonce_verified: bool,
    pub supply_conservation_verified: bool,
    pub post_state_root_verified: bool,
    pub consecutive_chaining_verified: bool,
    pub step_count: u64,
    pub total_tx_count: u64,
    pub fold_chain_digest: [u8; 32],
}
```

---

## 3. Isolated Linux / WSL2 Build & Verification Procedure

Run on an isolated **x86_64 Linux** or **WSL2 (Ubuntu 22.04/24.04)** host with >= 16 GB RAM and >= 20 GB free disk:

```bash
# 1. Install RISC Zero toolchain manager (rzup) and components
curl -L https://risczero.com/install | bash
source ~/.bashrc
rzup install

# 2. Verify toolchain and rv32im guest target
rzup --version
cargo risczero --version
rustup target list --installed | grep riscv32im-risc0-zkvm-elf

# 3. Build the isolated guest ELF deterministically
cd core/takt-fold/risc0-guest
cargo risczero build --manifest-path Cargo.toml

# 4. Inspect and pin the generated ELF & ImageID
# Output ELF path (target/riscv-guest/riscv32im-risc0-zkvm-elf/release/takt-fold-risc0-guest)
# Compute/record the RISC Zero ImageID digest (32-byte hex) for Risc0AdapterConfig::expected_image_id_hex
```

### Production Receipt Proving & Verification (`RISC0_DEV_MODE=0`)

Never set `RISC0_DEV_MODE=1` in production or staging verification.

```bash
export RISC0_DEV_MODE=0
# Run host prover/verifier once risc0-zkvm host crate is wired in an isolated Linux build:
# 1. ExecutorEnv::builder().write(&batch_input)?.build()?
# 2. default_prover().prove(env, TAKT_FOLD_GUEST_ELF)?
# 3. receipt.verify(TAKT_FOLD_GUEST_ID)?
# 4. let journal: StateTransitionJournal = receipt.journal.decode()?;
# 5. Assert journal.prior_state_membership_verified
#        && journal.balance_and_nonce_verified
#        && journal.supply_conservation_verified
#        && journal.post_state_root_verified
#        && journal.consecutive_chaining_verified
```

Pinning in `Risc0AdapterConfig`:
- `production_mode: true`
- `allow_dev_mode: false`
- `production_enabled: true`
- `expected_image_id_hex: Some("<32-byte-hex-ImageID-from-cargo-risczero-build>")`
- `guest_elf_path: Some("<path-to-takt-fold-risc0-guest.elf>")`
- `vk_id: VerificationKeyId("risc0-takt-fold-v1:<image_id_prefix>")`

---

## 4. `ImageID` Registry

| Guest Program | Version | `ImageID` (SHA-256 / Poseidon2) | Build Environment | Status |
|---|---|---|---|---|
| `takt-fold-risc0-guest` | `1.4.0` | `UNPROVISIONED (BLOCKED on Windows host)` | Requires Linux/WSL2 `rzup` + `cargo risczero build` | Pending Linux ELF build |
