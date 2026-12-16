# TAKT Protocol Core 2.0 — Rollback & Backup Procedures

## 1. Binary & Branch Isolation
- Core 2.0 development sits strictly on `feat/core-2-release-candidate` (branched off `feat/core-2-group-b-integration`); `main` (`3d5aeefbffab4a9239a56872fd184e7dcd3127cb`) remains untouched on live nodes.
- Experimental Core 2.0 RPCs are compiled OFF by default (`testnet-experimental-rpc` is optional) and blocked at runtime on `MAINNET_CHAIN_ID = 71400`.

## 2. Testnet Upgrade Procedure
```powershell
# 1. Build testnet RC binary
.\scripts\release\build-rc.ps1 -WithTestnetExperimentalRpc

# 2. Upgrade isolated testnet directory (blocks ChainId 71400, creates binary backup)
.\scripts\release\upgrade-testnet.ps1 -TargetBinDir C:\path\to\testnet-bin -TestnetDataDir C:\path\to\testnet-data -ChainId 71401
```

## 3. Emergency Rollback Procedure
1. Stop the upgraded node process gracefully (`SIGINT` / service stop) so `sled` flushes cleanly.
2. Restore the backed-up previous `takt-node.exe` without deleting the chain database or user keystores:
   ```powershell
   .\scripts\release\rollback-node.ps1 -TargetBinDir C:\path\to\testnet-bin -BackupBinaryPath C:\path\to\testnet-data\backup-<timestamp>\takt-node.exe.bak
   ```
3. Verify `takt-node` restarts cleanly and reports expected `tip_hash` / `height` parity with peers.
4. For V2 state tree corruption or experimental metadata mismatch: `PersistentChain::open` automatically falls back to rebuilding `TaktStateTree` deterministically from canonical `ChainState` without affecting L1 consensus blocks or user balances.
