# TAKT Protocol Core 2.0 — Isolated Testnet Upgrade Script
# Strictly refuses MAINNET_CHAIN_ID (71400). Does NOT touch live mainnet servers or user keys.
param(
    [Parameter(Mandatory=$true)][string]$TargetBinDir,
    [Parameter(Mandatory=$true)][string]$TestnetDataDir,
    [int]$ChainId = 71401
)

$ErrorActionPreference = "Stop"
if ($ChainId -eq 71400) {
    throw "BLOCKED: Mainnet (71400) automated upgrades are strictly forbidden by Core 2.0 Release Policy."
}

$RepoRoot = Resolve-Path "$PSScriptRoot\..\.."
$RcExe = "$RepoRoot\core\target\release\takt-node.exe"
if (-not (Test-Path $RcExe)) {
    throw "Release binary not found at $RcExe. Run build-rc.ps1 first."
}

$BackupStamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupDir = Join-Path $TestnetDataDir "backup-$BackupStamp"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

if (Test-Path (Join-Path $TargetBinDir "takt-node.exe")) {
    Copy-Item (Join-Path $TargetBinDir "takt-node.exe") (Join-Path $BackupDir "takt-node.exe.bak") -Force
}
Copy-Item $RcExe (Join-Path $TargetBinDir "takt-node.exe") -Force
Write-Host "Testnet upgrade complete (backup saved to $BackupDir). Restart service manually after verification."
