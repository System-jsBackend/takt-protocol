# TAKT Protocol Core 2.0 — Safe Binary Rollback Script
# Restores previous takt-node.exe binary backup without deleting chain DB or user keys.
param(
    [Parameter(Mandatory=$true)][string]$TargetBinDir,
    [Parameter(Mandatory=$true)][string]$BackupBinaryPath
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupBinaryPath)) {
    throw "Backup binary not found: $BackupBinaryPath"
}

$DestExe = Join-Path $TargetBinDir "takt-node.exe"
Copy-Item $BackupBinaryPath $DestExe -Force
Write-Host "Rolled back $DestExe from $BackupBinaryPath without touching chain state."
