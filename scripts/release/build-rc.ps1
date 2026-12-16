# TAKT Protocol Core 2.0 — Build Release Candidate (Non-Destructive)
param(
    [switch]$WithTestnetExperimentalRpc = $false
)

$ErrorActionPreference = "Stop"
$env:PATH = "C:\tools\mingw64\mingw64\bin;" + $env:PATH
$RepoRoot = Resolve-Path "$PSScriptRoot\..\.."
Set-Location "$RepoRoot\core"

Write-Host "Building Core 2.0 Release Candidate from $RepoRoot..."
if ($WithTestnetExperimentalRpc) {
    Write-Host "Feature: testnet-experimental-rpc ENABLED (never deploy to Mainnet 71400)" -ForegroundColor Yellow
    cargo build --release -p takt-node --features testnet-experimental-rpc
} else {
    Write-Host "Feature: standard mainnet-safe build (experimental RPCs OFF)" -ForegroundColor Green
    cargo build --release -p takt-node
}
Write-Host "Build completed: $RepoRoot\core\target\release\takt-node.exe"
