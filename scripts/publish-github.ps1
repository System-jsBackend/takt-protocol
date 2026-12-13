param(
  [Parameter(Mandatory = $true)]
  [string]$RepoUrl
)

$gitExe = Get-Command git -ErrorAction SilentlyContinue
if (-not $gitExe -and (Test-Path "C:\tools\git\cmd\git.exe")) {
  $env:PATH = "C:\tools\git\cmd;$env:PATH"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

if (git remote get-url origin 2>$null) {
  git remote set-url origin $RepoUrl
} else {
  git remote add origin $RepoUrl
}

Write-Host "Pushing branch 'main' and tag 'v1.3.0' to $RepoUrl ..."
git push -u origin main
git push origin v1.3.0
