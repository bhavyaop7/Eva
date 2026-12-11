# eva.ps1 - open the eva terminal UI.
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File scripts\eva.ps1 -Program juice-shop -Sandbox
#       real programs: the UI runs inside the engine container; its only way
#       out is the gateway container
#   powershell -ExecutionPolicy Bypass -File scripts\eva.ps1 -Program eval-idor-lab -LocalLab
#       a lab on this machine only (scope.yaml must have allow_private_addresses: true)
param(
    [string]$Program = "",
    [switch]$Sandbox,
    [switch]$LocalLab
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}

if ($Sandbox) {
    if ($Program -eq "") { Write-Host "-Sandbox needs -Program <name>"; exit 1 }
    & $python -m eva check-scope $Program
    if ($LASTEXITCODE -ne 0) { exit 1 }
    $env:EVA_PROGRAM = $Program
    & docker compose -f sandbox\docker-compose.yml up -d --build gateway
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & docker compose -f sandbox\docker-compose.yml run --rm engine tui $Program
    exit $LASTEXITCODE
}

$tuiArgs = @("-m", "eva", "tui")
if ($Program -ne "") { $tuiArgs += $Program }
if ($LocalLab) { $tuiArgs += "--local-lab" }
& $python @tuiArgs
exit $LASTEXITCODE
