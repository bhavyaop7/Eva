# gateway.ps1 - build the sandbox image and start the gateway for one program.
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\gateway.ps1 -Program juice-shop
param(
    [Parameter(Mandatory = $true)][string]$Program
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path (Join-Path $root "programs\$Program\scope.yaml"))) {
    Write-Host "programs\$Program\scope.yaml not found. Create it with: python -m hackbot init $Program"
    exit 1
}
& .\.venv\Scripts\python.exe -m hackbot check-scope $Program
if ($LASTEXITCODE -ne 0) { exit 1 }

$env:HACKBOT_PROGRAM = $Program
& docker compose -f sandbox\docker-compose.yml up -d --build gateway
& docker compose -f sandbox\docker-compose.yml ps
