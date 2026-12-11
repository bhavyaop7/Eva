# hunt.ps1 - run one hunt on a program inside the sandbox, without the UI.
# The engine container's only way out is the gateway container, which holds
# the sessions and the provider keys. Nothing is ever submitted; drafts land in
# programs\<name>\review for you.
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\hunt.ps1 -Program juice-shop
param(
    [Parameter(Mandatory = $true)][string]$Program
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}

& $python -m hackbot check-scope $Program
if ($LASTEXITCODE -ne 0) { exit 1 }
foreach ($label in @("attacker", "victim")) {
    if (-not (Test-Path "programs\$Program\sessions\$label.json")) {
        Write-Host "No $label session. Log in yourself, then run: python -m hackbot session $Program $label"
        exit 1
    }
}

$env:HACKBOT_PROGRAM = $Program
& docker compose -f sandbox\docker-compose.yml up -d --build gateway
if ($LASTEXITCODE -ne 0) { exit 1 }
& docker compose -f sandbox\docker-compose.yml run --rm -T engine hunt $Program
$code = $LASTEXITCODE
& $python -m hackbot review $Program
& $python -m hackbot measures $Program
exit $code
