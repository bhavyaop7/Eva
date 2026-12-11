# eval.ps1 - Phase 7 eval against local labs only. Never a live program.
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind lab
#       seeded IDOR lab, started inside this process (no Docker needed)
#   powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind lab -Sandbox
#       seeded IDOR lab in a container; the hunt runs in the engine container
#       and reaches the lab only through the gateway container
#   powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind juiceshop
#       OWASP Juice Shop in a container on 127.0.0.1:3000 (pulled on first run)
param(
    [ValidateSet("lab", "juiceshop")][string]$Kind = "lab",
    [switch]$Sandbox
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}

if ($Kind -eq "lab" -and -not $Sandbox) {
    & $python -m hackbot eval lab
    exit $LASTEXITCODE
}

if ($Kind -eq "lab" -and $Sandbox) {
    & $python -m hackbot --root . eval lab --prepare-sandbox
    if ($LASTEXITCODE -ne 0) { exit 1 }
    $env:HACKBOT_PROGRAM = "eval-idor-lab"
    $files = @("-f", "sandbox\docker-compose.yml", "-f", "sandbox\lab.yml")
    & docker compose @files up -d --build gateway lab
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & docker compose @files run --rm -T engine hunt eval-idor-lab
    & $python -m hackbot --root . eval lab --score
    $code = $LASTEXITCODE
    & docker compose @files down
    exit $code
}

# Juice Shop
$exists = & docker ps -a --filter "name=^hb-juice$" --format "{{.Names}}"
if ($exists -eq "hb-juice") {
    & docker start hb-juice | Out-Null
} else {
    & docker run -d --name hb-juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
}
if ($LASTEXITCODE -ne 0) { exit 1 }
Write-Host "Waiting for Juice Shop on 127.0.0.1:3000 ..."
$ready = $false
for ($i = 0; $i -lt 90; $i++) {
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:3000/rest/admin/application-version" -TimeoutSec 2 | Out-Null
        $ready = $true
        break
    } catch {
        Start-Sleep -Seconds 2
    }
}
if (-not $ready) { Write-Host "Juice Shop did not start"; exit 1 }
& $python -m hackbot eval juiceshop --url http://127.0.0.1:3000
exit $LASTEXITCODE
