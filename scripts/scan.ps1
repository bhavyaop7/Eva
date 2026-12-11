# scan.ps1 - one command from target to report.
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Lab
#       the seeded lab on this machine, no Docker needed, deep mode, terminal UI
#   powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Lab -Mode quick -Headless
#       same, plain text output and an exit code (0 nothing found, 1 findings to review,
#       2 refused, 3 run did not finish)
#   powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Program my-program -Mode standard
#       a real program: runs inside the sandbox; the engine's only way out is the gateway
# -Instruction "text" adds a note for the hunters. It never changes scope, budgets or gates.
# Nothing is ever submitted; drafts land in programs\<name>\review for you.
param(
    [string]$Program = "",
    [switch]$Lab,
    [ValidateSet("quick", "standard", "deep")][string]$Mode = "deep",
    [switch]$Headless,
    [string]$Instruction = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}

$scanArgs = @("scan", "--mode", $Mode)
if ($Headless) { $scanArgs += "-n" }
if ($Instruction -ne "") { $scanArgs += @("--instruction", $Instruction) }

if ($Lab) {
    if ($Program -ne "") { Write-Host "-Lab scans only the seeded lab; leave out -Program"; exit 2 }
    & $python -m eva @scanArgs --lab
    exit $LASTEXITCODE
}

if ($Program -eq "") { Write-Host "Give -Program <name>, or -Lab for the seeded lab"; exit 2 }
& $python -m eva check-scope $Program
if ($LASTEXITCODE -ne 0) { exit 2 }
foreach ($label in @("attacker", "victim")) {
    if (-not (Test-Path "programs\$Program\sessions\$label.json")) {
        Write-Host "No $label session. Log in yourself, then run: python -m eva session $Program $label"
        exit 2
    }
}

$env:EVA_PROGRAM = $Program
& docker compose -f sandbox\docker-compose.yml up -d --build gateway
if ($LASTEXITCODE -ne 0) { exit 2 }
if ($Headless) {
    & docker compose -f sandbox\docker-compose.yml run --rm -T engine @scanArgs $Program
} else {
    & docker compose -f sandbox\docker-compose.yml run --rm engine @scanArgs $Program
}
$code = $LASTEXITCODE
& $python -m eva review $Program
Write-Host "Report and runs: python -m eva view $Program"
exit $code
