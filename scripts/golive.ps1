# golive.ps1 - prepare a live run, then give your go.
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File scripts\golive.ps1 -Program my-program
# Step 1 prints what a live run would do (hosts, rules, limits, accounts) and
# sends nothing. Step 2 asks you to type the program name. The go is tied to
# this exact scope.yaml: change the file and you must run this again.
# It refuses until the lab eval has passed (scripts\eval.ps1).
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
& $python -m eva check-scope $Program
if ($LASTEXITCODE -ne 0) { exit 1 }
& $python -m eva prepare $Program
if ($LASTEXITCODE -ne 0) { exit 1 }
& $python -m eva go $Program
exit $LASTEXITCODE
