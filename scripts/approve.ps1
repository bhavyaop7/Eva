# approve.ps1 - answer the POST/PUT/PATCH/DELETE requests Eva is waiting on.
# Usage (from the repo root, in a second window while a scan runs):
#   powershell -ExecutionPolicy Bypass -File scripts\approve.ps1 -Program my-program
#   powershell -ExecutionPolicy Bypass -File scripts\approve.ps1 -Program my-program -List
# Each request is shown in full (method, URL, headers, body, why). Type yes or no.
# Nothing is sent until you type yes. A request you do not answer times out as a no.
param(
    [Parameter(Mandatory = $true)][string]$Program,
    [switch]$List
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}
if ($List) {
    & $python -m eva approve $Program --list
} else {
    & $python -m eva approve $Program --watch
}
exit $LASTEXITCODE
