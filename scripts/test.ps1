# test.ps1 - run all tests and save the raw output in test-outputs\.
# Run from the repo root:  powershell -ExecutionPolicy Bypass -File scripts\test.ps1
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}

$outDir = Join-Path $root "test-outputs"
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
$out = Join-Path $outDir "test-output-windows.txt"
Write-Host "== PowerShell and batch file check =="
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "check_ps.ps1") 2>&1 | Tee-Object -FilePath $out
$checkCode = $LASTEXITCODE

Write-Host "== unit tests =="
& $python -m unittest discover -s tests -v 2>&1 | Tee-Object -FilePath $out -Append
$testCode = $LASTEXITCODE

Write-Host "Raw output saved to $out"
if ($checkCode -ne 0 -or $testCode -ne 0) { exit 1 }
exit 0
