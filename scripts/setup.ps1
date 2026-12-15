# setup.ps1 - create a virtual environment and install eva (PyYAML and Textual).
# Run from the repo root:  powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$py = Get-Command py -ErrorAction SilentlyContinue
if ($null -eq $py) {
    Write-Host "Python launcher 'py' not found. Install Python 3.12 or newer from python.org first."
    exit 1
}
& py -3.12 --version
if ($LASTEXITCODE -ne 0) {
    Write-Host "Python 3.12 not found. Install Python 3.12 or newer from python.org first."
    exit 1
}

if (-not (Test-Path ".venv")) {
    & py -3.12 -m venv .venv
}
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -e .
if ($LASTEXITCODE -ne 0) { exit 1 }

$chrome = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($env:EVA_CHROME_PATH) { $chrome = $env:EVA_CHROME_PATH }
if ($chrome) {
    Write-Host "Browser for EVA: $chrome (driven directly, with its own throwaway profile; your Chrome profile is not used)"
} else {
    Write-Host "No Chrome or Edge found. Install Google Chrome, or set EVA_CHROME_PATH to its chrome.exe, for the browser and sign-up flows."
}

$git = Get-Command git -ErrorAction SilentlyContinue
if ($null -eq $git) {
    Write-Host "git not found. Install Git for Windows from git-scm.com to build the knowledge base (scripts\kb.ps1)."
}

$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($null -eq $docker) {
    Write-Host "Docker not found. The sandbox bypass test will be skipped until Docker Desktop is installed."
} else {
    & docker info --format "Docker server {{.ServerVersion}}"
    Write-Host "The engine image includes Chromium for the browser tool; the first build downloads several hundred MB."
}
Write-Host "Setup done. Next: scripts\test.ps1"
