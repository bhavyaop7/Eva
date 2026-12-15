# kb.ps1 - build or search the reference knowledge base (reference only, never evidence).
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -Import
#       clones the pinned sources with git, checks each licence, builds kb\index.db
#       (HackerOne report index, Devox summaries, OWASP WSTG and writeup lists included)
#   powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -Import -LicensedOnly
#       leaves out the sources with no open licence (HackerOne index, writeup lists)
#   powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -SkillsZip "C:\path\skills newhackbot.zip"
#       adds the .md pages of your own skill zip (read from the zip, nothing extracted or run)
#   powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -Search "unicode bypass" -Class waf_bypass
#   powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -Stats
param(
    [switch]$Import,
    [switch]$LicensedOnly,
    [string]$SkillsZip = "",
    [string]$Search = "",
    [string]$Class = "",
    [string]$Tech = "",
    [switch]$Stats
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Run scripts\setup.ps1 first."
    exit 1
}
if ($SkillsZip -ne "") {
    & $python -m eva kb import --only user_skills --skills-zip $SkillsZip
    exit $LASTEXITCODE
}
if ($Import) {
    $git = Get-Command git -ErrorAction SilentlyContinue
    if ($null -eq $git) {
        Write-Host "git not found. Install Git for Windows from git-scm.com, then run this again."
        exit 1
    }
    $kbArgs = @("-m", "eva", "kb", "import")
    if ($LicensedOnly) { $kbArgs += "--licensed-only" }
    & $python @kbArgs
    exit $LASTEXITCODE
}
if ($Stats) {
    & $python -m eva kb stats
    exit $LASTEXITCODE
}
$kbArgs = @("-m", "eva", "kb", "search", $Search)
if ($Class -ne "") { $kbArgs += @("--class", $Class) }
if ($Tech -ne "") { $kbArgs += @("--tech", $Tech) }
& $python @kbArgs
exit $LASTEXITCODE
