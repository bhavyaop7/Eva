# check_ps.ps1 - every .ps1 and .bat file must be ASCII only, and every .ps1
# must parse with the real PowerShell parser.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$failed = 0

$files = Get-ChildItem -Path $root -Recurse -File -Include *.ps1, *.bat |
    Where-Object { $_.FullName -notmatch "\\.venv\\" }

foreach ($f in $files) {
    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
    $bad = 0
    foreach ($b in $bytes) { if ($b -gt 127) { $bad++ } }
    if ($bad -gt 0) {
        Write-Host "FAIL non-ASCII bytes: $($f.FullName) ($bad bytes)"
        $failed++
    } else {
        Write-Host "ok   ASCII: $($f.Name)"
    }
    if ($f.Extension -eq ".ps1") {
        $tokens = $null
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
        if ($errors.Count -gt 0) {
            foreach ($e in $errors) { Write-Host "FAIL parse: $($f.Name) line $($e.Extent.StartLineNumber): $($e.Message)" }
            $failed++
        } else {
            Write-Host "ok   parses: $($f.Name)"
        }
    }
}

if ($failed -gt 0) { Write-Host "$failed problem(s) found"; exit 1 }
Write-Host "all $($files.Count) script files ok"
exit 0
