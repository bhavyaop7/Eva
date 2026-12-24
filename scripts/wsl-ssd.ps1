# wsl-ssd.ps1 - check that a drive is ready to hold EVA's WSL distro and Docker data, and show
# where your WSL distros live now. It only reads; it changes nothing.
# Usage (normal PowerShell, from the repo folder):
#   powershell -ExecutionPolicy Bypass -File scripts\wsl-ssd.ps1 -Drive E
# Then follow docs\SETUP-WSL-SSD.md with the commands it prints.
param(
    [Parameter(Mandatory = $true)][string]$Drive
)
$ErrorActionPreference = "Continue"
$letter = $Drive.TrimEnd(":", "\").ToUpper()
if ($letter.Length -ne 1) {
    Write-Host "Give the drive letter only, for example: -Drive E"
    exit 2
}
$bad = 0

Write-Host "== Drive $letter`:"
$vol = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
if ($null -eq $vol) {
    Write-Host "  FAIL  no drive $letter`: found. Plug the SSD in and check its letter in File Explorer."
    exit 1
}
$freeGb = [math]::Round($vol.SizeRemaining / 1GB, 0)
$sizeGb = [math]::Round($vol.Size / 1GB, 0)
Write-Host "  file system: $($vol.FileSystem), $freeGb GB free of $sizeGb GB, label '$($vol.FileSystemLabel)'"
if ($vol.FileSystem -ne "NTFS") {
    Write-Host "  FAIL  WSL and Docker keep their disks as .vhdx files, which need NTFS. This drive is $($vol.FileSystem)."
    Write-Host "        Back up the drive, then format it as NTFS (this erases it)."
    $bad++
}
if ($freeGb -lt 80) {
    Write-Host "  warn  under 80 GB free. EVA's sandbox image alone is several GB; give WSL and Docker 80 GB or more."
}
$part = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue
if ($null -ne $part) {
    $disk = Get-Disk -Number $part.DiskNumber -ErrorAction SilentlyContinue
    if ($null -ne $disk) {
        Write-Host "  disk: $($disk.FriendlyName), bus $($disk.BusType)"
        if ($disk.BusType -eq "USB") {
            Write-Host "  note  external USB drive: keep it plugged in whenever WSL or Docker runs, keep the same"
            Write-Host "        drive letter, and run 'wsl --shutdown' before you unplug it."
        }
    }
}
if ($letter -eq "C") {
    Write-Host "  note  C: is your system drive; the point of this guide is to keep WSL and Docker off it."
}

Write-Host ""
Write-Host "== WSL"
$wslVer = & wsl.exe --version 2>$null
if ($LASTEXITCODE -ne 0 -or $null -eq $wslVer) {
    Write-Host "  WSL is not installed (or is the old inbox version). Step 2 of the guide installs it."
} else {
    $first = ($wslVer | Select-Object -First 1) -replace "[^\x20-\x7E]", ""
    Write-Host "  $first"
}
$lxss = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss"
$distros = @()
if (Test-Path $lxss) {
    $distros = @(Get-ChildItem $lxss -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p.DistributionName) { [pscustomobject]@{ Name = $p.DistributionName; Path = $p.BasePath } }
    })
}
if ($distros.Count -eq 0) {
    Write-Host "  no distros yet."
} else {
    foreach ($d in $distros) {
        $where = ($d.Path -replace "^\\\\\?\\", "")
        $onDrive = $where.ToUpper().StartsWith("$letter`:")
        $mark = if ($onDrive) { "on $letter`:" } else { "NOT on $letter`:" }
        Write-Host "  $($d.Name): $where  ($mark)"
    }
}

Write-Host ""
Write-Host "== Commands for drive $letter`: (see docs\SETUP-WSL-SSD.md before running them)"
$ubuntu = $distros | Where-Object { $_.Name -like "Ubuntu*" } | Select-Object -First 1
if ($null -eq $ubuntu) {
    Write-Host "  New install straight onto the SSD:"
    Write-Host "    wsl --install -d Ubuntu-24.04 --location $letter`:\WSL\Ubuntu-24.04"
} elseif (-not (($ubuntu.Path -replace "^\\\\\?\\", "").ToUpper().StartsWith("$letter`:"))) {
    Write-Host "  Move $($ubuntu.Name) to the SSD (newer WSL):"
    Write-Host "    wsl --shutdown"
    Write-Host "    wsl --manage $($ubuntu.Name) --move $letter`:\WSL\$($ubuntu.Name)"
    Write-Host "  If 'wsl --help' does not list --move, use export and import (step 3B of the guide)."
} else {
    Write-Host "  $($ubuntu.Name) is already on $letter`:. Nothing to move."
}
Write-Host "  Docker Desktop users: Settings > Resources > Advanced > Disk image location -> $letter`:\Docker"
if ($bad -gt 0) { exit 1 }
exit 0
