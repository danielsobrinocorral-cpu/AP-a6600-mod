<#
.SYNOPSIS
    Safely restores Sony a6600 (054C:0D0E) back to Microsoft's stock USB Mass Storage driver.
    Defaults to DRY-RUN (shows what would be removed without changing anything).
    Pass -Apply from an Administrator PowerShell window to actually uninstall the WinUSB package.
#>
[CmdletBinding()]
param(
    [switch]$IncludeServiceMode,
    [switch]$Apply
)

$ErrorActionPreference = "Stop"

$patterns = @("VID_054C&PID_0D0E")
if ($IncludeServiceMode) {
    $patterns += "VID_054C&PID_0336"
}

Write-Host "=== Restore Sony a6600 Stock USB Driver ===" -ForegroundColor Cyan
Write-Host ("Scanning for third-party INF packages matching: {0}" -f ($patterns -join ", "))
if (-not $Apply) {
    Write-Host "MODE: DRY-RUN (no changes will be made; pass -Apply as Administrator to remove)" -ForegroundColor Yellow
}

$found = @()
Get-ChildItem (Join-Path $env:WINDIR "INF\oem*.inf") -ErrorAction SilentlyContinue | ForEach-Object {
    $txt = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
    if ($txt) {
        $matched = @()
        foreach ($pat in $patterns) {
            if ($txt -match [regex]::Escape($pat)) {
                $matched += $pat
            }
        }
        if ($matched.Count -gt 0) {
            $prov = if ($txt -match '(?m)^Provider\s*=\s*"?([^"\r\n]+)"?') { $Matches[1].Trim() } else { "unknown" }
            $devName = if ($txt -match '(?m)^DeviceName\s*=\s*"([^"]+)"') { $Matches[1].Trim() } else { "" }
            $found += [pscustomobject]@{
                PublishedName = $_.Name
                Provider      = $prov
                DeviceName    = $devName
                MatchedIds    = ($matched -join ", ")
            }
        }
    }
}

if ($found.Count -eq 0) {
    Write-Host "No third-party Zadig/WinUSB packages found for the selected ID(s). Nothing to remove." -ForegroundColor Green
    exit 0
}

$found | Format-Table -AutoSize

if (-not $Apply) {
    foreach ($item in $found) {
        Write-Host ("Would run: pnputil /delete-driver {0} /uninstall /force" -f $item.PublishedName)
    }
    Write-Host "After removing, unplug and replug the a6600 so Windows restores stock USBSTOR."
    exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Please run this script with -Apply from an Administrator PowerShell window."
    exit 1
}

foreach ($item in $found) {
    Write-Host ("Removing {0} ({1})..." -f $item.PublishedName, $item.MatchedIds) -ForegroundColor Yellow
    pnputil /delete-driver $item.PublishedName /uninstall /force
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "pnputil exited with code $LASTEXITCODE for $($item.PublishedName)"
    }
}
Write-Host "Done. Unplug and replug your a6600 so Windows restores its stock driver." -ForegroundColor Green
exit 0
