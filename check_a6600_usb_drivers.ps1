<#
.SYNOPSIS
    Read-only checker for Sony a6600 (ILCE-6600) Windows USB driver bindings.
    Checks Mass Storage mode (054C:0D0E) and Service Mode (054C:0336).
    Makes ZERO changes to any device or driver.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

Write-Host "=== Sony a6600 (ILCE-6600) USB Driver Status (Read-Only) ===" -ForegroundColor Cyan

# 1. Check live/remembered PnP devices for 054C:0D0E and 054C:0336
$targets = @(
    @{ Label = "a6600 Mass Storage Mode"; VidPid = "VID_054C&PID_0D0E"; Short = "054C:0D0E" },
    @{ Label = "a6600 Service Mode";      VidPid = "VID_054C&PID_0336"; Short = "054C:0336" }
)

foreach ($t in $targets) {
    Write-Host ""
    Write-Host ("[{0}] ({1})" -f $t.Label, $t.Short) -ForegroundColor Yellow
    $devs = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like "*$($t.VidPid)*" }
    if (-not $devs) {
        Write-Host "  Not currently seen by Windows (unplugged or not yet registered)."
    } else {
        foreach ($d in $devs) {
            $svc = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName "DEVPKEY_Device_Service" -ErrorAction SilentlyContinue).Data
            $drv = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName "DEVPKEY_Device_DriverProvider" -ErrorAction SilentlyContinue).Data
            $inf = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName "DEVPKEY_Device_DriverInfPath" -ErrorAction SilentlyContinue).Data
            $meaning = switch ($svc) {
                "USBSTOR" { "STOCK Microsoft Mass Storage driver (SD card visible; NOT ready for --probe)" }
                "WinUSB"  { "WinUSB driver (READY for --probe; SD card hidden while bound if 054C:0D0E)" }
                default   { "Service='$svc'" }
            }
            Write-Host ("  Name      : {0}" -f $d.FriendlyName)
            Write-Host ("  Status    : {0} (Present={1})" -f $d.Status, $d.Present)
            Write-Host ("  Driver    : {0} | Provider={1} | INF={2}" -f $svc, $drv, $inf)
            Write-Host ("  Meaning   : {0}" -f $meaning)
            Write-Host ("  InstanceId: {0}" -f $d.InstanceId)
        }
    }
}

# 2. Check third-party OEM driver packages (libwdi/Zadig) matching 054C:0D0E or 054C:0336 (language-independent)
Write-Host ""
Write-Host "[Third-Party INF Packages (Zadig / libwdi)]" -ForegroundColor Yellow
$infMatches = @()
Get-ChildItem (Join-Path $env:WINDIR "INF\oem*.inf") -ErrorAction SilentlyContinue | ForEach-Object {
    $txt = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
    if ($txt -and ($txt -match "VID_054C&PID_0D0E" -or $txt -match "VID_054C&PID_0336")) {
        $ids = @()
        if ($txt -match "VID_054C&PID_0D0E") { $ids += "054C:0D0E" }
        if ($txt -match "VID_054C&PID_0336") { $ids += "054C:0336" }
        $prov = if ($txt -match '(?m)^Provider\s*=\s*"?([^"\r\n]+)"?') { $Matches[1].Trim() } else { "unknown" }
        $devName = if ($txt -match '(?m)^DeviceName\s*=\s*"([^"]+)"') { $Matches[1].Trim() } else { "" }
        $infMatches += [pscustomobject]@{
            PublishedName = $_.Name
            Provider      = $prov
            DeviceName    = $devName
            Matches       = ($ids -join ", ")
        }
    }
}

if ($infMatches.Count -eq 0) {
    Write-Host "  None installed yet (stock Windows state)."
} else {
    $infMatches | Format-Table -AutoSize
}

exit 0
