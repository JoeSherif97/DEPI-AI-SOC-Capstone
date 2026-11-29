#Requires -Version 5.1
<#
.SYNOPSIS
  Return to the ORIGINAL OpenObserve installation (D:\OpenObserve-Lab) on port 5080.

.DESCRIPTION
  1. Stops the isolated Week-2 instance gracefully (Stop-OpenObserve.ps1; never force-kills).
  2. Refuses to continue if ANY OpenObserve process is still running or port 5080 is in use.
  3. Checks the original executable hash (read-only).
  4. Starts D:\OpenObserve-Lab\openobserve.exe with ZO_DATA_DIR = D:\OpenObserve-Lab\data
     on port 5080, in its own minimized console window titled "OpenObserve-ORIGINAL".
  5. Waits for /healthz and reports ONLINE / OFFLINE.

  This script writes nothing into D:\OpenObserve-Lab. Its console output goes to this
  installation's logs\ folder. (Once running, the original server uses its own database
  as it always did.)

  Data directory: the active database of the original is D:\OpenObserve-Lab\data\db
  (data\openobserve\ is an older, unused copy), so ZO_DATA_DIR is set to that data
  folder. If you normally started the original differently, use -OriginalDataDir.
#>
[CmdletBinding()]
param(
    [string]$OriginalDataDir = 'D:\OpenObserve-Lab\data',
    [int]$TimeoutSec = 120
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'OpenObserve.Common.ps1')

function Refuse([string]$Why) {
    Write-Host "ROLLBACK REFUSED: $Why" -ForegroundColor Red
    Write-Banner 'ORIGINAL INSTANCE: NOT STARTED' 'Red'
    exit 1
}

# 1. stop the isolated instance (graceful only)
$mine = @(Get-OOProcesses | Where-Object { $_.Path -eq $OO.Exe })
if ($mine.Count -gt 0) {
    & (Join-Path $PSScriptRoot 'Stop-OpenObserve.ps1')
    if ($LASTEXITCODE -ne 0) { Refuse 'the isolated instance did not stop. Stop it with Ctrl+C in its window, then re-run.' }
}

# 2. nothing may still own the port or run OpenObserve
$still = Get-OOProcesses
if ($still.Count -gt 0) { Refuse ('OpenObserve is still running: ' + (($still | ForEach-Object { "PID $($_.Id) $($_.Path)" }) -join '; ')) }
$owner = Get-PortOwner $OO.Port
if ($owner) { Refuse ("port {0} is in use by PID {1} ({2})." -f $OO.Port, $owner.Id, $owner.Name) }

# 3. original executable and data present and intact (read-only checks)
if (-not (Test-Path -LiteralPath $OO.OrigExe)) { Refuse "missing $($OO.OrigExe)" }
$h = (Get-FileHash -LiteralPath $OO.OrigExe -Algorithm SHA256).Hash
if ($h -ne $OO.ExeSha256) { Refuse "original executable hash changed: $h" }
if (-not (Test-Path -LiteralPath (Join-Path $OriginalDataDir 'db\metadata.sqlite'))) { Refuse "no db\metadata.sqlite under $OriginalDataDir" }

# 4. start the original
[void](Clear-InheritedDataPaths)
$env:ZO_DATA_DIR  = ($OriginalDataDir -replace '\\', '/').TrimEnd('/') + '/'
$env:ZO_HTTP_PORT = [string]$OO.Port
$stamp   = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$logFile = Join-Path $OO.Logs "original-instance-$stamp.log"
Write-Host "Starting ORIGINAL: $($OO.OrigExe)  ZO_DATA_DIR=$($env:ZO_DATA_DIR)  port $($OO.Port)"
Start-OOConsole -Exe $OO.OrigExe -WorkingDirectory $OO.OrigRoot -LogFile $logFile -Title 'OpenObserve-ORIGINAL'

# 5. wait for health
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $orig = @(Get-OOProcesses | Where-Object { $_.Path -eq $OO.OrigExe })
    if ($orig.Count -and (Test-OOHealth $OO.Port)) {
        Write-Banner ("ORIGINAL INSTANCE: ONLINE  http://localhost:{0}  (PID {1})" -f $OO.Port, $orig[0].Id) 'Green'
        Write-Host "Log: $logFile. Stop it later with Ctrl+C in the 'OpenObserve-ORIGINAL' window."
        exit 0
    }
}
Write-Host 'The original did not become healthy. Last log lines:' -ForegroundColor Red
if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail 25 }
Write-Banner 'ORIGINAL INSTANCE: OFFLINE' 'Red'
exit 1
