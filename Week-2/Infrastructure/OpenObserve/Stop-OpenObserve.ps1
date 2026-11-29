#Requires -Version 5.1
<#
.SYNOPSIS
  Gracefully stop the isolated DEPI P5 OpenObserve instance.

.DESCRIPTION
  Only acts on openobserve.exe running from THIS installation's bin\ folder; any other
  process is left alone. Sends Ctrl+C to the server's console (the same as pressing
  Ctrl+C in the "OpenObserve-DEPI-P5" window), which makes OpenObserve flush and exit.
  It never force-kills. If the server has not exited after -TimeoutSec, it reports
  that and leaves the process running.

  Manual alternative: open the minimized "OpenObserve-DEPI-P5" window and press Ctrl+C.
#>
[CmdletBinding()]
param([int]$TimeoutSec = 90)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'OpenObserve.Common.ps1')

$mine = @(Get-OOProcesses | Where-Object { $_.Path -eq $OO.Exe })
if ($mine.Count -eq 0) {
    Write-Host 'The isolated instance is not running.'
    Write-Banner 'NEW INSTANCE: OFFLINE' 'Yellow'
    exit 0
}
if ($mine.Count -gt 1) {
    Write-Host ('More than one process runs from bin\ (PIDs ' + (($mine | ForEach-Object Id) -join ', ') + '). Stop them manually with Ctrl+C in their windows.') -ForegroundColor Red
    exit 1
}
$target = $mine[0].Id
Write-Host "Sending Ctrl+C to PID $target ($($OO.Exe))..."
$code = Send-OOCtrlC -ProcessId $target
if ($code -ne 0) {
    Write-Host "Could not deliver Ctrl+C (helper exit code $code). Open the 'OpenObserve-DEPI-P5' window and press Ctrl+C." -ForegroundColor Red
    exit 1
}
if (Wait-OOExit -ProcessId $target -TimeoutSec $TimeoutSec) {
    $owner = Get-PortOwner $OO.Port
    if ($owner) { Write-Host ("Stopped, but port {0} is now used by PID {1} ({2})." -f $OO.Port, $owner.Id, $owner.Name) -ForegroundColor Yellow }
    else { Write-Host "Stopped gracefully. Port $($OO.Port) is free." }
    Write-Banner 'NEW INSTANCE: OFFLINE (stopped gracefully)' 'Green'
    exit 0
}
Write-Host "PID $target is still running after $TimeoutSec s (it may still be flushing). Not force-killing it." -ForegroundColor Yellow
Write-Host "Wait and run this script again, or press Ctrl+C in the 'OpenObserve-DEPI-P5' window."
exit 1
