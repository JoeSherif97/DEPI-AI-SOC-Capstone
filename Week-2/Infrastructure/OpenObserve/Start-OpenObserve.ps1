#Requires -Version 5.1
<#
.SYNOPSIS
  Start the isolated DEPI P5 OpenObserve instance (Week-2\Infrastructure\OpenObserve).

.DESCRIPTION
  Runs bin\openobserve.exe on port 5080 with ZO_DATA_DIR pointing ONLY at this
  installation's data\ folder. The server runs in its own minimized console window
  titled "OpenObserve-DEPI-P5"; its output goes to logs\openobserve-<time>.log.

  Refuses to start when:
    - the migration has not been verified (runtime\migration_verification.json != PASS)
    - any OpenObserve process is running (the original or this one)
    - port 5080 is already in use
    - runtime\ contains a .env file (OpenObserve would load it and could override settings)
#>
[CmdletBinding()]
param([int]$TimeoutSec = 120)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'OpenObserve.Common.ps1')

function Stop-Here([string]$Why) {
    Write-Host "NOT STARTED: $Why" -ForegroundColor Red
    Write-Banner 'NEW INSTANCE: OFFLINE' 'Red'
    exit 1
}

$verFile = Join-Path $OO.Runtime 'migration_verification.json'
if (-not (Test-Path -LiteralPath $verFile)) { Stop-Here 'migration not verified yet - run Migrate-OpenObserve.ps1 first.' }
$ver = Get-Content -LiteralPath $verFile -Raw | ConvertFrom-Json
if ($ver.result -ne 'PASS') { Stop-Here "migration verification result is '$($ver.result)'." }
if (-not (Test-Path -LiteralPath $OO.Exe)) { Stop-Here "missing $($OO.Exe)" }
if ((Get-FileHash -LiteralPath $OO.Exe -Algorithm SHA256).Hash -ne $OO.ExeSha256) { Stop-Here 'bin\openobserve.exe hash does not match the original.' }
if (-not (Test-Path -LiteralPath (Join-Path $OO.Data 'db\metadata.sqlite'))) { Stop-Here 'data\db\metadata.sqlite not found.' }
if ((Get-Item -LiteralPath $OO.Data).Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Here 'data\ is a link/junction - it must be a real folder.' }
if (Test-Path -LiteralPath (Join-Path $OO.Runtime '.env')) { Stop-Here 'runtime\.env exists; remove it so it cannot override the data directory.' }

$procs = @(Get-OOProcesses)
if ($procs.Count -gt 0) {
    $mine = @($procs | Where-Object { $_.Path -eq $OO.Exe })
    if ($mine.Count -gt 0 -and (Test-OOHealth $OO.Port)) {
        Write-Host ("Already running from this installation (PID {0})." -f $mine[0].Id)
        Write-Banner 'NEW INSTANCE: ONLINE  http://localhost:5080' 'Green'
        exit 0
    }
    Stop-Here ('another OpenObserve process is running: ' + (($procs | ForEach-Object { "PID $($_.Id) $($_.Path)" }) -join '; ') + '. Two instances must never run at once.')
}
$owner = Get-PortOwner $OO.Port
if ($owner) { Stop-Here ("port {0} is in use by PID {1} ({2})." -f $OO.Port, $owner.Id, $owner.Name) }

# ---- environment for the child process only -----------------------------------------
$removed = Clear-InheritedDataPaths
if ($removed.Count -gt 0) { Write-Host ('Ignoring inherited path variables for this start: ' + ($removed -join ', ')) -ForegroundColor Yellow }
$env:ZO_DATA_DIR  = $OO.DataDirEnv
$env:ZO_HTTP_PORT = [string]$OO.Port
Write-Host "Executable : $($OO.Exe)"
Write-Host "ZO_DATA_DIR: $($env:ZO_DATA_DIR)"
Write-Host "Port       : $($OO.Port)"

$stamp   = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$logFile = Join-Path $OO.Logs "openobserve-$stamp.log"
$started = Get-Date
Start-OOConsole -Exe $OO.Exe -WorkingDirectory $OO.Runtime -LogFile $logFile -Title 'OpenObserve-DEPI-P5'
Write-Host "Starting... log: $logFile"

$deadline = $started.AddSeconds($TimeoutSec)
$pidFound = $null
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $mine = @(Get-OOProcesses | Where-Object { $_.Path -eq $OO.Exe })
    if ($mine.Count -eq 0) {
        if ((Get-Date) -gt $started.AddSeconds(15)) { break }   # exited early
        continue
    }
    $pidFound = $mine[0].Id
    if (Test-OOHealth $OO.Port) { break }
}

$online = ($pidFound -and (Get-Process -Id $pidFound -ErrorAction SilentlyContinue) -and (Test-OOHealth $OO.Port))
[ordered]@{
    started_utc = $started.ToUniversalTime().ToString('o'); pid = $pidFound; exe = $OO.Exe
    zo_data_dir = $OO.DataDirEnv; port = $OO.Port; log = $logFile; online = [bool]$online
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OO.Runtime 'instance.json') -Encoding UTF8

if ($online) {
    Write-Banner "NEW INSTANCE: ONLINE  http://localhost:$($OO.Port)  (PID $pidFound)" 'Green'
    & (Join-Path $PSScriptRoot 'Verify-OpenObserve.ps1')
    exit 0
}
Write-Host 'The server did not become healthy. Last log lines:' -ForegroundColor Red
if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail 25 }
Write-Banner 'NEW INSTANCE: OFFLINE' 'Red'
exit 1
