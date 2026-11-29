#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only health and isolation check of the isolated DEPI P5 OpenObserve instance.

.DESCRIPTION
  Checks process, executable path, data directory in use, port 5080 owner, /healthz,
  the login page and the server build (/config, served without login). Confirms the
  original D:\OpenObserve-Lab\data is untouched by comparing file sizes and timestamps
  with runtime\source_manifest.json. Changes nothing. Writes runtime\verify-<time>.json.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'OpenObserve.Common.ps1')

$results = [ordered]@{}
function Check([string]$Name, [bool]$Ok, [string]$Detail) {
    $results[$Name] = [ordered]@{ ok = $Ok; detail = $Detail }
    $c = if ($Ok) { 'Green' } else { 'Red' }
    Write-Host ("{0,-34} {1,-4} {2}" -f $Name, $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Detail) -ForegroundColor $c
}

# 1-2  process and executable path
$all  = Get-OOProcesses
$mine = @($all | Where-Object { $_.Path -eq $OO.Exe })
$other = @($all | Where-Object { $_.Path -ne $OO.Exe })
Check 'process running'        ($mine.Count -eq 1) ("{0} process(es) from bin\" -f $mine.Count)
Check 'executable path'        ($mine.Count -eq 1) $(if ($mine.Count) { $mine[0].Path } else { 'not running' })
Check 'no other OpenObserve'   ($other.Count -eq 0) $(if ($other.Count) { ($other | ForEach-Object { "PID $($_.Id) $($_.Path)" }) -join '; ' } else { 'none' })
$myPid = if ($mine.Count) { $mine[0].Id } else { -1 }

# 3  port owner
$owner = Get-PortOwner $OO.Port
Check 'port 5080 owned by it'  ($null -ne $owner -and $owner.Id -eq $myPid) $(if ($owner) { "PID $($owner.Id) $($owner.Name) on $($owner.Address)" } else { 'nothing listening' })

# 4  health
$health = $null
try { $health = Invoke-WebRequest -Uri "http://127.0.0.1:$($OO.Port)/healthz" -UseBasicParsing -TimeoutSec 5 } catch { }
Check 'HTTP /healthz'          ($null -ne $health -and $health.StatusCode -eq 200) $(if ($health) { "$($health.StatusCode) $($health.Content)" } else { 'no response' })

# 5  login page (web UI)
$web = $null
try { $web = Invoke-WebRequest -Uri "http://127.0.0.1:$($OO.Port)/web/" -UseBasicParsing -TimeoutSec 5 } catch { }
Check 'login page /web/'       ($null -ne $web -and $web.StatusCode -eq 200) $(if ($web) { "$($web.StatusCode), $($web.RawContentLength) bytes" } else { 'no response' })

# 6  server build (public endpoint used by the login page; no credentials involved)
#    Uses the semantic version if /config reports one. Builds that report no version are
#    identified by a non-empty build_type plus a 40-hex-character commit_hash.
$version = $null; $build = 'unknown'; $buildOk = $false
try {
    $cfg = Invoke-RestMethod -Uri "http://127.0.0.1:$($OO.Port)/config" -TimeoutSec 5
    $props = @($cfg.PSObject.Properties.Name)
    $bt = if ($props -contains 'build_type') { [string]$cfg.build_type } else { '' }
    $ch = if ($props -contains 'commit_hash') { [string]$cfg.commit_hash } else { '' }
    if ($props -contains 'version' -and -not [string]::IsNullOrWhiteSpace([string]$cfg.version)) {
        $version = [string]$cfg.version
        $build = $version
        if ($props -contains 'build_type') { $build += " ($bt)" }
        $buildOk = $true
    } elseif (-not [string]::IsNullOrWhiteSpace($bt) -and $ch -match '^[0-9a-fA-F]{40}$') {
        $build = "$bt (commit $($ch.Substring(0, 12)))"
        $buildOk = $true
    } else {
        $build = "no version; build_type '$bt', commit_hash '$ch' (need non-empty build_type and 40 hex chars)"
    }
} catch { $build = 'no response' }
Check 'server build (/config)' $buildOk $build

# 7  data directory actually in use: SQLite keeps its WAL open while the server runs
$newWal = Join-Path $OO.Data 'db\metadata.sqlite-wal'
$inUse = $false
if (Test-Path -LiteralPath $newWal) {
    try { $fh = [IO.File]::Open($newWal, 'Open', 'Read', 'None'); $fh.Dispose() } catch [IO.IOException] { $inUse = $true }
}
Check 'new data\db in use'      $inUse $(if ($inUse) { "$newWal is held open" } else { "$newWal is not held open" })

# 8  original data untouched (metadata compare against the pre-copy manifest)
$manFile = Join-Path $OO.Runtime 'source_manifest.json'
if (Test-Path -LiteralPath $manFile) {
    $man = Get-Content -LiteralPath $manFile -Raw | ConvertFrom-Json
    $changed = @()
    foreach ($f in $man.files) {
        $p = Join-Path $OO.OrigData $f.path
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        # PowerShell 7 parses ISO strings into DateTime; 5.1 keeps strings. Compare ticks.
        $exp = if ($f.last_write_utc -is [datetime]) { $f.last_write_utc.ToUniversalTime() } else { [datetime]::Parse([string]$f.last_write_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() }
        if (-not $i -or $i.Length -ne [int64]$f.bytes -or $i.LastWriteTimeUtc.Ticks -ne $exp.Ticks) { $changed += $f.path }
    }
    $now = @(Get-ChildItem -LiteralPath $OO.OrigData -Recurse -Force -File).Count
    Check 'original data untouched' ($changed.Count -eq 0 -and $now -eq [int]$man.file_count) ("{0} files compared, {1} changed, count now {2}" -f $man.files.Count, $changed.Count, $now)
    $origExeHash = (Get-FileHash -LiteralPath $OO.OrigExe -Algorithm SHA256).Hash
    Check 'original executable hash' ($origExeHash -eq $OO.ExeSha256) $origExeHash
} else {
    Check 'original data untouched' $false 'runtime\source_manifest.json missing'
}

$failed = @($results.Values | Where-Object { -not $_.ok }).Count
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
[ordered]@{ checked_utc = (Get-Date).ToUniversalTime().ToString('o'); pid = $myPid; version = $version; build = $build; failed = $failed; checks = $results } |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OO.Runtime "verify-$stamp.json") -Encoding UTF8

if ($failed -eq 0) { Write-Banner 'NEW INSTANCE: ONLINE - all checks passed' 'Green'; exit 0 }
Write-Banner ("NEW INSTANCE: {0} check(s) failed" -f $failed) 'Red'
exit 1
