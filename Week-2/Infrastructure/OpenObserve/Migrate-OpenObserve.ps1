#Requires -Version 5.1
<#
.SYNOPSIS
  DEPI P5 - copy the original OpenObserve installation into Week-2 (Phases 1-3).

.DESCRIPTION
  Phase 1  Read-only inspection of D:\OpenObserve-Lab (version info, architecture,
           supported settings, environment, data inventory with SHA256).
  Phase 2  Copy openobserve.exe into bin\ and the COMPLETE data directory into data\
           (robocopy /E /COPY:DAT /DCOPY:DAT - never /MIR, /PURGE or /MOVE).
  Phase 3  Verify: file count, total size, SHA256 of every source and destination file,
           executable hash, no links/junctions, source unchanged during the copy.

  The original installation is only READ. Nothing in D:\OpenObserve-Lab is written,
  moved, renamed or deleted. The script stops (exit 1) at the first problem.
  No secrets are printed: environment values whose names look sensitive are masked.

.PARAMETER AcceptCurrentInventory
  The previous inspection counted 411 data files (~1.127 GB). If the current count
  differs, the script stops so the difference can be reviewed first. Re-run with this
  switch only after reviewing it.
#>
[CmdletBinding()]
param(
    [switch]$AcceptCurrentInventory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'OpenObserve.Common.ps1')   # Compare-RoundedGiB, Format-Size

# ---------------------------------------------------------------- paths
$Root        = $PSScriptRoot
$SourceRoot  = 'D:\OpenObserve-Lab'
$SourceExe   = Join-Path $SourceRoot 'openobserve.exe'
$SourceData  = Join-Path $SourceRoot 'data'
$ExpectedExe = '560FB6641AC08A2CF3DE885EF78280E7B9B71E812D142F80041EE0093E654500'
$PrevCount   = 411
# The previous inventory recorded the size only as a rounded figure computed with
# PowerShell's 1GB constant (1024^3 bytes), i.e. GiB - not decimal GB.
$PrevSizeGiB = '1.127'

$Bin     = Join-Path $Root 'bin'
$Data    = Join-Path $Root 'data'
$Logs    = Join-Path $Root 'logs'
$Runtime = Join-Path $Root 'runtime'
$Config  = Join-Path $Root 'config'
$DestExe = Join-Path $Bin 'openobserve.exe'

foreach ($d in @($Bin, $Logs, $Runtime, $Config)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null }
}
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Log   = Join-Path $Logs "migration-$Stamp.log"

function Say([string]$Message, [string]$Level = 'INFO') {
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 's'), $Level, $Message
    Write-Host $line
    Add-Content -LiteralPath $Log -Value $line -Encoding UTF8
}
function Fail([string]$Message) {
    Say $Message 'FAIL'
    Say 'MIGRATION STOPPED. Nothing in D:\OpenObserve-Lab was modified.' 'FAIL'
    exit 1
}
function Save-Json($Object, [string]$Path) {
    $Object | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
}
function Get-Rel([string]$Base, [string]$Full) {
    return $Full.Substring($Base.TrimEnd('\').Length + 1)
}
function Get-Inventory([string]$Base) {
    $items = @()
    foreach ($f in (Get-ChildItem -LiteralPath $Base -Recurse -Force -File)) {
        $items += [pscustomobject]@{
            path             = Get-Rel $Base $f.FullName
            bytes            = [int64]$f.Length
            last_write_utc   = $f.LastWriteTimeUtc.ToString('o')
            sha256           = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        }
    }
    return ,$items
}
$SensitiveName = 'PASS|TOKEN|SECRET|KEY|EMAIL|USER|AUTH|CRED|COOKIE'

Say "DEPI P5 OpenObserve isolated migration - log: $Log"
Say "Destination: $Root"

# ================================================================= PHASE 1
Say '=== PHASE 1 - SOURCE INSPECTION (read-only) ==='

$running = @(Get-Process -Name 'openobserve' -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    Fail ("OpenObserve is running (PID {0}). Stop it the way you normally do (Ctrl+C in its window), then re-run. It was not touched." -f (($running | ForEach-Object Id) -join ', '))
}
Say 'OpenObserve processes: 0'

$listen = @(Get-NetTCPConnection -LocalPort 5080 -State Listen -ErrorAction SilentlyContinue)
if ($listen.Count -gt 0) {
    $owner = Get-Process -Id $listen[0].OwningProcess -ErrorAction SilentlyContinue
    Fail ("Port 5080 is in use by PID {0} ({1}). Not continuing." -f $listen[0].OwningProcess, $(if ($owner) { $owner.ProcessName } else { 'unknown' }))
}
Say 'Port 5080 listeners: 0'

if (-not (Test-Path -LiteralPath $SourceExe -PathType Leaf)) { Fail "Missing $SourceExe" }
if (-not (Test-Path -LiteralPath $SourceData -PathType Container)) { Fail "Missing $SourceData" }

# --- executable: hash, version resource, architecture --------------------------
$exeItem = Get-Item -LiteralPath $SourceExe
$exeHash = (Get-FileHash -LiteralPath $SourceExe -Algorithm SHA256).Hash
Say "Source executable SHA256: $exeHash"
if ($exeHash -ne $ExpectedExe) { Fail "Source executable hash differs from the previous inspection ($ExpectedExe). Investigate before continuing." }

$fs = [System.IO.File]::Open($SourceExe, 'Open', 'Read', 'ReadWrite')
try {
    $buf = New-Object byte[] 4096
    [void]$fs.Read($buf, 0, 4096)
} finally { $fs.Dispose() }
$peOffset = [BitConverter]::ToInt32($buf, 0x3C)
$machine  = [BitConverter]::ToUInt16($buf, $peOffset + 4)
$arch = switch ($machine) { 0x8664 { 'x64 (AMD64)' } 0xAA64 { 'ARM64' } 0x014C { 'x86' } default { ('unknown 0x{0:X4}' -f $machine) } }
Say "Executable architecture: $arch"
$vi = $exeItem.VersionInfo
Say ("Executable version resource: FileVersion='{0}' ProductVersion='{1}' (often empty for Rust builds; the running server's /config endpoint is the authoritative version)" -f $vi.FileVersion, $vi.ProductVersion)

# --- configuration names the binary actually contains ---------------------------
$candidates = @('ZO_DATA_DIR', 'ZO_HTTP_PORT', 'ZO_HTTP_ADDR', 'ZO_ROOT_USER_EMAIL', 'ZO_DATA_DB_DIR',
                'ZO_DATA_WAL_DIR', 'ZO_DATA_STREAM_DIR', 'ZO_DATA_CACHE_DIR', 'ZO_MMDB_DATA_DIR',
                'ZO_LOG_FILE_DIR', 'ZO_LOCAL_MODE')
$supported = [ordered]@{}
foreach ($name in $candidates) {
    & findstr.exe /m /c:$name $SourceExe *> $null
    $supported[$name] = ($LASTEXITCODE -eq 0)
}
Say ('Setting names present in the binary: ' + (($supported.GetEnumerator() | Where-Object Value | ForEach-Object Key) -join ', '))
if (-not $supported['ZO_DATA_DIR'] -or -not $supported['ZO_HTTP_PORT']) { Fail 'ZO_DATA_DIR / ZO_HTTP_PORT not found in the binary - the startup configuration cannot be confirmed.' }

# --- environment (names; values masked when sensitive) ---------------------------
$envReport = [ordered]@{}
foreach ($scope in @('Process', 'User', 'Machine')) {
    $vars = [Environment]::GetEnvironmentVariables($scope)
    $list = @()
    foreach ($k in ($vars.Keys | Where-Object { $_ -like 'ZO_*' } | Sort-Object)) {
        $v = if ($k -match $SensitiveName) { '***masked***' } else { [string]$vars[$k] }
        $list += [pscustomobject]@{ name = $k; value = $v }
    }
    $envReport[$scope] = $list
    Say ("ZO_* variables in {0} scope: {1}" -f $scope, $(if ($list.Count) { ($list | ForEach-Object { "$($_.name)=$($_.value)" }) -join '; ' } else { 'none' }))
}

# --- top level of the original folder (names only, no contents read) -------------
$top = @(Get-ChildItem -LiteralPath $SourceRoot -Force | ForEach-Object {
    [pscustomobject]@{ name = $_.Name; type = $(if ($_.PSIsContainer) { 'dir' } else { 'file' }); bytes = $(if ($_.PSIsContainer) { $null } else { $_.Length }); last_write_utc = $_.LastWriteTimeUtc.ToString('o') }
})
$cfgFiles = @(Get-ChildItem -LiteralPath $SourceRoot -Force -File | Where-Object { $_.Name -match '(^\.env|\.env$|\.toml$|\.ya?ml$|\.bat$|\.cmd$|\.ps1$|\.ini$|\.conf$)' } | ForEach-Object Name)
Say ('Top level: ' + (($top | ForEach-Object name) -join ', '))
Say ('Startup/config files at top level: ' + $(if ($cfgFiles.Count) { $cfgFiles -join ', ' } else { 'none (no .env, no start script)' }))

# --- links / junctions inside data ------------------------------------------------
$reparse = @(Get-ChildItem -LiteralPath $SourceData -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })
if ($reparse.Count -gt 0) { Fail ('Source data contains links/junctions: ' + (($reparse | ForEach-Object FullName) -join ', ')) }

# --- data inventory with SHA256 -----------------------------------------------------
Say 'Hashing every source data file (SHA256)...'
$srcInv   = Get-Inventory $SourceData
$srcCount = $srcInv.Count
$srcBytes = [int64](($srcInv | Measure-Object -Property bytes -Sum).Sum)
Say ("Source data: {0} files, {1}" -f $srcCount, (Format-Size $srcBytes))
$structure = @(Get-ChildItem -LiteralPath $SourceData -Directory -Force | ForEach-Object Name)
Say ('Data directory structure: ' + ($structure -join ', '))

$manifest = [ordered]@{
    generated_utc   = (Get-Date).ToUniversalTime().ToString('o')
    source_root     = $SourceRoot
    source_data     = $SourceData
    executable      = [ordered]@{ path = $SourceExe; bytes = $exeItem.Length; last_write_utc = $exeItem.LastWriteTimeUtc.ToString('o'); sha256 = $exeHash; architecture = $arch; file_version = $vi.FileVersion; product_version = $vi.ProductVersion }
    file_count      = $srcCount
    total_bytes     = $srcBytes
    files           = $srcInv
}
Save-Json $manifest (Join-Path $Runtime 'source_manifest.json')

$free = (Get-PSDrive -Name ($Root.Substring(0, 1))).Free
$inspection = [ordered]@{
    generated_utc        = (Get-Date).ToUniversalTime().ToString('o')
    openobserve_running  = $false
    port_5080_listeners  = 0
    executable           = $manifest.executable
    setting_names_in_binary = $supported
    zo_environment       = $envReport
    source_top_level     = $top
    startup_config_files = $cfgFiles
    data_structure       = $structure
    data_file_count      = $srcCount
    data_total_bytes     = $srcBytes
    previous_inspection  = [ordered]@{ file_count = $PrevCount; total_size_gib_rounded = $PrevSizeGiB; unit = 'GiB (1024^3 bytes, PowerShell 1GB)' }
    free_bytes_on_target = $free
}
Save-Json $inspection (Join-Path $Runtime 'phase1_inspection.json')

if ($srcCount -ne $PrevCount -and -not $AcceptCurrentInventory) {
    Fail ("Source has {0} files; the previous inspection counted {1}. Review runtime\phase1_inspection.json, then re-run with -AcceptCurrentInventory if the difference is expected." -f $srcCount, $PrevCount)
}
# Size check in consistent units: exact bytes against the byte range that the
# previously recorded rounded GiB value stands for.
$sizeCheck = Compare-RoundedGiB -Bytes $srcBytes -RecordedGiB $PrevSizeGiB
$inspection['size_check'] = [ordered]@{
    current_bytes = $srcBytes; recorded_gib = $PrevSizeGiB
    accepted_min_bytes = $sizeCheck.MinBytes; accepted_max_bytes = $sizeCheck.MaxBytes; match = $sizeCheck.Match
}
Save-Json $inspection (Join-Path $Runtime 'phase1_inspection.json')
Say ("Size check: {0} vs previous {1} GiB (rounded; covers {2:N0}-{3:N0} bytes): {4}" -f (Format-Size $srcBytes), $PrevSizeGiB, $sizeCheck.MinBytes, $sizeCheck.MaxBytes, $(if ($sizeCheck.Match) { 'CONSISTENT' } else { 'DIFFERENT' }))
if (-not $sizeCheck.Match -and -not $AcceptCurrentInventory) {
    Fail ("Source size {0} is outside the range of the previous {1} GiB ({2:N0}-{3:N0} bytes). Review before continuing." -f (Format-Size $srcBytes), $PrevSizeGiB, $sizeCheck.MinBytes, $sizeCheck.MaxBytes)
}
$needed = $srcBytes + $exeItem.Length
if ($free -lt ($needed * 1.2)) { Fail ("Not enough free space: need about {0}, have {1}." -f (Format-Size ([int64]($needed * 1.2))), (Format-Size $free)) }
Say ("Free space on target drive: {0}; needed ~{1}" -f (Format-Size $free), (Format-Size $needed))
Say 'PHASE 1 PASS'

# ================================================================= PHASE 2
Say '=== PHASE 2 - INDEPENDENT COPY ==='

if (Test-Path -LiteralPath $DestExe) {
    $h = (Get-FileHash -LiteralPath $DestExe -Algorithm SHA256).Hash
    if ($h -ne $ExpectedExe) { Fail "bin\openobserve.exe already exists with a different hash; not overwriting it." }
    Say 'bin\openobserve.exe already present with the expected hash - not copied again.'
} else {
    Copy-Item -LiteralPath $SourceExe -Destination $DestExe
    Say 'Copied openobserve.exe -> bin\'
}

if (Test-Path -LiteralPath $Data) {
    if (@(Get-ChildItem -LiteralPath $Data -Force).Count -gt 0) { Fail 'Destination data\ is not empty; refusing to copy over it.' }
} else {
    New-Item -ItemType Directory -Path $Data | Out-Null
}
$roboLog = Join-Path $Logs "robocopy-$Stamp.log"
Say 'robocopy /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ (no /MIR, /PURGE or /MOVE)...'
& robocopy.exe $SourceData $Data /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ /NP /NJH /NJS /NDL /NFL "/LOG:$roboLog" | Out-Null
$rc = $LASTEXITCODE
Say "robocopy exit code: $rc (0-7 = success)"
if ($rc -ge 8) { Fail "robocopy reported failures (code $rc). See $roboLog" }
Say 'PHASE 2 COPY DONE'

# ================================================================= PHASE 3
Say '=== PHASE 3 - INTEGRITY VERIFICATION ==='

Say 'Re-hashing the source (must be unchanged during the copy)...'
$srcAfter = Get-Inventory $SourceData
$srcBefore = @{}; foreach ($f in $srcInv) { $srcBefore[$f.path] = $f }
$srcChanged = @()
foreach ($f in $srcAfter) {
    if (-not $srcBefore.ContainsKey($f.path) -or $srcBefore[$f.path].sha256 -ne $f.sha256 -or $srcBefore[$f.path].bytes -ne $f.bytes) { $srcChanged += $f.path }
}
if ($srcAfter.Count -ne $srcInv.Count) { $srcChanged += '(file count changed)' }

Say 'Hashing every destination file...'
$dstInv = Get-Inventory $Data
$dst = @{}; foreach ($f in $dstInv) { $dst[$f.path] = $f }
$rows = @(); $missing = @(); $mismatch = @(); $tsKept = 0
foreach ($f in $srcInv) {
    $d = $null
    if ($dst.ContainsKey($f.path)) { $d = $dst[$f.path] }
    if ($null -eq $d) { $missing += $f.path; $rows += [pscustomobject]@{ path = $f.path; source_sha256 = $f.sha256; dest_sha256 = $null; match = $false }; continue }
    $ok = ($d.sha256 -eq $f.sha256 -and $d.bytes -eq $f.bytes)
    if (-not $ok) { $mismatch += $f.path }
    if ($d.last_write_utc -eq $f.last_write_utc) { $tsKept++ }
    $rows += [pscustomobject]@{ path = $f.path; bytes = $f.bytes; source_sha256 = $f.sha256; dest_sha256 = $d.sha256; match = $ok }
}
$extra = @($dstInv | Where-Object { -not $srcBefore.ContainsKey($_.path) } | ForEach-Object path)
$dstBytes = [int64](($dstInv | Measure-Object -Property bytes -Sum).Sum)

$links = @(Get-ChildItem -LiteralPath $Root -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })
$hardlinked = @(); $hardlinkCheck = 'checked'
foreach ($f in (Get-ChildItem -LiteralPath $Data -Recurse -Force -File)) {
    $out = @(& fsutil.exe hardlink list $f.FullName 2>$null)
    if ($LASTEXITCODE -ne 0) { $hardlinkCheck = 'fsutil unavailable - not checked (robocopy wrote new files into an empty folder)'; break }
    if ($out.Count -gt 1) { $hardlinked += (Get-Rel $Data $f.FullName) }
}
Say "Hard-link check: $hardlinkCheck; files with more than one link: $($hardlinked.Count)"
$dstExeHash = (Get-FileHash -LiteralPath $DestExe -Algorithm SHA256).Hash

$checks = [ordered]@{
    source_unchanged_during_copy = ($srcChanged.Count -eq 0)
    file_count_equal             = ($dstInv.Count -eq $srcInv.Count)
    total_bytes_equal            = ($dstBytes -eq $srcBytes)
    every_hash_equal             = ($missing.Count -eq 0 -and $mismatch.Count -eq 0)
    no_extra_files               = ($extra.Count -eq 0)
    no_links_or_junctions        = ($links.Count -eq 0 -and $hardlinked.Count -eq 0)
    executable_hash_equal        = ($dstExeHash -eq $ExpectedExe)
}
$result = if (@($checks.Values | Where-Object { -not $_ }).Count -eq 0) { 'PASS' } else { 'FAIL' }

$verification = [ordered]@{
    generated_utc        = (Get-Date).ToUniversalTime().ToString('o')
    result               = $result
    checks               = $checks
    source               = [ordered]@{ path = $SourceData; file_count = $srcInv.Count; total_bytes = $srcBytes }
    destination          = [ordered]@{ path = $Data; file_count = $dstInv.Count; total_bytes = $dstBytes }
    executable           = [ordered]@{ expected_sha256 = $ExpectedExe; source_sha256 = $exeHash; dest_sha256 = $dstExeHash; dest_path = $DestExe }
    timestamps_preserved = ('{0}/{1}' -f $tsKept, $srcInv.Count)
    missing              = $missing
    mismatched           = $mismatch
    extra                = $extra
    source_changed       = $srcChanged
    hardlinked_files     = $hardlinked
    hardlink_check       = $hardlinkCheck
    files                = $rows
}
Save-Json $verification (Join-Path $Runtime 'migration_verification.json')

foreach ($k in $checks.Keys) { Say ("{0,-30} {1}" -f $k, $(if ($checks[$k]) { 'PASS' } else { 'FAIL' })) }
Say ("Files: source {0} / destination {1}; bytes: {2:N0} / {3:N0}; timestamps kept: {4}" -f $srcInv.Count, $dstInv.Count, $srcBytes, $dstBytes, $verification.timestamps_preserved)
if ($result -ne 'PASS') { Fail 'Integrity verification FAILED - do not start the new instance. See runtime\migration_verification.json.' }
Say 'PHASE 3 PASS - copy verified file by file. The new instance may be started with Start-OpenObserve.ps1.'
exit 0
