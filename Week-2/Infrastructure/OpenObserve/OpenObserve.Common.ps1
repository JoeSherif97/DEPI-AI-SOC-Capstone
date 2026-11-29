# Shared settings and helpers for the DEPI P5 isolated OpenObserve scripts.
# Dot-sourced by Start/Stop/Verify/Rollback. ASCII only (Windows PowerShell 5.1).

$OO = [ordered]@{
    Root        = $PSScriptRoot
    Exe         = Join-Path $PSScriptRoot 'bin\openobserve.exe'
    Data        = Join-Path $PSScriptRoot 'data'
    Logs        = Join-Path $PSScriptRoot 'logs'
    Runtime     = Join-Path $PSScriptRoot 'runtime'
    Port        = 5080
    # OpenObserve appends "/" + db, wal, stream, cache, mmdb, tmp to ZO_DATA_DIR.
    # Forward slashes and a trailing "/" keep the joined paths clean on Windows.
    DataDirEnv  = ((Join-Path $PSScriptRoot 'data') -replace '\\', '/') + '/'
    OrigRoot    = 'D:\OpenObserve-Lab'
    OrigExe     = 'D:\OpenObserve-Lab\openobserve.exe'
    OrigData    = 'D:\OpenObserve-Lab\data'
    OrigDataEnv = 'D:/OpenObserve-Lab/data/'
    ExeSha256   = '560FB6641AC08A2CF3DE885EF78280E7B9B71E812D142F80041EE0093E654500'
}

function Get-OOProcesses {
    # Every openobserve.exe on the machine, with its full executable path.
    return @(Get-CimInstance Win32_Process -Filter "Name='openobserve.exe'" | ForEach-Object {
        [pscustomobject]@{ Id = [int]$_.ProcessId; Path = $_.ExecutablePath; CommandLine = $_.CommandLine; ParentId = [int]$_.ParentProcessId }
    })
}

function Get-PortOwner([int]$Port) {
    $l = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if ($l.Count -eq 0) { return $null }
    $p = Get-Process -Id $l[0].OwningProcess -ErrorAction SilentlyContinue
    return [pscustomobject]@{ Id = [int]$l[0].OwningProcess; Name = $(if ($p) { $p.ProcessName } else { 'unknown' }); Address = $l[0].LocalAddress }
}

function Test-OOHealth([int]$Port, [int]$TimeoutSec = 3) {
    try {
        $r = Invoke-WebRequest -Uri ("http://127.0.0.1:{0}/healthz" -f $Port) -UseBasicParsing -TimeoutSec $TimeoutSec
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

function Clear-InheritedDataPaths {
    # A ZO_* *_DIR variable inherited from the user/machine environment could point the
    # new instance at the original data. Remove them from THIS process only (the
    # user's saved environment is not changed) and report the names.
    $removed = @()
    foreach ($k in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'ZO_*' -and ($_.Name -match 'DIR$|PATH$') } | ForEach-Object Name)) {
        Remove-Item -LiteralPath ("Env:{0}" -f $k)
        $removed += $k
    }
    return ,$removed
}

function Start-OOConsole([string]$Exe, [string]$WorkingDirectory, [string]$LogFile, [string]$Title) {
    # Runs the server in its own minimized console window so it can be stopped
    # gracefully with Ctrl+C (OpenObserve flushes its WAL on Ctrl+C).
    # stdout/stderr are appended to $LogFile.
    $inner = 'title {0} & "{1}" >> "{2}" 2>&1' -f $Title, $Exe, $LogFile
    $cmdLine = '/d /c "{0}"' -f $inner
    Start-Process -FilePath $env:ComSpec -ArgumentList $cmdLine -WorkingDirectory $WorkingDirectory -WindowStyle Minimized | Out-Null
}

function Send-OOCtrlC([int]$ProcessId) {
    # Graceful stop: deliver Ctrl+C to the console the server runs in, from a separate
    # hidden helper process (attaching to another console detaches the caller).
    $code = @"
`$sig = '[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p);
[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr h, bool add);
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
Add-Type -Namespace DepiOO -Name K -MemberDefinition `$sig
[void][DepiOO.K]::FreeConsole()
if (-not [DepiOO.K]::AttachConsole($ProcessId)) { exit 2 }
[void][DepiOO.K]::SetConsoleCtrlHandler([IntPtr]::Zero, `$true)
if (-not [DepiOO.K]::GenerateConsoleCtrlEvent(0, 0)) { exit 3 }
Start-Sleep -Milliseconds 500
exit 0
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) -WindowStyle Hidden -Wait -PassThru
    return $p.ExitCode
}

function Wait-OOExit([int]$ProcessId, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Write-Banner([string]$Text, [string]$Color) {
    $line = '=' * 60
    Write-Host $line -ForegroundColor $Color
    Write-Host ("  " + $Text) -ForegroundColor $Color
    Write-Host $line -ForegroundColor $Color
}

function Compare-RoundedGiB {
    <#
      Is an exact byte count consistent with a size that was recorded only as a
      ROUNDED GiB figure (PowerShell "1GB" = 1024^3 bytes)?

      The recorded text decides the precision: '1.127' has 3 decimals, so it stands
      for any size in [1.1265, 1.1275] GiB (half a unit of the last digit either
      way). No exact historical byte count is invented. Exact decimal arithmetic.
    #>
    param(
        [Parameter(Mandatory)][int64]$Bytes,
        [Parameter(Mandatory)][string]$RecordedGiB
    )
    $inv      = [Globalization.CultureInfo]::InvariantCulture
    $recorded = [decimal]::Parse($RecordedGiB, $inv)
    $decimals = 0
    if ($RecordedGiB.Contains('.')) { $decimals = $RecordedGiB.Split('.')[1].Length }
    $GiB      = [decimal]1073741824
    $half     = [decimal]0.5
    for ($i = 0; $i -lt $decimals; $i++) { $half = $half / 10 }
    $minBytes = [int64][math]::Ceiling(($recorded - $half) * $GiB)
    $maxBytes = [int64][math]::Floor(($recorded + $half) * $GiB)
    $gib      = [decimal]$Bytes / $GiB
    return [pscustomobject]@{
        Bytes       = $Bytes
        GiB         = $gib                              # binary: bytes / 1024^3
        GB          = [decimal]$Bytes / [decimal]1000000000   # decimal: bytes / 10^9
        RecordedGiB = $RecordedGiB
        Decimals    = $decimals
        MinBytes    = $minBytes
        MaxBytes    = $maxBytes
        Match       = ($Bytes -ge $minBytes -and $Bytes -le $maxBytes)
    }
}

function Format-Size([int64]$Bytes) {
    $inv = [Globalization.CultureInfo]::InvariantCulture
    return ('{0} bytes ({1} GiB = {2} GB)' -f $Bytes.ToString('N0', $inv),
            ([decimal]$Bytes / [decimal]1073741824).ToString('0.000', $inv),
            ([decimal]$Bytes / [decimal]1000000000).ToString('0.000', $inv))
}
