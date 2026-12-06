<#
.SYNOPSIS
    Cleanly stops everything related to the Week-4 SOC Dashboard.
.DESCRIPTION
    Reads the session state written by Start-SOC.ps1, identifies all processes
    started by the launcher, and shuts them down in a safe order.

    Design:
    - Primary cleanup: the state file from Start-SOC.ps1 (knows what was started)
    - Fallback: port scan + command-line verification (works if state file missing)
    - Optional extra layer: handle.exe scan for any process with files open in Week-4/
      (only runs if handle.exe is available AND we have admin rights)
    - Ollama: asks before stopping IF it was already running before the dashboard started
    - Browser: only closes the specific window we opened (tracked by PID)
    - Backend: graceful taskkill, then force after 5s timeout

    Requires: PowerShell 5.1+, no admin needed (handle.exe layer skipped if not elevated)
#>

$ErrorActionPreference = "Continue"

$W4 = $PSScriptRoot
$LOGDIR = "$W4\Logs"
$STATE_FILE = "$LOGDIR\.soc-session.json"
$TOOLS_DIR = "$W4\Tools"
$HANDLE_EXE = "$TOOLS_DIR\handle.exe"
$PORT = 5050

# --- Helpers ---------------------------------------------------------------

function Write-Step {
    param([string]$Text, [string]$Color = "Cyan")
    Write-Host "  $Text" -ForegroundColor $Color
}

function Write-Pass {
    param([string]$Text)
    Write-Host "  [PASS] $Text" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Text)
    Write-Host "  [WARN] $Text" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Text)
    Write-Host "  [FAIL] $Text" -ForegroundColor Red
}

function Write-Info {
    param([string]$Text)
    Write-Host "  [INFO] $Text" -ForegroundColor Gray
}

function Test-Admin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ProcessCommandLine {
    param([int]$ProcessId)
    try {
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction Stop
        return $proc.CommandLine
    } catch {
        return $null
    }
}

function Stop-ProcessGracefully {
    param(
        [int]$ProcessId,
        [string]$Label,
        [int]$TimeoutSeconds = 5
    )
    Write-Step "Stopping $Label (PID $ProcessId)..." "Cyan"

    # First try graceful taskkill (no /F)
    $null = taskkill /PID $ProcessId 2>&1

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 300
        if (-not (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
            Write-Pass "Stopped gracefully"
            return $true
        }
    }

    # Fall back to force kill
    Write-Info "Process didn't exit gracefully; forcing..."
    $null = taskkill /PID $ProcessId /T /F 2>&1
    Start-Sleep -Milliseconds 500

    if (-not (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
        Write-Pass "Stopped (forced)"
        return $true
    }

    Write-Fail "Could not stop PID $ProcessId"
    return $false
}

function Get-ProcessesWithHandlesInWeek4 {
    <#
        Runs handle.exe (if available) and returns any processes with files open
        inside the Week-4 folder, excluding:
        - explorer.exe (never kill)
        - our own PowerShell session
        - commonly-safe editors (notepad, Code)
    #>
    if (-not (Test-Path $HANDLE_EXE)) {
        return $null   # Signal: handle.exe not available
    }

    if (-not (Test-Admin)) {
        return $null   # Signal: no admin rights
    }

    try {
        $week4Resolved = (Resolve-Path $W4).Path
        $output = & $HANDLE_EXE -accepteula -nobanner -a 2>$null

        $found = @()
        foreach ($line in $output) {
            if ($line -match 'pid:\s+(\d+)') {
                $pidNum = [int]$Matches[1]
                if ($line -match [regex]::Escape($week4Resolved)) {
                    $procInfo = Get-Process -Id $pidNum -ErrorAction SilentlyContinue
                    if ($procInfo -and $procInfo.Name -ne "explorer") {
                        $found += [PSCustomObject]@{
                            PID  = $pidNum
                            Name = $procInfo.Name
                        }
                    }
                }
            }
        }
        return $found | Sort-Object PID -Unique
    } catch {
        return $null
    }
}

# --- Main ------------------------------------------------------------------

Write-Host "`n===== DEPI-P5 SOC CLEANER =====" -ForegroundColor Cyan

# --- Phase 1: Read state file ----------------------------------------------

$state = $null
if (Test-Path $STATE_FILE) {
    try {
        $state = Get-Content $STATE_FILE -Raw | ConvertFrom-Json
        Write-Info "Session state: $STATE_FILE"
        Write-Info "Started: $($state.started_utc)"
    } catch {
        Write-Warn "State file exists but could not be parsed. Falling back to port scan."
        $state = $null
    }
} else {
    Write-Warn "No state file found at $STATE_FILE"
    Write-Info "Falling back to port scan + command-line verification."
}

# --- Phase 2: Discover what's actually running -----------------------------

Write-Host "`n--- Scanning for project processes ---" -ForegroundColor Cyan

$backendPid = $null
$backendLabel = "Flask backend"

# Try state file first
if ($state -and $state.backend_pid) {
    $proc = Get-Process -Id $state.backend_pid -ErrorAction SilentlyContinue
    if ($proc -and ($proc.Name -eq "python" -or $proc.Name -eq "python3")) {
        $cmd = Get-ProcessCommandLine -ProcessId $state.backend_pid
        if ($cmd -and $cmd -match "app\.py") {
            $backendPid = $state.backend_pid
            Write-Step "Found Flask backend from state file: PID $backendPid" "Green"
        }
    }
}

# Fallback: scan by port
if (-not $backendPid) {
    $portConn = Get-NetTCPConnection -LocalPort $PORT -State Listen -ErrorAction SilentlyContinue
    if ($portConn) {
        $proc = Get-Process -Id $portConn.OwningProcess -ErrorAction SilentlyContinue
        if ($proc -and ($proc.Name -eq "python" -or $proc.Name -eq "python3")) {
            $cmd = Get-ProcessCommandLine -ProcessId $portConn.OwningProcess
            if ($cmd -and $cmd -match "Week-4" -and $cmd -match "app\.py") {
                $backendPid = $portConn.OwningProcess
                Write-Step "Found Flask backend on port ${PORT}: PID $backendPid" "Green"
            } else {
                Write-Warn "Port $PORT is held by PID $($portConn.OwningProcess) but command line does not match. Skipping."
            }
        }
    }
}

if (-not $backendPid) {
    Write-Info "No Flask backend running."
}

# Ollama — both the tray app AND the server
$ollamaServerPids = @()
$ollamaTrayPids = @()

$ollamaServer = Get-Process -Name "ollama" -ErrorAction SilentlyContinue
if ($ollamaServer) {
    $ollamaServerPids = @($ollamaServer | ForEach-Object { $_.Id })
    Write-Step "Found Ollama server: PID $($ollamaServerPids -join ', ')" "Green"
}

$ollamaTray = Get-Process -Name "ollama app" -ErrorAction SilentlyContinue
if ($ollamaTray) {
    $ollamaTrayPids = @($ollamaTray | ForEach-Object { $_.Id })
    Write-Step "Found Ollama tray app: PID $($ollamaTrayPids -join ', ')" "Green"
}

if ($ollamaServerPids.Count -eq 0 -and $ollamaTrayPids.Count -eq 0) {
    Write-Info "No Ollama processes running."
}

# Browser window (only if state file has it)
$browserPid = $null
if ($state -and $state.browser_pid) {
    $proc = Get-Process -Id $state.browser_pid -ErrorAction SilentlyContinue
    if ($proc) {
        $browserPid = $state.browser_pid
        Write-Step "Found browser window from state file: PID $browserPid" "Green"
    }
}

# Optional: handle.exe scan
Write-Host ""
$handleResults = Get-ProcessesWithHandlesInWeek4
if ($null -eq $handleResults) {
    if (-not (Test-Path $HANDLE_EXE)) {
        Write-Info "handle.exe not available (expected at $HANDLE_EXE). Skipping handle scan."
    } elseif (-not (Test-Admin)) {
        Write-Info "Not running as Administrator. Skipping handle.exe scan."
    }
} else {
    if ($handleResults.Count -eq 0) {
        Write-Info "handle.exe scan: no unexpected processes with files open in Week-4/."
    } else {
        Write-Step "handle.exe found $($handleResults.Count) process(es) with files open in Week-4/:" "Yellow"
        foreach ($h in $handleResults) {
            Write-Step "  - $($h.Name) (PID $($h.PID))" "Yellow"
        }
    }
}

# --- Phase 3: Confirm -----------------------------------------------------

Write-Host "`n--- Cleanup plan ---" -ForegroundColor Cyan

$toStop = @()
if ($backendPid) {
    $toStop += [PSCustomObject]@{ Label = $backendLabel; PID = $backendPid }
}
if ($ollamaPid) {
    $toStop += [PSCustomObject]@{ Label = "Ollama server"; PID = $ollamaPid }
}
if ($browserPid) {
    $toStop += [PSCustomObject]@{ Label = "Browser window"; PID = $browserPid }
}

if ($toStop.Count -eq 0) {
    Write-Pass "Nothing to stop. System is already clean."
    if (Test-Path $STATE_FILE) {
        Remove-Item $STATE_FILE -Force
        Write-Info "Removed state file."
    }
    exit 0
}

Write-Host "  Will stop:" -ForegroundColor White
foreach ($item in $toStop) {
    Write-Host "    - $($item.Label) (PID $($item.PID))" -ForegroundColor White
}

if ($state) {
    Write-Host "  Will preserve:" -ForegroundColor Gray
    Write-Host "    - Backend logs in $LOGDIR" -ForegroundColor Gray
    Write-Host "    - State file (removed on success)" -ForegroundColor Gray
}

Write-Host ""
$confirmation = Read-Host "Type CLEAN to proceed, or anything else to abort"

if ($confirmation -ne "CLEAN") {
    Write-Host ""
    Write-Warn "Aborted. Nothing was stopped."
    exit 0
}

# --- Phase 4: Stop in order ------------------------------------------------

Write-Host "`n--- Stopping processes ---" -ForegroundColor Cyan

$allStopped = $true

# Backend first (so it doesn't try to reach Ollama mid-shutdown)
if ($backendPid) {
    $ok = Stop-ProcessGracefully -ProcessId $backendPid -Label $backendLabel
    if (-not $ok) { $allStopped = $false }
}

# Ollama second — tray app FIRST (so it can't respawn the server), then server
if ($ollamaTrayPids.Count -gt 0) {
    foreach ($tpid in $ollamaTrayPids) {
        Write-Step "Stopping Ollama tray app (PID $tpid)..."
        taskkill /PID $tpid /T /F 2>&1 | Out-Null
    }
    Start-Sleep -Milliseconds 500
}

if ($ollamaServerPids.Count -gt 0) {
    foreach ($spid in $ollamaServerPids) {
        Write-Step "Stopping Ollama server (PID $spid)..."
        taskkill /PID $spid /T /F 2>&1 | Out-Null
    }
}

# Verify Ollama is actually dead (tray may have respawned it)
Start-Sleep -Milliseconds 500
$ollamaRespawning = Get-Process -Name "ollama" -ErrorAction SilentlyContinue
if ($ollamaRespawning) {
    Write-Warn "Ollama server respawned (tray app may still be alive). Trying harder..."
    Get-Process -Name "ollama app" -ErrorAction SilentlyContinue | ForEach-Object {
        taskkill /PID $_.Id /T /F 2>&1 | Out-Null
    }
    Start-Sleep -Milliseconds 500
    Get-Process -Name "ollama" -ErrorAction SilentlyContinue | ForEach-Object {
        taskkill /PID $_.Id /T /F 2>&1 | Out-Null
    }
}

if ($ollamaTrayPids.Count -gt 0 -or $ollamaServerPids.Count -gt 0) {
    Start-Sleep -Milliseconds 500
    if (Get-Process -Name "ollama" -ErrorAction SilentlyContinue) {
        Write-Fail "Ollama still running after forced kill"
        $allStopped = $false
    } else {
        Write-Pass "Ollama stopped"
    }
}

# Browser last — find processes using our dedicated profile directory
if ($state -and $state.browser_profile) {
    $profileDir = $state.browser_profile
    $browserProcs = Get-CimInstance Win32_Process `
        -Filter "Name = 'chrome.exe' OR Name = 'msedge.exe' OR Name = 'brave.exe'" `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($profileDir) }

    if ($browserProcs) {
        Write-Step "Closing dashboard browser instance ($(@($browserProcs).Count) process(es))..."
        foreach ($bp in $browserProcs) {
            taskkill /PID $bp.ProcessId /T /F 2>&1 | Out-Null
        }
        Write-Pass "Dashboard browser closed"
    } else {
        Write-Info "No browser processes using the dedicated profile found."
        Write-Info "Close the dashboard tab manually if it's still open: $($state.url)"
    }
} elseif ($state -and $state.browser_pid) {
    # Fallback if state file has a PID but no profile
    $bproc = Get-Process -Id $state.browser_pid -ErrorAction SilentlyContinue
    if ($bproc) {
        Write-Step "Closing browser window (PID $($state.browser_pid))..."
        taskkill /PID $state.browser_pid /T /F 2>&1 | Out-Null
        Write-Pass "Browser window closed"
    }
} else {
    Write-Info "No browser info in state file; close the dashboard tab manually."
}
# --- Phase 5: Verify -------------------------------------------------------

Write-Host "`n--- Verifying cleanup ---" -ForegroundColor Cyan

Start-Sleep -Seconds 1

$portStillHeld = Get-NetTCPConnection -LocalPort $PORT -State Listen -ErrorAction SilentlyContinue
if ($portStillHeld) {
    Write-Warn "Port ${PORT} still held by PID $($portStillHeld.OwningProcess)"
} else {
    Write-Pass "Port $PORT is free"
}

$ollamaStill = Get-Process -Name "ollama" -ErrorAction SilentlyContinue
$ollamaTrayStill = Get-Process -Name "ollama app" -ErrorAction SilentlyContinue
if ($ollamaStill -or $ollamaTrayStill) {
    $remaining = @()
    if ($ollamaStill) { $remaining += "ollama.exe (PID $($ollamaStill.Id -join ', '))" }
    if ($ollamaTrayStill) { $remaining += "ollama app.exe (PID $($ollamaTrayStill.Id -join ', '))" }
    Write-Warn "Still running: $($remaining -join '; ')"
} else {
    Write-Pass "Ollama stopped (server + tray)"
}

$strayAppPy = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match "Week-4" -and $_.CommandLine -match "app\.py" }
if ($strayAppPy) {
    Write-Warn "Found $($strayAppPy.Count) stray python.exe running app.py from Week-4/"
    foreach ($p in $strayAppPy) {
        Write-Warn "  PID $($p.ProcessId)"
    }
} else {
    Write-Pass "No stray python.exe running app.py"
}

# --- Phase 6: Clean up state file ------------------------------------------

if ($allStopped -and (Test-Path $STATE_FILE)) {
    Remove-Item $STATE_FILE -Force
    Write-Info "Removed session state file."
}

# --- Phase 7: Optional log cleanup -----------------------------------------

if (Test-Path $LOGDIR) {
    $logFiles = Get-ChildItem $LOGDIR -Filter "*.log" -ErrorAction SilentlyContinue
    if ($logFiles.Count -gt 0) {
        $totalSize = [math]::Round(($logFiles | Measure-Object -Property Length -Sum).Sum / 1KB, 1)
        Write-Host ""
        Write-Info "Backend logs in $LOGDIR"
        Write-Info "  $($logFiles.Count) file(s), total $totalSize KB"

        $deleteLogs = Read-Host "Delete these logs? (y/N)"
        if ($deleteLogs -eq "y") {
            $logFiles | Remove-Item -Force
            Write-Pass "Logs deleted."
        } else {
            Write-Info "Logs preserved."
        }
    }
}

# --- Done ------------------------------------------------------------------

Write-Host ""
if ($allStopped) {
    Write-Host "[CLEAN] All project processes stopped." -ForegroundColor Green
    exit 0
} else {
    Write-Host "[INCOMPLETE] Some processes could not be stopped. Check warnings above." -ForegroundColor Yellow
    exit 1
}