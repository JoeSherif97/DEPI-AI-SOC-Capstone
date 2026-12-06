param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$W4 = $PSScriptRoot

# If -Clean was passed, delegate to Cleaner.ps1 and exit
if ($Clean) {
    $CLEANER = Join-Path $W4 "Cleaner.ps1"
    if (-not (Test-Path $CLEANER)) {
        Write-Host "[FAIL] Cleaner.ps1 not found at: $CLEANER" -ForegroundColor Red
        exit 1
    }
    & $CLEANER
    exit $LASTEXITCODE
}

$BACKEND = "$W4\Dashboard-V2\Backend"
$LOGDIR = "$W4\Logs"
$URL = "http://127.0.0.1:5050"

New-Item -ItemType Directory -Path $LOGDIR -Force | Out-Null

# Phase 1B: identify THIS repository copy. The backend reports the same value
# (sha256 of the lower-cased repository root, first 16 hex characters) in
# /api/health -> instance_id, so a dashboard started from a different project
# folder on the same port is never mistaken for this one.
$REPO_ROOT = (Resolve-Path (Join-Path $W4 "..")).Path.TrimEnd([char[]]@('\', '/'))
$SHA = [System.Security.Cryptography.SHA256]::Create()
$EXPECTED_ID = (($SHA.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($REPO_ROOT.ToLowerInvariant())) |
    ForEach-Object { $_.ToString("x2") }) -join "").Substring(0, 16)

# Phase 1B: analyst accounts must be provisioned before anyone can sign in.
if (-not (Test-Path "$BACKEND\instance\analysts.json")) {
    Write-Host "[WARN] No analyst accounts are provisioned. Sign-in will be impossible until you run:" -ForegroundColor Yellow
    Write-Host "       python -B `"$BACKEND\provision_analysts.py`"" -ForegroundColor Yellow
}

Write-Host "`n===== DEPI-P5 AI-SOC COMMAND CENTER =====" -ForegroundColor Cyan

# Check existing backend
try {
    $HEALTH = Invoke-RestMethod "$URL/api/health" -TimeoutSec 3

    if ($HEALTH.backend -eq "ONLINE" -and $HEALTH.data_ready) {
        if ($HEALTH.instance_id -ne $EXPECTED_ID) {
            Write-Host "[STOP] Port 5050 is served by a SOC backend from a DIFFERENT project folder." -ForegroundColor Red
            Write-Host "       Expected repository: $REPO_ROOT" -ForegroundColor Red
            Write-Host "       No process was stopped. Close that backend yourself, then run this script again." -ForegroundColor Red
            exit 1
        }
        Write-Host "[PASS] Existing backend for this repository is healthy." -ForegroundColor Green
        Start-Process $URL
        exit 0
    }
}
catch {}

# Check port ownership
$PORT = Get-NetTCPConnection -LocalPort 5050 `
    -State Listen -ErrorAction SilentlyContinue

if ($PORT) {
    throw "Port 5050 is occupied but the expected backend is not healthy. No process was stopped."
}

# Start backend
$PYTHON = (Get-Command python.exe).Source
$STAMP = Get-Date -Format "yyyyMMdd-HHmmss"

$OUT = "$LOGDIR\backend-$STAMP.log"
$ERR = "$LOGDIR\backend-error-$STAMP.log"

$PROCESS = Start-Process `
    -FilePath $PYTHON `
    -ArgumentList @("-B", "app.py") `
    -WorkingDirectory $BACKEND `
    -RedirectStandardOutput $OUT `
    -RedirectStandardError $ERR `
    -PassThru `
    -WindowStyle Hidden

Write-Host "[INFO] Backend starting. PID: $($PROCESS.Id)"

# Wait for health
$READY = $false

for ($I = 1; $I -le 20; $I++) {
    Start-Sleep -Seconds 1

    try {
        $HEALTH = Invoke-RestMethod "$URL/api/health" -TimeoutSec 2

        if ($HEALTH.backend -eq "ONLINE" -and $HEALTH.data_ready -and $HEALTH.instance_id -eq $EXPECTED_ID) {
            $READY = $true
            break
        }
    }
    catch {}
}

if (!$READY) {
    Write-Host "[FAIL] Backend did not become healthy." -ForegroundColor Red
    Write-Host "Check: $ERR"
    exit 1
}

Write-Host "[PASS] Backend ONLINE" -ForegroundColor Green
Write-Host "[PASS] Data READY" -ForegroundColor Green
Write-Host "[INFO] Repository: $REPO_ROOT"
Write-Host "[INFO] Sign in with your analyst account at $URL/login"

# --- Launch browser in a dedicated profile -----------------------------------
# This lets Cleaner.ps1 close ONLY this browser instance, not your daily one.

$BROWSER_EXE = $null
foreach ($candidate in @("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe")) {
    $found = (Get-Command $candidate -ErrorAction SilentlyContinue).Source
    if ($found) { $BROWSER_EXE = $found; break }
}
if (-not $BROWSER_EXE) {
    foreach ($candidate in @(
        "C:\Program Files\Google\Chrome\Application\chrome.exe",
        "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
    )) {
        if (Test-Path $candidate) { $BROWSER_EXE = $candidate; break }
    }
}

$PROFILE_DIR = "$LOGDIR\.browser-profile"
New-Item -ItemType Directory -Path $PROFILE_DIR -Force | Out-Null

$BROWSER_PID = $null
if ($BROWSER_EXE) {
    $browserName = [System.IO.Path]::GetFileNameWithoutExtension($BROWSER_EXE)
    if ($browserName -eq "firefox") {
        # Firefox doesn't support --user-data-dir the same way; fall back
        Start-Process $URL
        Write-Host "[INFO] Firefox has no dedicated profile support; opened in default."
    } else {
        $BROWSER_PROC = Start-Process -FilePath $BROWSER_EXE `
            -ArgumentList @("--user-data-dir=`"$PROFILE_DIR`"", "--new-window", $URL) `
            -PassThru
        $BROWSER_PID = $BROWSER_PROC.Id
        Write-Host "[INFO] Browser: $BROWSER_EXE (PID $BROWSER_PID, dedicated profile)"
    }
} else {
    Start-Process $URL
    Write-Host "[WARN] No supported browser found; opened in default handler."
}

# --- Write session state (replaces the earlier state write if you added one) ---
try {
    $STATE = @{
        started_utc      = (Get-Date).ToUniversalTime().ToString("o")
        backend_pid      = $PROCESS.Id
        backend_cmd      = "python -B app.py"
        backend_workdir  = $BACKEND
        url              = $URL
        browser_pid      = $BROWSER_PID
        browser_exe      = $BROWSER_EXE
        browser_profile  = $PROFILE_DIR
    } | ConvertTo-Json
    $STATE | Out-File -FilePath "$LOGDIR\.soc-session.json" -Encoding UTF8
} catch {
    Write-Host "[WARN] Could not write session state file."
}

Write-Host "`nSOC COMMAND CENTER STARTED." -ForegroundColor Green
Write-Host "To stop everything later, run: .\Start-SOC.ps1 -Clean" -ForegroundColor Gray
Write-Host "Or directly: .\Cleaner.ps1" -ForegroundColor Gray