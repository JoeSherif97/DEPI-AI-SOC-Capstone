$ErrorActionPreference = "Stop"

$W4 = $PSScriptRoot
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

Start-Process $URL

Write-Host "`nSOC COMMAND CENTER STARTED." -ForegroundColor Green