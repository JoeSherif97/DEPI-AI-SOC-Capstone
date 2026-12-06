# Cleaner.ps1 — Usage Guide

## What it does

`Cleaner.ps1` cleanly stops everything related to the Week-4 SOC Dashboard:

- Flask backend (the Python process serving `http://127.0.0.1:5050`)
- Ollama tray app and server, in that order, so the tray cannot respawn the server
- The dedicated dashboard browser instance, identified by its `--user-data-dir`
- Optional: any process with files open in `Week-4/` (only if `handle.exe` is available and the script is run as Administrator)

It does **not** touch:
- `explorer.exe` (never)
- Other Python processes
- Other browser windows
- OpenObserve (if you started it separately)
- Week-2 receivers (`SIEM06_Multi_Alert_Receiver.py`, etc.)
- Backend logs (unless you choose to delete them)

## How to run it

### Option 1 — Through the launcher

```powershell
.\Start-SOC.ps1 -Clean
```

This runs `Start-SOC.ps1` in Clean mode, which immediately delegates to `Cleaner.ps1`.

### Option 2 — Directly

```powershell
.\Cleaner.ps1
```

Runs the Cleaner without touching the launcher.

### Option 3 — With admin (for handle.exe layer)

```powershell
# In an elevated PowerShell window
.\Cleaner.ps1
```

If run as Administrator and `Week-4\Tools\handle.exe` exists, the Cleaner performs an extra scan for any process with files open inside `Week-4/`. This catches surprises.

## What you'll see

```
===== DEPI-P5 SOC CLEANER =====
  [INFO] Session state: ...\Logs\.soc-session.json
  [INFO] Started: 2026-12-06T14:30:22Z

--- Scanning for project processes ---
  Found Flask backend from state file: PID 12345
  Found Ollama server: PID 6789
  Found browser window from state file: PID 1111
  [INFO] handle.exe not available. Skipping handle scan.

--- Cleanup plan ---
  Will stop:
    - Flask backend (PID 12345)
    - Ollama server (PID 6789)
    - Browser window (PID 1111)

Type CLEAN to proceed, or anything else to abort: CLEAN

--- Stopping processes ---
  Stopping Flask backend (PID 12345)...
    [PASS] Stopped gracefully
  Stopping Ollama tray app (PID 6790)...
  Stopping Ollama server (PID 6789)...
    [PASS] Ollama stopped
  Closing dashboard browser instance (4 processes)...
    [PASS] Dashboard browser closed

--- Verifying cleanup ---
  [PASS] Port 5050 is free
  [PASS] Ollama stopped (server + tray)
  [PASS] No stray python.exe running app.py

  [INFO] Removed session state file.

[CLEAN] All project processes stopped.
```

## Optional: handle.exe

For the extra scan layer, download Sysinternals Handle:

1. Go to https://learn.microsoft.com/en-us/sysinternals/downloads/handle
2. Download `Handle.zip`
3. Extract `handle.exe` to `Week-4/Tools/handle.exe`
4. Run `Cleaner.ps1` as Administrator to activate the scan

If `handle.exe` is missing, the Cleaner skips this step automatically. It still stops all known processes.

## Troubleshooting

### "No state file found"

This is fine. The Cleaner falls back to port scan and command-line verification. It will still find the backend if it's running.

### "Port 5050 still held"

A stray process is still using the port. Check:
```powershell
Get-NetTCPConnection -LocalPort 5050 -State Listen
Get-Process -Id <PID>
```

Kill it manually if needed.

### "Could not stop PID X"

Some processes refuse to die without force. The Cleaner uses `taskkill /T /F` as a fallback. If it still fails, the process may be protected or owned by another user. Try running as Administrator.

### "No browser processes using the dedicated profile found"

The dashboard was probably opened in the system default browser, not in
Chrome, Edge, or Brave. The Cleaner cannot identify that browser's window
without a dedicated profile, so it prints the URL and leaves the tab alone.
Close it manually. To get automatic closure next time, install one of the
supported browsers so `Start-SOC.ps1` can create a dedicated profile for the
dashboard.

### "Browser window closed but my personal browser closed too"

The Cleaner searches for browser processes whose command line contains the
dedicated profile path (`Week-4\Logs\.browser-profile`). It never touches
your personal browser because those processes do not have that path. If your
personal browser closed, the dedicated profile path was unexpectedly present
in its command line. Run `Get-CimInstance Win32_Process -Filter "Name =
'chrome.exe'" | Select-Object ProcessId, CommandLine` and check what the
dashboard processes look like before running the Cleaner again.

### "Still running: ollama.exe / ollama app.exe"

Ollama is two processes: the server (`ollama.exe`) and the tray app
(`ollama app.exe`). The server alone is easy to kill, but the tray app
respawns it within a second. The Cleaner kills the tray app first, waits
500 ms, then kills the server, then verifies both are gone. If Ollama
still appears:
1. Right-click the Ollama tray icon and choose "Quit Ollama".
2. Re-run `.\Cleaner.ps1`.
3. If it persists, disable "Launch at login" in the Ollama settings so
   it does not restart when you log in.

## What it does NOT do

- Does not delete evidence or reports
- Does not touch other Python processes
- Does not stop OpenObserve
- Does not stop Week-2 receivers
- Does not delete backend logs unless you say yes
- Does not close your personal browser tabs
- Does not touch an Ollama instance that is running outside this project