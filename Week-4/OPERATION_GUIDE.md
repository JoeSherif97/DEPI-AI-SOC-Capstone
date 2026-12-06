# Week 4 – Operational Guide
# DEPI Project 5 – AI-SOC Command Center

## 0. Project Path Configuration

The project can be stored in any local directory.

Before following the commands in this guide, define the actual
Week-4 directory in PowerShell:

    $W4 = "D:\Desktop\DEPI-P5-OFFICIAL\Week-4"

This is the official repository location; replace it only if the repository was cloned to a different location on the computer
where the project has been extracted.

The Start-SOC.ps1 launcher uses its own script directory and does
not depend on the original developer's computer path.
## 1. Purpose

This document explains how to prepare, start, access, and stop
the Week 4 SOC Command Center.

The application operates in SIMULATION_ONLY mode.

No real incident response actions are executed.

## 2. Requirements

Required software:

- Windows 10 or Windows 11
- Python 3.9 or later
- Flask 3.1.3
- Ollama (for local AI functionality)
- A compatible local Ollama model

Python dependency file:

Dashboard-V2/requirements.txt

Install dependencies:

    Set-Location "$W4\Dashboard-V2"
    python -m pip install -r requirements.txt

## 3. Ollama Preparation

Ollama is a separate local service.

It is required for AI-assisted functionality but is not required
for basic dashboard access and reading existing incident data.

Ollama must be running independently when AI functionality is used.

Verify the local service:

    Invoke-RestMethod http://127.0.0.1:11434/api/tags

Verify available models:

    ollama list

The installed environment should contain the model required by
the AI functionality.

The exact model configuration is managed by the backend.

## 3a. Analyst Accounts (one-time, Phase 1B)

Dashboard-V2 requires a signed-in analyst. Three accounts are recognised:
youssef_sherif, shahinda_jamal and mohammed_walid.

Provision them once on this computer. Each password is typed in hidden
input; only a salted hash is stored in
Dashboard-V2\Backend\instance\analysts.json, which is excluded from git.

    python -B "$W4\Dashboard-V2\Backend\provision_analysts.py"

Useful options:

    python -B "$W4\Dashboard-V2\Backend\provision_analysts.py" --list
    python -B "$W4\Dashboard-V2\Backend\provision_analysts.py" --user mohammed_walid
    python -B "$W4\Dashboard-V2\Backend\provision_analysts.py" --disable shahinda_jamal

Passwords need at least 12 characters and three of: lower case, upper
case, digits, symbols. Never put passwords in source files or commit
the instance folder.

## 4. Starting the SOC Command Center

Open PowerShell.

Execute:

    & "$W4\Start-SOC.ps1"

The launcher performs the following:

1. Checks whether an existing backend is healthy and belongs to THIS
   repository (instance_id in /api/health). A backend started from a
   different project folder is refused; no process is stopped.
2. Checks port 5050.
3. Starts the Flask backend if necessary.
4. Waits for backend health confirmation.
5. Opens the dashboard in a dedicated browser profile (Chrome, Edge, or Brave
   — whichever is found first). This isolates the dashboard window from your
   personal browser, so the Cleaner can close it later without touching your
   other tabs. If no supported browser is found, the URL opens in the system
   default handler and the Cleaner will remind you to close the tab manually.

The backend runs independently of the browser session.

## 5. Dashboard Access

Local dashboard address:

    http://127.0.0.1:5050/

Sign in with your analyst account. Decisions recorded in the Decision
Center are attributed to the signed-in analyst; the session expires
after 8 hours or on "Sign out".

Backend health:

    http://127.0.0.1:5050/api/health

The application should report:

- Backend: ONLINE
- Data Ready: true
- Mode: SIMULATION_ONLY
- Real Response Execution: false

## 6. Main Dashboard Sections

Command Center:
Provides an overview of security cases, timeline events,
observables, response items, analyst decisions, and reports.

Alerts & Cases:
Provides access to the incident cases.

Investigations:
Supports evidence-based investigation workflows.

Incident Timeline:
Displays the correlated incident timeline.

AI Operations:
Provides access to AI-assisted analysis functionality.

MITRE ATT&CK:
Displays technique mapping.

SOAR Playbooks:
Provides access to response playbooks and recommendations.

Incident Response:
Provides lifecycle items and analyst decision functionality.

Evidence & IOCs:
Provides access to evidence and observable information.

Reports Center:
Provides access to generated incident reports.

Unified Report Center:
Provides consolidated reporting functionality.

SOC Analytics:
Provides analytical views.

Activity & Audit:
Provides activity and decision history.

System Health:
Displays application and integration health information.

## 7. Starting the Backend Manually

If the launcher cannot start the backend:

    Set-Location "$W4\Dashboard-V2\Backend"

    python -B app.py

The default application port is 5050.

## 8. Stopping the Backend

The easiest way to stop the backend is to run the Cleaner:

```powershell
& "$W4\Cleaner.ps1"
```

The Cleaner stops the backend, Ollama (server and tray app, in that safe order), and the dedicated browser instance that Start-SOC.ps1 opened. It verifies the shutdown and reports any stragglers. Ollama's tray app is stopped first so it cannot respawn the server. If you want to run it through the launcher instead:

```powershell
& "$W4\Start-SOC.ps1" -Clean
```
The manual steps below are kept for reference but are no longer the recommended path.

Closing the browser does not stop the backend.

To identify the process:

    $PORT = Get-NetTCPConnection -LocalPort 5050 -State Listen

    $PORT | Select-Object LocalAddress,LocalPort,OwningProcess

Inspect the process:

    Get-CimInstance Win32_Process `
        -Filter "ProcessId = <PID>"

Confirm that the process is the Week 4 Python app.py process.

Then stop that specific process:

    Stop-Process -Id <PID> -Force

Replace <PID> with the verified process ID.

Do not terminate unrelated Python processes.

## 9. Troubleshooting

### Port 5050 is occupied

Check the process listening on port 5050.

Do not terminate an unidentified process.

### Backend is unavailable

Check:

- Python installation.
- Flask installation.
- Backend logs.
- Port availability.
- Required data files.

### Ollama is unavailable

Check whether the local Ollama service is running.

Verify its available models.

### Dashboard does not load

Verify:

    http://127.0.0.1:5050/api/health

If the backend is healthy, refresh the browser.

### Missing Python dependency

Run:

    python -m pip install -r requirements.txt

### Dashboard tab is still open after the Cleaner ran

If the dashboard was opened in the system default browser (not Chrome, Edge,
or Brave), the Cleaner cannot identify that specific window and leaves it
alone. Close the tab manually. To get automatic closure next time, install
one of the supported browsers so Start-SOC.ps1 can launch the dashboard in
its own dedicated profile.

### Ollama restarts itself after the Cleaner

The Ollama tray app respawns the server if it notices the server died. The
Cleaner stops the tray app first, waits 500 ms, then stops the server. If you
still see Ollama running, the tray app was launched after the Cleaner scanned.
Quit the tray app from the system tray and re-run the Cleaner.

## 10. Runtime Logs

Backend logs are stored under:

    Week-4/Logs/

Backend diagnostic logs may also exist under:

    Week-4/Dashboard-V2/Backend/

These files are useful for troubleshooting.

They are not required as permanent submission artifacts.

Session state file: `Logs\.soc-session.json` records what Start-SOC.ps1 started (backend PID, browser PID, browser executable path, dedicated profile directory, and the URL). `Cleaner.ps1` reads it to know exactly what to stop, including how to find the dashboard browser instance by its dedicated `--user-data-dir`. The file is created on launcher start and removed on clean shutdown. If it is missing, the Cleaner falls back to port scan and command-line verification.

## 11. Data and Decision Safety

Important data locations:

    Week-4/Output/
    Week-4/Simulation/
    Week-4/Reports/

Do not manually modify analyst_decisions.jsonl.

Do not delete generated evidence or final reports.

Keep an independent backup before performing maintenance.

All response actions remain simulation recommendations.

## 12. Important Runtime Behavior

The launcher does not automatically stop the backend when the
browser is closed.

The backend continues running independently.

Running Start-SOC.ps1 again checks the existing backend before
attempting to start another instance.

Ollama is an independent service and must be available separately.

When you are done with the dashboard, run `.\Cleaner.ps1` (or
`.\Start-SOC.ps1 -Clean`). It stops the backend, the dashboard browser
instance, and Ollama (server plus tray app). Your personal browser windows
and any unrelated Ollama work are not affected.

## 13. Application Configuration

Backend:

    Dashboard-V2/Backend/app.py

Frontend:

    Dashboard-V2/Frontend/

Dependencies:

    Dashboard-V2/requirements.txt

Startup launcher:

    Start-SOC.ps1

Cleanup script:

    Cleaner.ps1


## 14. Simulation Boundary

The system is designed for educational and demonstration purposes.

It does not perform actual containment, eradication, recovery,
account disabling, firewall changes, or endpoint isolation.

Human analyst approval records acceptance of recommendations
and does not represent real-world remediation.

---

DEPI Project 5
Week 4 – Full Capstone IR Simulation & Reporting