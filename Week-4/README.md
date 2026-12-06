# DEPI Project 5 – Week 4
# Full Capstone Incident Response Simulation & Reporting

## 1. Project Overview

Week 4 represents the final integration and incident response simulation
phase of DEPI Project 5: AI-Assisted SOC Automation.

It integrates the capabilities developed throughout Weeks 1, 2, and 3
into an evidence-based, multi-stage tabletop incident response exercise.

The project demonstrates how a SOC analyst can investigate security
events, correlate evidence, review AI-assisted analysis, evaluate
response recommendations, document analyst decisions, and generate
professional incident response reports.

## 2. System Architecture

The overall project architecture:

Security Datasets and Lab Evidence
        |
        v
Week 1 – AI-Assisted Analysis and Validation
        |
        v
Week 2 – SIEM Detection and Alert Evidence
        |
        v
Week 3 – SOAR Integration and Response Workflows
        |
        v
Week 4 – Incident Correlation and Lifecycle
        |
        v
Evidence-Based Investigation
        |
        v
Local AI-Assisted Reporting
        |
        v
Human Analyst Validation
        |
        v
Decision Center and Incident Lifecycle
        |
        v
Final IR Reports and SOC Dashboard

## 3. Week 4 Objectives

- Integrate previous project deliverables.
- Simulate a composite multi-stage security incident.
- Correlate network, endpoint, authentication, web, and email evidence.
- Preserve original evidence timestamps and source references.
- Apply an evidence-based incident response lifecycle.
- Use local AI to assist report drafting.
- Maintain human analyst decision authority.
- Generate seven final incident response reports.
- Present investigation results through the SOC dashboard.
- Provide a local, browser-based control center for analysts to review cases, record decisions, and generate reports.
- Ship a one-command launcher (`Start-SOC.ps1`) and a matching cleanup script (`Cleaner.ps1`) so the whole system can be started and stopped cleanly.

## 4. Incident Simulation

Scenario: W4-TT-01

The simulation contains 19 security cases distributed across nine
attack stages and benign control cases.

The stages include:

1. Reconnaissance
2. Web-tier attack
3. Credential attack
4. Execution
5. Persistence and privilege-sensitive activity
6. Discovery and defense evasion
7. Lateral movement
8. Command and control
9. Collection / exfiltration hypothesis

The scenario combines historical datasets from different sources.
The relationship between stages is a tabletop scenario construct,
not independently established causal evidence.

## 5. Incident Response Lifecycle

The simulation covers:

- Preparation
- Detection
- Triage and Analysis
- Containment
- Eradication
- Recovery
- Post-Incident Activity

Containment, eradication, and recovery recommendations are
documented for simulation and analyst review.

No real endpoint, account, firewall, or network remediation
is executed by the system.

Analyst decisions are recorded through the Decision Center in the dashboard.
Each decision is appended to `Simulation/analyst_decisions.jsonl` with the
analyst's authenticated username, timestamp, tier, and note. A recorded
decision updates the lifecycle item in `Output/ir_lifecycle.json`. Recording
a decision does not execute it — the Decision Center captures the analyst's
acceptance or rejection of a *recommendation*.
## Runtime Dependencies

Flask is the direct Python dependency listed in requirements.txt.

Ollama is a separate local service used by AI-assisted functionality.
The core dashboard and evidence-based reporting data do not require
Ollama to be continuously available.

AI features require Ollama and a compatible locally installed model.
## 6. AI Integration

Week 4 uses local Ollama models for AI-assisted analysis and
incident report drafting.

The AI workflow includes:

- Evidence-grounded fact sheets.
- Local model-based report generation.
- Evidence validation.
- Hallucination and unsupported-fact checks.
- Human review and approval.

AI-generated content is not automatically treated as verified fact.

## 7. Decision Center

The Decision Center records analyst decisions.

Supported decision states include:

- Approved
- Rejected
- Deferred
- Done

Approval represents acceptance of a recommendation, not execution
of the proposed response action.

The system maintains analyst attribution and decision history.

## 8. Final Reports

Seven final reports are provided under Reports/:

1. Final Capstone IR Report
2. Incident Timeline
3. Forensic Evidence Summary
4. Containment, Eradication and Recovery Plan
5. Executive Briefing
6. Lessons Learned
7. AI-Assisted Reporting Workflow

## 9. Dashboard

The primary operational interface is Dashboard-V2.

It includes:

- Command Center
- Alerts and Cases
- Investigations
- Incident Timeline
- AI Operations
- MITRE ATT&CK
- SOAR Playbooks
- Incident Response
- Evidence and IOCs
- Reports Center
- Unified Report Center
- SOC Analytics
- Activity and Audit
- System Health
- Settings

The application uses a Flask backend and a web frontend.

Phase 1B additions (no new dashboard actions):

- Analyst sign-in with three named accounts (youssef_sherif,
  shahinda_jamal, mohammed_walid). Passwords are set locally with
  `Dashboard-V2/Backend/provision_analysts.py` and stored only as salted
  hashes in the git-ignored `Dashboard-V2/Backend/instance/` folder.
- Signed sessions (HttpOnly, SameSite=Strict, 8 h), CSRF token on every
  state-changing request, Host-header check, login throttling, CSP.
- Decision Center records the signed-in analyst (no free-text name) and
  applies the same tier rules as `IR/ir_cli.py` (T0: done/deferred;
  T1: approved/rejected/deferred; T2: prohibited).
- Unified Report Center also lists read-only Week-1 evaluation, Week-2
  SIEM evidence, Week-3 SOAR tickets and Week-3 validation evidence.
- Visual refresh: restrained enterprise styling; routes and APIs unchanged.
- API and authentication tests: `Dashboard-V2/Tests/test_dashboard_api.py`.

A separate legacy Dashboard directory is retained as an offline
dashboard implementation.

## 10. Testing

The Week 4 IR test suite is located at:

IR/tests/run_all.py

Recorded test result:

18/18 tests passed.

Since Phase 1B the runner restores Output/, Reports/, Dashboard/ and
Simulation/ to their pre-test bytes after the run, so running the suite
no longer rewrites historical outputs. A read-only integrity check that
rebuilds nothing is available:

    python -B Week-4/IR/verify_evidence.py

Tests cover evidence integrity, timestamps, case mapping,
decision handling, lifecycle behavior, AI validation,
report generation, and dashboard data integrity.

## 11. Project Limitations

- The environment is a tabletop simulation.
- Historical datasets do not establish a single real-world intrusion.
- No production systems are connected for remediation.
- Response recommendations are not automatically executed.
- Live threat-intelligence reputation verification is not performed.
- AI output requires human validation.
- Earlier project acceptance gates are documented where applicable.
- The Cleaner identifies the dashboard browser by its dedicated `--user-data-dir`.
  If the dashboard was opened in the system default browser instead (no supported
  browser found, or a Firefox user), the Cleaner cannot close that window and
  prints a manual-close reminder.
- The Cleaner cannot prevent the Ollama tray app from being re-launched by the
  operating system or by Ollama's own auto-start setting. If Ollama reappears
  after cleanup, quit the tray app from the system tray.


---

## 12. Operational Documentation

### 12.1 One-time setup (per machine)

Install the backend dependency:

```powershell
Set-Location Week-4\Dashboard-V2
python -m pip install -r requirements.txt
```

Provision the analyst accounts once (creates `Backend\instance\analysts.json`, which is git-ignored):

```powershell
python -B Week-4\Dashboard-V2\Backend\provision_analysts.py
```

Passwords are typed in hidden input; only a salted scrypt hash is stored. The three recognised accounts are `youssef_sherif`, `shahinda_jamal`, and `mohammed_walid`.

### 12.2 Starting the dashboard

From the Week-4 folder:

```powershell
.\Start-SOC.ps1
```

The launcher:

1. Verifies an existing backend belongs to this repository (via `instance_id` from `/api/health`) before reusing it.
2. Checks that port 5050 is free.
3. Starts the Flask backend with stdout and stderr redirected to `Logs\backend-*.log`.
4. Waits up to 20 seconds for `/api/health` to report `backend=ONLINE` and `data_ready=true`.
5. Detects Chrome, Edge, or Brave and launches the dashboard in a **dedicated browser profile** under `Logs\.browser-profile`.
6. Writes `Logs\.soc-session.json` with the backend PID, browser PID, browser path, and dashboard URL.

Dashboard: `http://127.0.0.1:5050/`. Sign in with a provisioned analyst account.

### 12.3 Dashboard views

All views are fed from files under `Output/`, `Simulation/`, and `Reports/`:

| View | What it shows |
|---|---|
| Command Center | Case overview, timeline events, observables, response items, decisions, reports |
| Alerts & Cases | The 19 cases with facts, AI triage, human review, ATT&CK, linked Week-3 tickets |
| Incident Timeline | Scenario-ordered events with original dataset timestamps and quality labels |
| AI Operations | Local AI status, per-case analysis, assessment history |
| MITRE ATT&CK | Technique mapping with confidence (observed / candidate / hypothesis) |
| SOAR Playbooks | The four Week-3 playbooks, tickets, and decision matrix |
| Incident Response | Lifecycle phases, tiered items, Decision Center |
| Evidence & IOCs | Observables split into indicators and context |
| Reports Center | The seven IR reports, downloadable |
| Unified Report Center | Cross-week read-only view of Weeks 1–3 artifacts |
| SOC Analytics, Activity & Audit, System Health | Operational summaries and health checks |

Everything is read-only except the Decision Center. Recording a decision appends to `Simulation\analyst_decisions.jsonl` and updates `Output\ir_lifecycle.json`. No real response is executed.

### 12.4 Stopping everything cleanly

```powershell
.\Cleaner.ps1
```

The Cleaner:

1. Reads `Logs\.soc-session.json` to know what this session started.
2. Scans for the Flask backend, Ollama tray app, Ollama server, and dedicated dashboard browser instance.
3. Shows what it will stop and asks you to type `CLEAN`.
4. Stops the backend gracefully (force after 5s), stops the Ollama tray app first, then the server (tray-first order prevents respawn), then closes the dedicated browser instance.
5. Verifies cleanup and reports any straggler.

Your personal browser tabs, unrelated Ollama work, and any OpenObserve or Week-2 receiver processes are not touched.

You can also run it through the launcher:

```powershell
.\Start-SOC.ps1 -Clean
```

### 12.5 Runtime behaviour

- Closing the browser does not stop the backend. Use the Cleaner.
- Re-running `Start-SOC.ps1` while the backend is healthy reuses it.
- Dashboard is local-only (`127.0.0.1:5050`); it refuses requests from other hosts.
- Sessions expire after 8 hours; signing out clears the cookie.
- `Logs\.soc-session.json` is removed by the Cleaner on success.

### 12.6 Troubleshooting quick reference

| Symptom | What to check |
|---|---|
| `[FAIL] Backend did not become healthy` | Inspect `Logs\backend-error-*.log`. Likely missing Flask or a missing `Output/` data file. |
| Login rejects every password | Run `provision_analysts.py --list` to confirm an account is active. |
| Dashboard tab survives the Cleaner | The tab was opened in a browser without a dedicated profile. Close manually. |
| Ollama restarts after cleanup | The tray app was still alive. Kill it from the system tray and re-run `.\Cleaner.ps1`. |

### 12.7 Full guides

- `OPERATION_GUIDE.md` — complete operational reference
- `Documentation/Cleaner-Guide.md` — cleanup script guide
## 13a. V3 Operational Review

The V3 review (see `DEPI-P5-V3-Final-Operational-Review.md` in the repository root) added:

- `Simulation/case_classifications.json` - Week-4 analyst classification of all 19 cases
  (disposition, severity, confidence, priority, QA status, evidence gaps, MITRE review).
  The dashboard reads it at request time (`Dashboard-V2/Backend/case_overlay.py`);
  `Output/incident.json` and the Week-2 analyses are not changed.
- `IR/record_decisions.py` - records a reviewed batch of response decisions with the same
  rules as the dashboard (T2 refused, tier-valid decisions only, note required, append-only).
- `IR/build_v3_addendum.py` - regenerates `Reports/08_V3_Operational_Review_Addendum.md`
  from the records. Reports 01-07 are kept as originally generated.
- `Dashboard-V2/Tests/test_v3_consistency.py` - cross-week consistency tests.

## 14. Project Identity

DEPI Project 5
AI-Assisted SOC Automation & Full Incident Response Capstone

Week 4 – Full Capstone IR Simulation & Reporting
