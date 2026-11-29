# AI-Assisted SOC Automation & Full Incident Response Capstone

**Digital Egypt Pioneers Initiative (DEPI) · Track: Cyber Security Incident Response Analyst**

A four-week capstone that builds a local, privacy-preserving Security Operations Center (SOC) workflow: from local LLM evaluation, through SIEM detection and AI-assisted alert triage, to SOAR playbooks and a full incident-response exercise with an authenticated analyst dashboard.

> **Guiding principle: AI assists, Humans decide.**
> Every AI output is grounded in verified evidence, flagged for human validation, and never triggers a real response action on its own.

**Main capabilities**

- Local AI analysis with Ollama (no cloud API, no data leaves the machine).
- OpenObserve SIEM with SQL detection rules and authenticated webhooks.
- Python receivers that re-verify every alert against SIEM records before asking the AI.
- Two SOAR implementations: a ticketing dispatcher and a human-approved scenario orchestrator.
- A NIST / SANS incident-response lifecycle over 19 correlated cases, presented in an authenticated Flask dashboard.

---

## System Architecture

Solid arrows are direct HTTP calls. Dotted arrows are file-based hand-offs (JSON files read by a later component). Week 3 and Week 4 components run on demand or read recorded files; this is a lab pipeline, not an event-driven production SOC.

```mermaid
flowchart LR
    DS["Historical security datasets<br/>(Week-2/Data)"]
    OO[("OpenObserve SIEM<br/>:5080")]
    RX["Python webhook receivers<br/>SIEM07 :8765 · Exchange :8766"]
    VER{"Evidence verification<br/>(SQL re-query of SIEM)"}
    OL["Ollama local AI<br/>Mistral 7B · :11434"]
    TRI["AI-assisted triage report"]
    EVD[("Week-2 Evidence<br/>write-once JSON")]
    DSP["SOAR Dispatcher<br/>PB-01 … PB-04 (CLI)"]
    TK[("Tickets + audit log")]
    ORC["Scenario Orchestrator<br/>PB-001 … PB-005 (CLI)"]
    INC[("Incidents · plans ·<br/>simulated responses")]
    HV(["Human validation<br/>review / approve / reject"])
    IR["Week-4 IR pipeline<br/>correlation · timeline · MITRE ATT&CK"]
    DB["Dashboard-V2<br/>Flask :5050"]
    RPT["Final SOC / IR reports"]

    DS -->|"replay ingestion"| OO
    OO -->|"alert webhook + shared key"| RX
    RX --> VER
    VER -->|"_search SQL"| OO
    VER -->|"/api/generate"| OL
    OL --> TRI
    TRI -.->|"file"| EVD
    EVD -.->|"file"| DSP
    EVD -.->|"file"| ORC
    ORC -->|"/api/chat"| OL
    DSP -.-> TK
    ORC -.-> INC
    HV --> DSP
    HV --> ORC
    EVD -.->|"file"| IR
    IR -.-> DB
    TK -.->|"read-only"| DB
    INC -.->|"read-only"| DB
    HV -->|"authenticated decisions"| DB
    DB --> RPT
```

---

## Four-Week Project Summary

| Week | Focus | What was built |
|---|---|---|
| **1** | AI Analysis Foundation | Ollama local AI environment; benchmark of **Llama 3.2 3B, Mistral 7B and Phi-3 Mini**; SOC prompt engineering; 13 synthetic test cases; accuracy review and hallucination identification; selection of `mistral:7b-instruct-v0.3-q4_K_S`. |
| **2** | SIEM Integration & AI Triage | OpenObserve with real and replayed security datasets; five SQL detection rules (Web rate, SSH brute force, malware, XSS, Exchange export); authenticated webhooks; Python receivers with evidence verification and AI triage; SOC reports; an offline log-analysis pipeline with validators over Linux, network and Windows cases. |
| **3** | SOAR Automation | **SOAR Dispatcher** with playbooks PB-01 to PB-04, local JSON ticketing and append-only audit logging; **Scenario Orchestrator** with PB-001 to PB-005, normalization, AI reprocessing, semantic validation, human approval and simulated response with receipts. |
| **4** | Full Incident Response | Composite 9-stage tabletop scenario; cross-week incident correlation; MITRE ATT&CK mapping; incident timeline; evidence and observables; recorded human decisions; Dashboard-V2; seven final IR reports plus an operational review addendum. |

---

## Technologies Used

Python · PowerShell · OpenObserve · Ollama · Mistral 7B · Flask · HTML, CSS and JavaScript · JSON / JSONL · YAML · MITRE ATT&CK · NIST SP 800-61 incident handling · SANS PICERL

---

## Prerequisites (Windows 10/11)

| Requirement | Notes |
|---|---|
| Python 3.10+ | Tested with Python 3.14. Week-2 uses only the standard library. |
| PowerShell 5.1+ | All launchers and examples are PowerShell. |
| Ollama | <https://ollama.com/download>. Primary model: `mistral:7b-instruct-v0.3-q4_K_S`. |
| Flask 3.1.3 | `Week-4/Dashboard-V2/requirements.txt` |
| PyYAML ≥ 6.0 | `Week-3/SOAR/requirements.txt` (dispatcher playbooks) |
| OpenObserve v1.1.2 | Single Windows binary, see `Week-2/Infrastructure/OpenObserve/README.md` |
| OpenObserve credentials | Stored by the receivers in Windows Credential Manager |
| Dashboard analyst account | Created locally with `provision_analysts.py` |

```powershell
python --version
python -m pip install -r .\Week-4\Dashboard-V2\requirements.txt
python -m pip install -r .\Week-3\SOAR\requirements.txt
ollama pull mistral:7b-instruct-v0.3-q4_K_S
```

Detailed guides: `Week-1/Setup/Ollama-Setup-Guide.md`, `Week-2/Infrastructure/OpenObserve/README.md`, `Week-2/Integrations/SIEM-OpenObserve/WEEK2_LIVE_VALIDATION_RUNBOOK.md`, `Week-3/Week-3-Operational-Guide.md`, `Week-4/OPERATION_GUIDE.md`.

### What a fresh clone does not contain

For size and security reasons the following are **intentionally excluded** and must be prepared on each machine:

- **OpenObserve executable and database** (`bin/`, `data/`, `logs/`, `runtime/`). The database holds users, streams, alert rules, templates, destinations, password hashes and tokens.
- **Receiver credentials.** Run `--setup-credentials` once on a receiver to store the OpenObserve login and the webhook key in Windows Credential Manager.
- **Dashboard accounts and session secret** (`Week-4/Dashboard-V2/Backend/instance/`).
- Ollama model weights, Python caches and runtime logs.

**OpenObserve launcher prerequisites.** `Start-OpenObserve.ps1` was written for the isolated copy migrated on the original lab PC. It refuses to start unless:

- `runtime/migration_verification.json` reports `PASS`;
- `bin/openobserve.exe` matches the recorded SHA256;
- `data/db/metadata.sqlite` exists.

`OpenObserve.Common.ps1`, `Migrate-OpenObserve.ps1`, `Verify-OpenObserve.ps1` and `Rollback-To-Original.ps1` also reference the original install folder `D:\OpenObserve-Lab`.

On a new machine, therefore:

1. Install OpenObserve v1.1.2 directly.
2. Recreate the streams, detection rules, templates and destinations from the Week-2 setup READMEs and runbook.
3. Ingest the replay datasets.

A fresh clone is **not** immediately executable end to end.

---

## Week 1 — Quick Start

```powershell
Set-Location "<repo>\Week-1"

ollama list                                                   # Ollama running? models installed?
Invoke-RestMethod http://127.0.0.1:11434/api/tags | Out-Null  # API reachable

# Smoke test: one model, one case (creates a NEW Benchmarks\results\run_<timestamp>\ folder)
python Benchmarks\benchmark.py --models mistral:7b-instruct-v0.3-q4_K_S --cases TC-03

# Full benchmark (default models: llama3.2:3b, mistral:7b, phi3:mini; can take a long time)
python Benchmarks\benchmark.py
```

Each run writes to its own new folder, so recorded results are never overwritten. Recorded runs are in `Benchmarks/results/run_*`; the analysis is in `Benchmarks/Model-Benchmark.md` and `Testing/AI-Accuracy-Review.md`.

---

## Integrated Startup — Week 2, Week 3 and Week 4

This is the procedure used for the final Windows integration test. `D:\Desktop\DEPI-P5-OFFICIAL` is the author's path; replace it with your own clone folder. Use a separate PowerShell window for every step marked **(stays open)**.

**Step 1 — Ollama**

```powershell
ollama serve      # skip if Ollama is already running (tray app or service)
ollama list       # must include mistral:7b-instruct-v0.3-q4_K_S
```

**Step 2 — OpenObserve** (launches its own minimized window and keeps running)

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Infrastructure\OpenObserve"
.\Start-OpenObserve.ps1
Invoke-WebRequest -Uri "http://127.0.0.1:5080/healthz" -UseBasicParsing
```

**Step 3 — SIEM07 receiver** (Web, SSH, Malware, XSS) **(stays open)**

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Integrations\SIEM-OpenObserve"
python -B .\SIEM07_XSS_Receiver_Candidate.py --self-test   # offline contract tests
python -B .\SIEM07_XSS_Receiver_Candidate.py --check       # credentials, streams, Ollama
python -B .\SIEM07_XSS_Receiver_Candidate.py               # listens on 127.0.0.1:8765
```

**Step 4 — Exchange receiver** **(stays open)**

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Integrations\SIEM-OpenObserve"
python -B .\SIEM_EXCHANGE_005_AI_Receiver.py --check
python -B .\SIEM_EXCHANGE_005_AI_Receiver.py               # listens on 127.0.0.1:8766
```

In the final test this receiver listened on port 8766, but its evidence-readiness check failed. Live Exchange alert processing is **not verified**.

**Step 5 — Week-3 SOAR Dispatcher** (batch run)

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL"
$SOAR_TEST = Join-Path $env:TEMP ("DEPI-SOAR-FINAL-TEST-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
python -B .\Week-3\SOAR\dispatcher.py --evidence .\Week-2\Evidence\SIEM-OpenObserve --playbooks .\Week-3\SOAR\playbooks --out $SOAR_TEST
Get-ChildItem $SOAR_TEST -Recurse
```

Recorded result: **7 tickets** generated from the preserved evidence.

Output goes to a temporary folder on purpose. The dispatcher appends a line to each ticket's audit file on every run, so writing to `Week-3\SOAR` would alter the historical audit records.

**Step 6 — Scenario Orchestrator** (batch, read-only here)

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-3\Scenario-Orchestrator"
python -B main.py --version
python -B main.py status --run "ORCH-20261128T024937Z-e200e196"
```

This displays the recorded reference execution: incidents, approvals, rejection and simulated response. A new `prepare` run calls Ollama and creates a new workspace (see `Week-3/Week-3-Operational-Guide.md`).

The dispatcher and orchestrator are command-line batch tools, not background services.

**Step 7 — Dashboard-V2**

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-4"
.\Start-SOC.ps1
Invoke-RestMethod "http://127.0.0.1:5050/api/health" | ConvertTo-Json -Depth 10
```

Open <http://127.0.0.1:5050/> and sign in with your analyst account.

Accounts are created locally, once, before first use. Passwords are entered interactively and only a salted hash is stored in the git-ignored `instance/` folder:

```powershell
python -B .\Dashboard-V2\Backend\provision_analysts.py --list   # status only (safe)
python -B .\Dashboard-V2\Backend\provision_analysts.py          # new machine: create all three analyst accounts
```

Running the script without `--list` creates *or resets* accounts. On a machine that already has accounts, use `--list` only, or `--user <analyst_id>` to reset one account deliberately.

`Start-SOC.ps1` starts the backend in the background and writes logs to `Week-4\Logs`. Stop it as described in `Week-4/OPERATION_GUIDE.md`.

### Service Ports

| Component | Port | Runs as |
|---|---:|---|
| OpenObserve HTTP | 5080 | persistent service |
| OpenObserve gRPC | 5081 | persistent (OpenObserve default) |
| SIEM07 Receiver | 8765 | persistent (keep window open) |
| Exchange Receiver | 8766 | persistent (keep window open) |
| Dashboard-V2 | 5050 | persistent (background) |
| Ollama | 11434 | persistent service |

The SOAR Dispatcher and Scenario Orchestrator use no port. Only one receiver may bind port 8765, so do not run the older SIEM05/SIEM06 receivers alongside SIEM07.

---

## Verification and Testing

```powershell
Set-Location "D:\Desktop\DEPI-P5-OFFICIAL\Week-4\Dashboard-V2"
python -B .\Tests\test_week3_integration.py
python -B .\Tests\test_dashboard_api.py
python -B .\Tests\test_v3_consistency.py
```

| Check (final Windows run) | Result |
|---|---|
| SIEM07 contract self-tests | PASS |
| SIEM07 connectivity and readiness | PASS |
| OpenObserve startup verification | PASS |
| SOAR Dispatcher | 7 tickets generated |
| Week-3 → Week-4 integration | 26/26 PASS |
| Dashboard API and security | 20/20 PASS |
| V3 consistency | all 20 displayed tests passed |
| Dashboard backend / data | ONLINE / READY |
| Ollama connectivity | PASS |
| Concurrent service startup | PASS |

A fresh end-to-end alert (new SIEM event → webhook → AI triage → ticket) was **not** exercised in the final run. The recorded evidence comes from earlier authenticated webhook runs and historical replay.

---

## Project Results

| Metric | Value |
|---|---:|
| Correlated cases | 19 |
| Potential incidents | 10 |
| Suspicious activities | 5 |
| Benign activities | 4 |
| Confirmed incidents | 0 |
| Timeline events | 192 |
| Observables | 66 |
| Response items | 62 |
| Tabletop attack stages | 9 |
| Dispatcher playbooks | 4 (PB-01 to PB-04) |
| Orchestrator playbooks | 5 (PB-001 to PB-005) |

Sources: `Week-4/Output/incident.json`, `Week-4/Output/ir_lifecycle.json`, `Week-4/Simulation/case_classifications.json`, `Week-4/Config/scenario.json`.

---

## Security and Limitations

- **Local AI only.** Models run in Ollama on the analyst's machine. Every AI result is marked for human validation, and validators flag unsupported claims for analyst review.
- **Humans decide.** Dispatcher tickets wait for analyst review. Orchestrator responses require typed approval and a plan hash. Dashboard decisions are recorded per authenticated analyst.
- **Dashboard security.** Accounts are salted-hash only. Sessions use a signed, HttpOnly, SameSite=Strict cookie. A per-session CSRF token is required on every state-changing request. Logins are locked after repeated failures. The server is bound to localhost.
- **Evidence preservation.** Week-2 reports are write-once. Dispatcher ticket creation is idempotent. Historical results are never regenerated during normal use.
- **Simulation only.** No containment, account disabling, firewall or endpoint action is executed. Destructive actions are explicitly prohibited in the playbooks.
- **Historical datasets.** Alerts come from public or lab datasets replayed into OpenObserve, not from live production telemetry.
- **File-based integration.** Weeks 2, 3 and 4 exchange data through files, not a message bus.
- **Not a production SOC.** This is an educational capstone and lab environment.
- **Cross-device setup.** The OpenObserve runtime, its configuration database and all credentials must be recreated on a new machine. See [Prerequisites](#prerequisites-windows-1011).

---

## Conclusion

This capstone delivers a complete, documented, local-first incident-response workflow:

- evaluated and selected a local LLM;
- connected it to a working SIEM through authenticated, evidence-verified triage;
- automated case handling with two auditable SOAR approaches;
- carried 19 cases through a full NIST / SANS incident-response lifecycle in an authenticated dashboard.

Its practical value is to show how AI can speed up SOC analysis while preserving evidence integrity, auditability and human accountability: **AI assists, Humans decide.**
