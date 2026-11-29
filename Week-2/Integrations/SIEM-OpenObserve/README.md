# Week-2 SIEM receivers (OpenObserve -> local AI triage)

Authenticated localhost webhook receivers. They take OpenObserve alert notifications, verify each alert against the stored SIEM records, run local Mistral triage through Ollama, and write reviewable JSON evidence. **No receiver executes any response action.** Every report requires human validation.

## Components

| File | Role | Listener |
|---|---|---|
| `SIEM04_Real_Alert_Triage.py` | Shared core: OpenObserve search, Ollama call, constants (`SIEM=http://127.0.0.1:5080`, model `mistral:7b-instruct-v0.3-q4_K_S`) | - |
| `SIEM05_Auto_Triage_Receiver.py` | Web 001 receiver. Also the shared credential store (Windows Credential Manager) | `127.0.0.1:8765/depi-alerts` |
| `SIEM06_Multi_Alert_Receiver.py` | Web 001 + SSH 002 + Malware 003 | `127.0.0.1:8765/depi-alerts` |
| `SIEM07_XSS_Receiver_Candidate.py` | SIEM06 + XSS 004 (candidate superset) | `127.0.0.1:8765/depi-alerts` |
| `SIEM_EXCHANGE_005_AI_Receiver.py` | Exchange mailbox export 005 | `127.0.0.1:8766/depi-exchange-alerts` |
| `tests/test_week2_receivers.py` | Offline test suite (68 tests, incl. the Week-3 input contract) | - |

**SIEM05, SIEM06 and SIEM07 share port 8765, so run exactly one of them.** SIEM07 covers everything SIEM06 does, plus XSS. The Exchange receiver runs alongside on 8766.

## Installation

- Windows 11 and Python 3.10 or newer. Only the standard library is used; there is nothing to `pip install`.
- OpenObserve running on `http://127.0.0.1:5080` (isolated install: `Week-2\Infrastructure\OpenObserve\Start-OpenObserve.ps1`).
- Ollama on `http://127.0.0.1:11434` with `mistral:7b-instruct-v0.3-q4_K_S` pulled.

## Configuration (one time)

```powershell
cd D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Integrations\SIEM-OpenObserve
python -B SIEM05_Auto_Triage_Receiver.py --setup-credentials
```

This asks for the OpenObserve account (must be allowed to `POST /api/default/_search`) and the existing `X-DEPI-Webhook-Key` (at least 16 characters, typed twice, hidden). Both are stored in **Windows Credential Manager** (`DEPI-P5/SIEM05/OpenObserve`, `DEPI-P5/SIEM05/Webhook`) and are shared by every receiver. They are never written to files or logs. The OpenObserve destinations `DEPI_SOC_Webhook`, `DEPI_SOC_MALWARE_TEST_DEST`, `DEPI_SOC_XSS_Webhook` and `DEPI_SOC_EXCHANGE_005_Webhook` must send that same key.

## Start

Each receiver runs in the foreground in its own PowerShell window.

```powershell
cd D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Integrations\SIEM-OpenObserve
python -B SIEM07_XSS_Receiver_Candidate.py --check   # read-only: credentials, 4 streams, Ollama
python -B SIEM07_XSS_Receiver_Candidate.py           # listens on 127.0.0.1:8765
# second window:
python -B SIEM_EXCHANGE_005_AI_Receiver.py --check   # read-only: Exchange evidence query
python -B SIEM_EXCHANGE_005_AI_Receiver.py           # listens on 127.0.0.1:8766
```

To use SIEM06 instead of SIEM07, start `SIEM06_Multi_Alert_Receiver.py` in the same way (it has no XSS route). `--check` does not listen and does not process alerts. It contacts OpenObserve (and, for SIEM07, Ollama), and SIEM07's stream-readiness check only confirms that each stream holds data (any age up to 3,650 days). Evidence verification still uses the last 7 days and the trigger check the last 30 minutes.

For live validation, follow `WEEK2_LIVE_VALIDATION_RUNBOOK.md`. Alerts fire only on replay events ingested with a current `_timestamp`.

## Stop

Press **Ctrl+C** in the receiver's window. It prints `STATUS: SIEM07 STOPPED` (or the receiver's equivalent) and closes the port. Alerts that were queued but not yet processed are dropped; OpenObserve re-notifies on its next evaluation, and alerts already processed are recognised as duplicates.

## What each status means

| Stage | Signal | Meaning |
|---|---|---|
| Alert received | HTTP request reached the endpoint | Nothing else is implied |
| Rejected | `401` wrong/missing key, `404` path, `413` size (max 65,536 bytes), `415` not JSON, `422` invalid payload | Not queued, no evidence written |
| **Queued** (SIEM05/06/07) | HTTP **202** `{"status":"queued","queued":N}` (+ `"not_queued":M` when some rows were duplicates or the queue of 8 was full) | Accepted for processing only. **Not** verified and **not** triaged yet |
| Duplicate | HTTP 200 `{"status":"duplicate"}` | Same event already processed or pending |
| Queue full | HTTP 503 `{"status":"queue_full"}` | Retry later |
| **Evidence verified** | Worker found a firing trigger for the rule within the last 30 min **and** the row matched the stored OpenObserve records | Exchange: HTTP 202 `"evidence_verified": true` (verification is synchronous there) |
| **AI triage completed** | Console `STATUS: SIEM07 AI TRIAGE PASS ...` and a new JSON file in `Week-2\Evidence\SIEM-OpenObserve\` | Exchange: `SIEM_EXCHANGE_005_<id>_AI_Triage.json`; `_PENDING.json` while running; `_AI_FAILED_<time>.json` on failure |
| QA status | `SCHEMA_PASS_HUMAN_REVIEW_REQUIRED` or `REVIEW_REQUIRED` (missing fields, unsupported claim, bad severity, field mismatch) | Exchange reports are always `REVIEW_REQUIRED` |
| **Human validation required** | `"human_validation_required": true` in every report | Always. A report is a draft for an analyst |

## Evidence verification (what is actually established)

| Rule | Verified against OpenObserve | Not established |
|---|---|---|
| Web 001 | Request count for `src_ip` and minute | Exact trigger-to-row link |
| SSH 002 | `COUNT(*)` of failed passwords for IP and minute equals the webhook count; samples grounded in the group | Successful login, a year or timezone (source has none) |
| Malware 003 | ProcessGuid aggregate (executions, DNS, connections) equals the webhook; Local-Temp EXE; source records | Infection, C2 or exfiltration |
| XSS 004 | Stored record with the same `transaction_id` + `source_ip` (dataset `xss`, historical replay); the record must contain the rule's XSS markers; every other webhook field is compared (`exact` / `equal_after_template_unescape` / `mismatch`, and a mismatch forces `REVIEW_REQUIRED`); status-aware HTTP limitation | Browser execution or successful exploitation; trigger-to-row link |
| Exchange 005 | Each webhook row must match a stored record on host, record number and timestamps, with an **identical message**; duplicates removed | Export completion, file creation, web-shell deployment |

Untrusted fields: unknown webhook keys are dropped (Malware, XSS). The AI prompt carries the evidence only as a JSON block, under an instruction to treat it as data. The AI output is only stored, never acted upon.

## Evidence locations

- Reports: `Week-2\Evidence\SIEM-OpenObserve\` (`SIEM05_Auto_Alert_AI_Triage_*`, `SIEM06_Auth_002_*`, `SIEM06_Mal_003_*`, `SIEM07_XSS_004_*`, `SIEM_EXCHANGE_005_*`). Files are created with exclusive-create and are never overwritten.
- SIEM07 still writes SSH and Malware reports with the `SIEM06_` prefix, so restarts recognise them as duplicates across SIEM06 and SIEM07.

## Testing (offline, safe)

```powershell
cd D:\Desktop\DEPI-P5-OFFICIAL
python -B Week-2\Integrations\SIEM-OpenObserve\tests\test_week2_receivers.py
python -B Week-2\Integrations\SIEM-OpenObserve\SIEM07_XSS_Receiver_Candidate.py --self-test
python -B Week-2\Integrations\SIEM-OpenObserve\SIEM06_Multi_Alert_Receiver.py --self-test
```

The suite mocks OpenObserve and Ollama, blocks all network access, never reads Credential Manager, writes only to a temporary folder, and fails if any file under `Week-2\Evidence`, `Week-2\Data` or the receiver sources changes. It also checks that every report keeps the fields the Week-3 Orchestrator and SOAR read (`event_id`, alert rule, `ai_triage`, `evidence`/`correlation`, an accepted `qa_status`, `human_validation_required: true`).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `STARTUP FAILED: Saved secrets not found` | Run `--setup-credentials` |
| `OSError ... 10048` / address in use | Another receiver already holds 8765 (or 8766). Run only one of SIEM05/06/07 |
| `JOB FAILED ... No recent real firing trigger` | No firing trigger for that rule in the last 30 minutes, so no report is written (by design) |
| `JOB FAILED ... mismatch` | The webhook row does not match the stored records, so it is rejected (by design) |
| Exchange `ai_queue_unavailable` (503) | Two Exchange analyses already running, or the evidence folder is not writable |
| Exchange alert rejected `wrong_alert_rule` | See the known limitation below |

## Known limitations

- **Exchange destination template:** `DEPI_SOC_EXCHANGE_005_Structured` currently sends a notification card (`title`, `body`, `fields`), and the alert's row template carries no event fields. A live Exchange notification from the current configuration is therefore rejected (`422`) and creates no evidence. The receiver already accepts the DEPI string-template shape; the matching OpenObserve change is prepared, not applied (`WEEK2_LIVE_VALIDATION_RUNBOOK.md` §9.1).
- The trigger check is rule-level (a firing trigger for the rule in the last 30 minutes), not a row-level join.
- All datasets are historical lab replays.
- Shutdown drops queued, unprocessed alerts (in-memory queue).
- The receivers listen on localhost only, over plain HTTP. They are protected by the shared header key, with no per-request signing or replay protection.
