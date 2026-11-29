# Week-2 Live Validation Runbook (project owner)

**Status of everything in this runbook: LIVE NOT TESTED · OWNER ACTION REQUIRED.** Offline status is in `WEEK2_FINAL_STATUS.md`.

All commands are PowerShell on the lab PC, run from `D:\Desktop\DEPI-P5-OFFICIAL\Week-2` unless a step says otherwise. Nothing here prints a password, key or header. Do not run `--setup-credentials`: the existing credentials stay as they are.

## 0. Read this first

Three facts decide how live testing works:

1. **Alerts fire only on recent events.** Each rule queries events whose OpenObserve `_timestamp` falls inside its lookback window. The replay data already in OpenObserve is older than that. The server log since 2026-11-28 18:37Z shows every evaluation as "Alert conditions not satisfied", with no notification sent. **To fire a rule you must ingest replay events with a current `_timestamp`.** That writes new events to an OpenObserve stream (an owner action).
2. **The receivers verify evidence against the last 7 days** of OpenObserve data, so a *new* event can only be verified after fresh replay events exist. SIEM07's startup/`--check` stream-readiness check only confirms that each stream holds data (any age up to 3,650 days), so it passes on the historical datasets. The 30-minute trigger window is unchanged.
3. **What a test produces depends on the event identity:**

| Rule | Event identity uses | After a correct one-time replay |
|---|---|---|
| Web 001 | rule, source IP, original minute, request count | Same ID as the recorded report: **duplicate**, no AI, no new file |
| SSH 002 | rule, stream, source IP, original minute, failed attempts | **duplicate** |
| Malware 003 | rule, stream, process GUID, three counts | **duplicate** |
| XSS 004 | rule, stream, transaction ID | The 3 recorded transactions are **duplicates**; any other transaction in the alert rows is **new: AI triage and a new evidence file** |
| Exchange 005 | host, record number, source time and **stored `_timestamp`** of the verified events | Always **new** after a replay (new `_timestamp`): AI triage and a new evidence file |

So there are two kinds of live test. Keep them separate when recording results:
- **Delivery validation:** OpenObserve → webhook → key, payload, deduplication. Recorded events are recognised as duplicates; no AI call and no new evidence.
- **New AI triage:** a new event is verified against OpenObserve, Mistral runs, and a write-once report appears in `Evidence\SIEM-OpenObserve`. Week-3 will consume that report. Approve each one separately.

Ingest each replay **exactly once** per test window. A second ingestion inside the lookback doubles the counts, which produces a new event ID and therefore a new AI report.

Only one receiver may use port 8765: use **SIEM07** (Web, SSH, Malware, XSS). Exchange uses **8766**.

## 1. OpenObserve isolated-instance verification (read-only)

```powershell
.\Infrastructure\OpenObserve\Verify-OpenObserve.ps1
```

Expected:
- all checks PASS: process from `bin\`, port 5080 owned by it, `/healthz` 200, new `data\db` in use, original data untouched (411 files, 0 changed), original executable hash `560FB664…4500`;
- **except** "server version (/config)", which is a known probe limitation. The server log shows v1.1.2.

**Stop if:** the process is not running from `Week-2\Infrastructure\OpenObserve\bin`, or a second OpenObserve is running.

## 2. Ollama preflight (read-only)

```powershell
(Invoke-RestMethod http://127.0.0.1:11434/api/tags).models.name
```

Expected: the list contains `mistral:7b-instruct-v0.3-q4_K_S`. Needed only for new-AI-triage tests.

## 3. Credential readiness (names only, no values)

```powershell
cmdkey /list | Select-String 'DEPI-P5/SIEM05/'
```

Expected: two targets, `DEPI-P5/SIEM05/OpenObserve` and `DEPI-P5/SIEM05/Webhook`. `cmdkey /list` never shows passwords.

## 4. Port and duplicate-receiver checks

```powershell
Get-NetTCPConnection -State Listen -LocalPort 8765,8766 -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
  Where-Object CommandLine -match 'SIEM0[567]_|SIEM_EXCHANGE_005' | Select-Object ProcessId, CommandLine
```

Expected: no output from either command.

## 5. Baseline before any live action

```powershell
python -B .\Integrations\SIEM-OpenObserve\tests\test_week2_receivers.py      # expect: Ran 68 tests ... OK
$base = "$env:TEMP\w2_live_$(Get-Date -Format yyyyMMddTHHmmss)"; New-Item -ItemType Directory $base | Out-Null
Get-ChildItem .\Evidence\SIEM-OpenObserve -File | Get-FileHash | Export-Csv "$base\evidence_before.csv" -NoTypeInformation
Get-ChildItem ..\Week-3, ..\Week-4 -Recurse -File -Exclude *.pyc | Get-FileHash | Export-Csv "$base\w3w4_before.csv" -NoTypeInformation
```

## 6. Alert scheduler strategy (owner decision)

The scheduler is active and must not be paused by anyone but you.

- **A. Recommended: leave the scheduler and all rules as they are.** With no recent events nothing fires, so control testing by ingestion: ingest one rule's replay, wait for its evaluation (observed cadence is about 10 minutes; check each rule's period and lookback in the UI), record, then move on.
- **B. Disable the rules not under test** in the UI, if you want strict isolation. This is a configuration change: record each rule's state first and re-enable it afterwards.

Before each ingestion, open the rule in the UI and confirm with **SQL Preview** that the query matches the replay inside its lookback. The destination's generic **Test** button does not prove structured delivery.

## 7. Receiver startup

**Window 1, SIEM07 (port 8765):**
```powershell
cd D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Integrations\SIEM-OpenObserve
python -B .\SIEM07_XSS_Receiver_Candidate.py --self-test   # offline; expect "...LOCAL CONTRACT TESTS PASS"
python -B .\SIEM07_XSS_Receiver_Candidate.py --check       # read-only: credentials, streams (data present), Ollama
python -B .\SIEM07_XSS_Receiver_Candidate.py               # expect: STATUS: SIEM07 RECEIVER LISTENING http://127.0.0.1:8765/depi-alerts
```
Expected: `STATUS: SIEM07 CREDENTIALS + WEB/SSH/MALWARE/XSS STREAMS + OLLAMA PASS`. A stream with no data at all still fails, by design.

**Window 2, Exchange (port 8766), only for section 9:**
```powershell
python -B .\SIEM_EXCHANGE_005_AI_Receiver.py --check       # read-only; finds no exports until fresh Exchange events exist
python -B .\SIEM_EXCHANGE_005_AI_Receiver.py               # expect: STATUS: EXCHANGE 005 RECEIVER LISTENING http://127.0.0.1:8766/depi-exchange-alerts
```

## 8. SIEM07 test sequence (Web → SSH → Malware → XSS)

**Replay sources:** the files below are only read. For files that carry a historical `_timestamp`, a temporary copy without that field is made in `%TEMP%`, so OpenObserve assigns the ingestion time.

| # | Rule / stream | Replay source | How to ingest | Expected |
|---|---|---|---|---|
| L1 | Web 001 / `depi_web_access` | External `D:\organization-x.zip` (SHA256 `1429caba…631f`, 3,872 records) | `python -B .\Integrations\SIEM-OpenObserve\SIEM02_Web_Ingest_v2.py --check`, then `--upload` (asks for OpenObserve login and the word UPLOAD; sets no `_timestamp`) | Duplicate of `469dc3de…` |
| L2 | SSH 002 / `depi_auth_logs` | `Data\SIEM-BruteForce-SSH\SIEM_AUTH_002_OpenSSH_2k_INGEST_FIXED.json` (2,000 records, no `_timestamp`) | Ingest the file as is (helper below) | Duplicate of `a823d14b…` |
| L3 | Malware 003 / `depi_malware_sysmon` | `Data\SIEM-Malware-Amadey\SIEM_MAL_003_Sysmon_231_INGEST.json` (231 records, has `_timestamp`) | Temporary copy without `_timestamp` (helper below) | Duplicate of `e05ccfe8…` |
| L4 | XSS 004 / `depi_web_xss` | `Data\Real-Datasets\Web-Attacks\WEB-004-XSS\SIEM07_WEB_004_XSS_Sample.json` (70 records, has `_timestamp`) | Temporary copy without `_timestamp` | Recorded transactions are duplicates. **Any other transaction in the (max 3) alert rows creates new AI triage and a new file: approve separately** |

The OpenObserve logs from the original ingestions are not in the repository, so their method is not recorded. The helper below uses the same `_json` endpoint that `SIEM02_Web_Ingest_v2.py` uses. Run it once per file; it prints no credentials.

```powershell
function Send-Replay([string]$File, [string]$Stream, [switch]$FreshTimestamp) {
  $rows = Get-Content $File -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($FreshTimestamp) { $rows = $rows | Select-Object -Property * -ExcludeProperty _timestamp }
  $tmp = Join-Path $env:TEMP ("replay_" + $Stream + "_" + (Get-Date -Format yyyyMMddTHHmmss) + ".json")
  # temporary copy, UTF-8 without BOM; the original file is untouched
  [IO.File]::WriteAllText($tmp, (ConvertTo-Json @($rows) -Depth 20), (New-Object Text.UTF8Encoding $false))
  $c = Get-Credential -Message 'OpenObserve login (not stored, not printed)'
  $h = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
          $c.UserName + ':' + $c.GetNetworkCredential().Password)) }
  try { Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5080/api/default/$Stream/_json" `
          -Headers $h -ContentType 'application/json' -InFile $tmp }
  finally { Remove-Variable h, c -ErrorAction SilentlyContinue }
  "Temporary copy: $tmp"
}
# L2: Send-Replay .\Data\SIEM-BruteForce-SSH\SIEM_AUTH_002_OpenSSH_2k_INGEST_FIXED.json depi_auth_logs
# L3: Send-Replay .\Data\SIEM-Malware-Amadey\SIEM_MAL_003_Sysmon_231_INGEST.json depi_malware_sysmon -FreshTimestamp
# L4: Send-Replay .\Data\Real-Datasets\Web-Attacks\WEB-004-XSS\SIEM07_WEB_004_XSS_Sample.json depi_web_xss -FreshTimestamp
```

**For each step:**
1. Ingest the replay.
2. Wait for the rule's next evaluation. OpenObserve should record a `firing` trigger for the rule.
3. **Duplicate outcome:** the receiver answers `200 {"status":"duplicate"}` and prints nothing. Confirm in the rule's alert history that a notification was sent, and confirm that no new file appeared (section 11).
4. **New outcome:** the receiver answers `202 {"status":"queued","queued":n}`. It then prints `STATUS: SIEM07 AI TRIAGE PASS | rule=… | verified=… | QA=… | <path>` or `STATUS: SIEM07 JOB FAILED | …`. A 202 means *queued*, not processed.
5. Record the result in section 14.

## 9. Exchange 005 test sequence (needs the template decision)

### 9.1 Proposed OpenObserve change (exact; you apply it, not the review)

**Before changing anything:** export the alert `SIEM_EXCHANGE_005_SUSPICIOUS_MAILBOX_EXPORT` from the UI. Also copy the current text of its row template and the destination's template name (`DEPI_SOC_EXCHANGE_005_Structured`) to a file outside the project. Do not change the destination URL, method or headers.

a. **New template** `DEPI_SOC_EXCHANGE_005_Custom` (Templates → Add → Custom, type Webhook/HTTP), with this body (same pattern as the working `DEPI_SOC_Structured` / `DEPI_SOC_XSS_Structured`):
```json
{
  "alert_name": "{alert_name}",
  "stream_name": "{stream_name}",
  "rows": "{rows:5}"
}
```
b. **Destination** `DEPI_SOC_EXCHANGE_005_Webhook`: change only *Template* to `DEPI_SOC_EXCHANGE_005_Custom`.
c. **Alert** `SIEM_EXCHANGE_005_SUSPICIOUS_MAILBOX_EXPORT`: replace only the *row template* with the following. Query, schedule, threshold and destination stay unchanged.
```json
{
  "_timestamp": "{_timestamp}",
  "timestamp_source": "{timestamp_source}",
  "host": "{host}",
  "command": "{command}",
  "record_number": "{record_number}",
  "suspicious_export": "{suspicious_export}",
  "message": "{message}"
}
```

**Rollback:**
1. Set the destination's template back to `DEPI_SOC_EXCHANGE_005_Structured`.
2. Paste the saved row template back into the alert (or re-import the exported alert).
3. Leave `DEPI_SOC_EXCHANGE_005_Custom` unused, or delete it.

The receiver change does not need rolling back: it still accepts the original shape.

### 9.2 Rendering assumptions: LIVE VERIFICATION REQUIRED

| Assumption | Offline evidence | If wrong |
|---|---|---|
| String values are sent as text with `'` escaped as `\'` | Model reproduces all 3 recorded XSS webhooks exactly | – |
| `{suspicious_export}` renders a boolean as `true` | Not observable offline | `422 evidence_validation_failed`; no evidence written |
| `{record_number}` and `{_timestamp}` render as plain digits (no separators or date format) | Not observable offline | `422 evidence_validation_failed`; no evidence written |
| `{rows:5}` sends at most 5 rows as JSON text | Same construct works for XSS (`{rows:3}`) | `422 invalid_payload` |

### 9.3 Run

1. Start the Exchange receiver (section 7, window 2).
2. Ingest a fresh-timestamp copy of the replay that was originally ingested (`Data\Exchange\SIEM_EXCHANGE_005_Replay_FINAL.json`, 8 events, 2 suspicious):
   `Send-Replay .\Data\Exchange\SIEM_EXCHANGE_005_Replay_FINAL.json depi_exchange_events -FreshTimestamp`
3. **This always creates new AI triage and a new evidence file**, because the identity includes the new `_timestamp`. Approve it before step 2.
4. **Expected receiver output:**
   - `STATUS: EXCHANGE 005 EVIDENCE VERIFIED | MATCHED=2 | UNIQUE=2 | DUPLICATES=0`;
   - HTTP `202` with `"status":"accepted"`, `"evidence_verified":true`, `"ai_status":"queued"`, `"ai_triage_completed":false`;
   - then a report `Evidence\SIEM-OpenObserve\SIEM_EXCHANGE_005_<event_id>_AI_Triage.json`. While AI runs a `_PENDING.json` exists; on AI failure it becomes `_AI_FAILED_<time>.json`. Neither is read by Week-3.
5. **Validation checklist:**
   - [ ] the report's `correlation.message_agreement` is `["equal_after_template_unescape"]` (or `["exact"]`);
   - [ ] `correlation.verified_evidence` has 2 events, matching record numbers and hosts of the replay;
   - [ ] `human_validation_required: true`;
   - [ ] `qa_status` is `SCHEMA_PASS_HUMAN_REVIEW_REQUIRED` or `REVIEW_REQUIRED`;
   - [ ] the next evaluation of the same events answers `ai_status: already_completed` (no second report);
   - [ ] the current card template, if still active, would have been answered `422 wrong_alert_rule` (expected before the change).

## 10. Expected HTTP responses

| Response | SIEM07 (8765) | Exchange (8766) | Meaning |
|---|---|---|---|
| 202 | `{"status":"queued","queued":n[,"not_queued":m]}` | `{"status":"accepted",…,"ai_status":"queued"/"already_queued"/"already_completed"}` | Accepted for processing (**not** proof of AI completion) |
| 200 | `{"status":"duplicate"}` | – | All rows already processed or pending |
| 401 | `unauthorized` | `unauthorized` | Wrong or missing `X-DEPI-Webhook-Key` |
| 413 / 400 | `invalid_body_size` / `invalid_length` | `invalid_body_size` / `invalid_content_length` | Size limits (64 KiB) |
| 415 | `invalid_content_type` | `invalid_content_type` | Not `application/json` |
| 422 | `invalid_payload` | `invalid_payload`, `invalid_json` (400), `wrong_alert_rule`, `wrong_stream`, `evidence_validation_failed` | Rejected; nothing written |
| 503 | `queue_full` | `receiver_not_configured`, `evidence_verification_unavailable`, `ai_queue_unavailable` | Temporary; OpenObserve re-sends later |

## 11. Expected evidence outputs and SHA256 verification

| Rule | New report file (write-once, never overwritten) |
|---|---|
| Web 001 | `SIEM05_Auto_Alert_AI_Triage_<first 18 of event_id>.json` |
| SSH 002 | `SIEM06_Auth_002_AI_Triage_<18>.json` (SIEM06 prefix kept on purpose) |
| Malware 003 | `SIEM06_Mal_003_AI_Triage_<18>.json` |
| XSS 004 | `SIEM07_XSS_004_AI_Triage_<18>.json` |
| Exchange 005 | `SIEM_EXCHANGE_005_<20-hex event_id>_AI_Triage.json` |

```powershell
Get-ChildItem .\Evidence\SIEM-OpenObserve -File | Get-FileHash | Export-Csv "$base\evidence_after.csv" -NoTypeInformation
Compare-Object (Import-Csv "$base\evidence_before.csv") (Import-Csv "$base\evidence_after.csv") -Property Path, Hash
```

Expected:
- **Duplicate-only tests:** no difference.
- **New-AI tests:** only new paths (`=>`). **No existing path may change its hash.**

## 12. Duplicate-event behaviour

- SIEM07 rebuilds its "done" set at start-up from the `event_id` inside every existing report. A recorded event is answered `200 duplicate` before any OpenObserve query or AI call.
- A duplicate inside one notification is skipped and counted in `not_queued`.
- Exchange: an existing `_AI_Triage.json` gives `already_completed`, and an existing `_PENDING.json` gives `already_queued`. An `_AI_FAILED_` file allows a retry.
- Reports are opened with exclusive create, so an existing file is never overwritten.

## 13. Cleanup and shutdown

1. Press **Ctrl+C** in each receiver window. Expect `STATUS: SIEM07 STOPPED` and `STATUS: EXCHANGE 005 RECEIVER STOPPED`. Queued, unprocessed jobs are dropped, and OpenObserve re-sends them on a later evaluation.
2. Re-run section 4: no listener on 8765/8766, no receiver process.
3. Delete only the temporary copies: `Remove-Item $env:TEMP\replay_*.json`.
4. The ingested replay events remain in OpenObserve. Do not delete streams or data.
5. If you used strategy B, re-enable the rules exactly as recorded.
6. If the Exchange change is rejected after testing, apply the rollback (9.1).

## 14. Post-test Week-3 / Week-4 integrity

```powershell
python -B .\Integrations\SIEM-OpenObserve\tests\test_week2_receivers.py           # expect 68/68 OK
Get-ChildItem ..\Week-3, ..\Week-4 -Recurse -File -Exclude *.pyc | Get-FileHash | Export-Csv "$base\w3w4_after.csv" -NoTypeInformation
Compare-Object (Import-Csv "$base\w3w4_before.csv") (Import-Csv "$base\w3w4_after.csv") -Property Path, Hash   # expect: no output
cd ..\Week-4\Dashboard-V2; python -B Tests\test_week3_integration.py                # read-only; expect 26/26 OK
Get-FileHash ..\..\Week-3\Scenario-Orchestrator\Runs\Orchestration\ORCH-20261128T024937Z-e200e196\Runs\Playbooks\PB-RUN-364d301b74b1\INC-20261128-A1EA21D1_playbook.json
# expect 691EA54666B83CA4C61ACDED7D1855FF170F70B2577795C7317494410887797D (completes the receipt check for INC-20261128-A1EA21D1)
```

- **Do not run the Week-3 Orchestrator** over the real evidence folder. It would create a new run with new incident IDs for every file, and it calls Ollama.
- **Do not run the SOAR dispatcher** as part of Week-2 testing. Feeding new Week-2 evidence into Week-3 is a separate Week-3 operation.

**Result record (one row per test):**

| Test ID | Original event ID | Rule | Receiver | HTTP result | AI triage result | Evidence path | Evidence SHA256 | QA status | Human review | Final result |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | | | SIEM07 | | | | | | | |
