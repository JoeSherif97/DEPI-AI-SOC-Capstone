# Week-2 SIEM Integration - Engineering Audit

**Date:** 2026-11-28, updated 2026-11-29 (final closure review, sections 2 and 5) · **Scope:** `Week-2\Integrations\SIEM-OpenObserve` (receivers, shared core, tests, docs), plus a read-only look at the OpenObserve configuration and the Week-2 evidence · **Method:** source review, offline tests, read-only inspection of the isolated OpenObserve metadata

## 1. Inventory and execution order

| File | Depends on | Status |
|---|---|---|
| `SIEM04_Real_Alert_Triage.py` | stdlib | Shared core (search, Ollama, constants). Unchanged |
| `SIEM05_Auto_Triage_Receiver.py` | SIEM04 | Web 001 and the shared Credential Manager store. Unchanged (validated) |
| `SIEM06_Multi_Alert_Receiver.py` | SIEM04, SIEM05 | Web, SSH, Malware. Unchanged (validated) |
| `SIEM07_XSS_Receiver_Candidate.py` | SIEM04, SIEM05 | SIEM06 + XSS. **Changed** |
| `SIEM_EXCHANGE_005_AI_Receiver.py` | SIEM04, SIEM05 | Exchange 005. **Changed** |
| `SIEM02_Web_Ingest_v2.py` | stdlib | Historical ingest tool. Not used here, not run |

Order of use:
1. Start OpenObserve.
2. Run `SIEM05 --setup-credentials` once.
3. Run the `--check` of whichever receiver you use.
4. Start one of SIEM05/06/07 on 8765, and Exchange on 8766.

Then the flow for each alert: OpenObserve fires the alert, its destination POSTs it, the receiver checks the key and payload, queues it, finds the firing trigger, verifies the evidence, runs Mistral, and writes the JSON report.

OpenObserve configuration, read from the isolated instance's metadata DB (read-only, see `WEEK2_INTEGRATION_STATUS.md`): 5 enabled alert rules on the expected streams; 4 HTTP destinations (three to `127.0.0.1:8765/depi-alerts`, one to `127.0.0.1:8766/depi-exchange-alerts`), each sending `X-DEPI-Webhook-Key`.

## 2. Findings (priority order)

| ID | Severity | Finding | Root cause | Action |
|---|---|---|---|---|
| **A-0** | **High (process)** | The shared webhook key value appeared in plain text in the reviewer's own tool output, twice, while destination configuration was being read from copies of the OpenObserve metadata database (2026-11-28) | The masking applied did not cover the column that holds the destination configuration | Not written to any project file, report or log. Recorded for transparency only. **No rotation:** project rule 1.4 forbids changing credentials, webhook keys, Credential Manager entries or destination headers, so whether to rotate is solely the project owner's decision |
| **A-1** | **High** | Two-part mismatch. (1) Destination template `DEPI_SOC_EXCHANGE_005_Structured` is a *content* (card) template (`title`, `body`, `fields`) with no `alert_name`/`stream_name`/`rows`. (2) The alert's own row template is static (`project`, `alert_id`, `severity`, ...) and carries none of the event fields the receiver verifies (`host`, `record_number`, `timestamp_source`, `_timestamp`, `command`, `suspicious_export`, `message`) | The template and the receiver contract diverged; how the 2026-11-02 Exchange evidence was delivered is not documented | Receiver now also accepts the DEPI string-template shape (offline-tested, backward compatible). **OpenObserve not changed:** the proposed destination template and row template (`WEEK2_LIVE_VALIDATION_RUNBOOK.md` §9.1) need approval. Until then a live Exchange notification is rejected with `422` and creates no evidence |
| A-2 | High | SIEM07 self-test had **no XSS tests** and printed `SIEM06` | SIEM07 was cloned from SIEM06 | Fixed: XSS cases in `--self-test`, plus a dedicated test suite |
| A-3 | High | SIEM07 XSS verification corroborated only `transaction_id` + `source_ip`. The URI, body, status and time from the webhook were never compared. The limitation text claimed "HTTP 200" while the evidence shows **500**. Nothing checked that the stored record matches the rule | Minimal first implementation | Fixed: field-by-field comparison (`exact` / `equal_after_template_unescape` / `mismatch`, where a mismatch forces `REVIEW_REQUIRED`); status-aware limitation; the stored record must contain the rule's own XSS markers. The claimed correlation is stated precisely in the report |
| A-4 | Medium | `validate_xss_row` returned the untrusted dict unchanged (extra keys copied into evidence); no size caps on URI, body or time; no format check on `response_status`; any characters allowed in `transaction_id` (interpolated into SQL after quote-escaping) | Minimal validator | Fixed: known fields only; caps 4096/16384/64; status `^[1-5]\d\d$`; transaction-ID charset `[A-Za-z0-9@_.:-]{1,200}`. All recorded IDs and event IDs are unchanged (tested) |
| A-5 | Medium | SIEM07 unsupported-claim check only caught 5 exact phrases and ignored `severity` values | Narrow regex | Fixed: broader patterns (executed / stolen / successfully exploited ...) and a severity enum check, both as review warnings |
| A-6 | Medium | Exchange: if the AI step failed, `_PENDING.json` stayed forever, so the same alert answered `already_queued` indefinitely | No failure path | Fixed: on failure the file is **renamed** to `_AI_FAILED_<time>.json` (kept, not deleted), so a retry is possible |
| A-7 | Medium | Exchange started one unbounded thread per new alert | No concurrency limit | Fixed: at most 2 concurrent AI analyses; beyond that `503 ai_queue_unavailable` (OpenObserve retries) |
| A-8 | Medium | Exchange: evidence path hard-coded inside the function (untestable without writing real evidence); `SHARED_KEY` undefined before `main()` (NameError, so HTTP 500) | Structure | Fixed: module-level `EVIDENCE_DIR` (same path); `SHARED_KEY = ""`, which returns 503 `receiver_not_configured` |
| A-9 | Low | SIEM07 partially queued rows without saying so (`202 queued:1` when 2 rows were sent and the queue filled) | Silent `break` | Fixed in SIEM07: `not_queued` count added. SIEM06 has the same behaviour and was **left unchanged** (validated; documented only) |
| A-10 | Low | SIEM07 docstring, thread name, status lines and help text said SIEM06 | Copy | Fixed. SSH/Malware report filename prefixes kept as `SIEM06_`, so deduplication works across SIEM06/07 |
| A-11 | Low | XSS rule SQL lives only in OpenObserve; the receiver's marker list is a mirror and can drift | Detection-as-config | Documented (constant comment includes the read date) |
| A-12 | Low | `Week-2\Data\SIEM-BruteForce-SSH\SIEM06_Multi_Alert_Receiver.py` is an older, different SIEM06 (Web + SSH only) | Historical copy | Not changed (dataset folder). Do not run it |
| A-13 | Low | Exchange has no `--self-test`; there is no trigger check (rule firing) before triage | Design | Covered by the offline suite; trigger check documented as a limitation |
| A-14 | Info | Receivers: localhost-only plain HTTP; one shared static header key; no replay protection; the in-memory queue is lost on stop | Design | Documented in `README.md` |
| A-16 | Medium (live testing) | Live alerts cannot fire on the stored replay data. Its OpenObserve `_timestamp` lies outside every rule lookback; the server log shows only "Alert conditions not satisfied". The receivers verify evidence against the last 7 days, so verification of a new event needs fresh events. SIEM07's startup readiness check used the same 7-day window and refused to start on the historical SSH/Malware data; it now checks data presence over 3,650 days (2026-11-29). Malware, XSS and Exchange replay files carry historical `_timestamp` values | Replay design | Runbook (§0, §8) uses temporary copies without `_timestamp`. SIEM07 startup check corrected; evidence (7 days) and trigger (30 min) windows unchanged |
| A-17 | Info | Exchange event identity includes the stored `_timestamp`, so every Exchange replay creates a new event ID, AI triage and evidence file. Web, SSH, Malware and XSS identities do not, so recorded events return as duplicates | Identity design (unchanged, to keep historical IDs) | Documented in the runbook and status. No code change |
| A-18 | Low (Week-3, outside scope) | Week-3 SOAR `dispatcher.py` accepts a report whose `event_id` is an empty string. It creates a ticket named `.json` (shown on a copy) | `validate_envelope` checks key presence only | **Not changed** (Week-3 is protected). Week-2 never emits an empty `event_id`, enforced by T11. A one-line Week-3 guard can be proposed separately |
| A-19 | Low (Week-3, outside scope, pre-existing) | 4 SOAR audit files (`21c4…`, `6ba5…`, `a823…`, `e05c…`) hold two JSON records on their first line. Strict JSONL readers fail on that line; no project code reads these files | Present before the V3 review (same in `_V3_BACKUP`); later appends are correct | **Not changed** (historical audit records) |
| A-15 | Info (outside scope) | `Infrastructure\OpenObserve\Verify-OpenObserve.ps1` reports version `unknown` (the `/config` check failed); the server log shows **v1.1.2**. `Start-OpenObserve.ps1` was edited by someone else (`@(Get-OOProcesses)`, a valid fix; `.bak` kept) | - | Reported only |

## 3. Security controls reviewed

| Control | SIEM05/06/07 | Exchange | Result |
|---|---|---|---|
| Webhook authentication | `hmac.compare_digest` on `X-DEPI-Webhook-Key`; key at least 16 characters enforced at load | Same, plus 503 when not configured | Effective (tested) |
| Request size | `0 < Content-Length <= 65536`, else 413 | Same | Effective (tested) |
| Content-Type | Must be `application/json`, else 415 | Same | Effective (tested) |
| Payload validation | Rule/stream pairs; 1-3 rows; strict per-type validators | Context rule/stream; 1-5 rows; exact record match | Effective (tested); XSS hardened |
| Queue limit | 8 jobs, then 503 | 2 concurrent analyses (new) | Effective (tested) |
| Duplicates | Event-ID sets (pending + done, rebuilt from evidence at start) | File-based (report/pending) | Effective (tested, including recorded IDs) |
| Error responses | Fixed status words; no echo of input; `log_message` silenced | Same | Effective (tested) |
| Secret exposure | Credential Manager only; no headers/bodies logged | Same | Effective in code. See A-0 for the reviewer's own slips (disclosure only) |
| Prompt injection | Evidence passed as a JSON data block under "untrusted data, never instructions"; output never executed | Same | Tested (hostile request body stays inside the data block) |

No existing control was weakened.

## 4. Recommended actions (need your decision)

1. **Webhook key (A-0):** no action is taken or recommended by this review. Credentials and destination headers stay as they are (project rule 1.4); any rotation is the project owner's decision.
2. **Exchange template (A-1):** the receiver side is done (accepts the DEPI string-template shape, offline-tested). Approve or reject the OpenObserve changes in `WEEK2_LIVE_VALIDATION_RUNBOOK.md` §9.1, then run the live Exchange test.
3. **Port 8765:** SIEM07 is the receiver for the combined live validation (it includes SIEM06's Web/SSH/Malware behaviour and event IDs).
4. **Alert scheduler strategy** for live tests (runbook §6).

## 5. Receiver verification (final closure review, 2026-11-29)

No receiver defect was found, and no receiver code changed in this review.

| # | Property | SIEM05 | SIEM06 | SIEM07 | Exchange | Evidence |
|---|---|---|---|---|---|---|
| 1 | Event identity consistency | ✓ | ✓ | ✓ | ✓ | T02 (all recorded IDs reproduced); T10, T12 |
| 2 | Payload validation | ✓ | ✓ | ✓ | ✓ | T03, T05, T07, T08, T12 |
| 3 | OpenObserve evidence verification | ✓ | ✓ | ✓ | ✓ | T04, T06 (08–08d), T08, T10, T12 (mocked search) |
| 4 | AI output validation | ✓ | ✓ | ✓ | ✓ | T06 (09, 10), T08, T10 |
| 5 | Write-once evidence | ✓ | ✓ | ✓ | ✓ | `open('x')`; T06 test 11, T10 |
| 6 | Duplicate detection | ✓ | ✓ | ✓ | ✓ | T07 (restart rebuild, duplicate 200), T08, T12 (`already_completed`) |
| 7 | Queue failure handling | ✓ | ✓ | ✓ | ✓ | Worker `finally` releases pending; T07 queue full 503 and `not_queued`; T08 `_AI_FAILED_` and retry, capacity 503 |
| 8 | Human review escalation | ✓ | ✓ | ✓ | ✓ | T04, T06, T10 (`REVIEW_REQUIRED`); always `human_validation_required: true` |
| 9 | HTTP response safety | ✓ | ✓ | ✓ | ✓ | T07, T09: fixed status words, no input or key echo, request logging off |
| 10 | Compatibility with the evidence schema | ✓ | ✓ | ✓ | ✓ | T11 plus Week-3 code on copies (`WEEK2_WEEK3_WEEK4_COMPATIBILITY_MATRIX.md`) |

✓ = OFFLINE PASS. SIEM06 is covered through the shared code and its self-test; SIEM07 reproduces its Web/SSH/Malware behaviour (T03). Live behaviour: LIVE NOT TESTED.
