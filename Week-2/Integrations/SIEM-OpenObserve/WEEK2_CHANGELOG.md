# Week-2 SIEM Integration - Changelog

## 2026-11-29 - SIEM07 startup correction (blocker fix)

- `SIEM07_XSS_Receiver_Candidate.py`:
  - **Problem:** the startup/`--check` stream-readiness check searched the last 7 days and refused to start on the historical SSH and Malware datasets.
  - **Fix:** it is now `check_stream_readiness()`, with a data-presence window of 3,650 days (`STARTUP_PRESENCE_DAYS`).
  - **Unchanged:** evidence verification (7 days), the trigger check (30 minutes), event IDs and the HTTP behaviour.
- `tests\test_week2_receivers.py`:
  - **New T13** (5 tests): readiness passes on historical data and still fails on an empty stream; the `--check` path uses it; historical records still fail the 7-day verification; the 30-minute trigger window is unchanged.
  - **T11 race fixed:** it now waits for the Exchange `_PENDING` marker to be removed before reading the report. That made it pass 15/15 repeated runs.
  - 63 → 68 tests.
- Docs: test counts and the `--check` description (runbook, README, final status, test results, audit A-16, Testing Guide).

Previous versions: `Week-2\_BACKUP_W2ENG4_20261129T000400Z\` (see `SHA256SUMS.txt`).

## 2026-11-29 - Final closure (offline, documentation only)

No code, test, OpenObserve, credential, evidence, Week-3 or Week-4 change. All suites re-run (see `WEEK2_TEST_RESULTS.md`).

### Added
- `Week-2\Reports\OPENOBSERVE_ISOLATED_MIGRATION_REPORT.md`: compiled from the migration logs and verification records.
- `WEEK2_FINAL_STATUS.md`: the closure report.
- `WEEK2_LIVE_VALIDATION_RUNBOOK.md`: the owner's live procedure. It is now the single home of the exact Exchange OpenObserve change, its rollback and its checklist.

### Updated
- `WEEK2_INTEGRATION_STATUS.md`:
  - status labels;
  - live plan and exact Exchange configuration moved to the runbook (no duplication);
  - corrected expectation: every Exchange replay creates a new event, because its identity includes the stored `_timestamp`.
- `WEEK2_ENGINEERING_AUDIT.md`: findings A-16 to A-19; receiver verification table (§5).
- `WEEK2_TEST_RESULTS.md`: 2026-11-29 run, Week-3/Week-4 negative checks, `INC-20261128-A1EA21D1` receipt verification.
- `README.md`: `--check` reach and 7-day window; runbook pointer.
- `Week-2\Documentation\WEEK2_WEEK3_WEEK4_COMPATIBILITY_MATRIX.md`: 2026-11-29 checks; live-testing rule for Exchange.

Previous versions: `Week-2\_BACKUP_W2ENG3_20261128T232200Z\` (see `SHA256SUMS.txt`).

## 2026-11-28 - Offline stage 2 (tests, Exchange mapping, Week-3/4 compatibility)

Unchanged: OpenObserve (configuration, destinations, credentials, data), SIEM04, SIEM05, SIEM06, SIEM07, all evidence, datasets and incident IDs, and every Week-3 and Week-4 file.

### Changed: `SIEM_EXCHANGE_005_AI_Receiver.py` (A-1, receiver side only)
- `correlate_exchange_alert` also accepts the DEPI string-template shape: top-level `alert_name`/`stream_name` and `rows` as JSON text. This is the same pattern as `DEPI_SOC_Structured` and `DEPI_SOC_XSS_Structured`.
- In that shape only, the flag `"true"` is accepted and messages are also compared after undoing the template's `\'` quote escaping. Matching is still against the stored OpenObserve records.
- The original `context` + list shape behaves exactly as before.
- Adds `message_agreement` to the correlation (additive). Event IDs are unchanged.

### Changed: `tests\test_week2_receivers.py` (additive, 48 → 63 tests)
- T10: SIEM05 Web 001 evidence verification and report contract.
- T11: the input contract read by the Week-3 Orchestrator and SOAR (rules copied from their source, not imported).
- T12: Exchange template mapping with offline fixtures, including a rendering model calibrated on the 3 recorded XSS webhooks.
- The T09 HTTP helpers moved into a shared base class; the T09 tests themselves are unchanged.

### Added
- `Week-2\Documentation\WEEK2_WEEK3_WEEK4_COMPATIBILITY_MATRIX.md`.

### Documentation
- `WEEK2_ENGINEERING_AUDIT.md`: A-0 is disclosure only. The rotation recommendation is withdrawn (project rule 1.4 forbids changing credentials). A-1 now records the two-part mismatch.
- `WEEK2_INTEGRATION_STATUS.md`: current status, live plan (no rotation step), proposed Exchange configuration (section 7), compatibility results.
- `WEEK2_TEST_RESULTS.md`: current results.
- `README.md`: test count, Week-3 contract note, Exchange limitation.
- `Week-2\Documentation\Week-2-Testing-Guide.md`: SIEM07 row cites 63/63.

Previous versions of all modified files: `Week-2\_BACKUP_W2ENG2_20261128T192700Z\` (see `SHA256SUMS.txt`).

## 2026-11-28 - Engineering validation

Unchanged: SIEM04, SIEM05, SIEM06, SIEM02, all OpenObserve data, rules, destinations and the executable, all evidence and datasets, all historical reports.

### Changed: `SIEM07_XSS_Receiver_Candidate.py` (audit A-2 to A-5, A-9, A-10)
- XSS validator:
  - returns only the 8 known fields;
  - size caps (URI 4096, body 16384, time 64);
  - `response_status` must be `^[1-5]\d\d$`;
  - transaction-ID charset `[A-Za-z0-9@_.:-]{1,200}`;
  - IP length ≤ 45.
- XSS evidence:
  - per-field comparison of URI, body, status and time against the stored record (`exact` / `equal_after_template_unescape` / `mismatch`);
  - the stored record must contain the rule's XSS markers;
  - limitation text follows the observed status (no longer a fixed "HTTP 200");
  - new report fields `webhook_field_agreement`, `rule_condition_markers_in_record`, `observed_response_status`, `correlation_method`, `correlation_limitations`.
- AI checks:
  - broader unsupported-exploitation patterns;
  - `severity` enum check;
  - a field mismatch forces `REVIEW_REQUIRED`;
  - the prompt states that a 2xx status does not prove execution.
- HTTP: a 202 includes `not_queued` when the queue filled part-way.
- Labels: SIEM06 wording replaced by SIEM07; `--check` also checks the XSS stream; a duplicate Ollama check removed; `--self-test` gains XSS positive and negative cases.
- Event IDs and the SSH/Malware report prefixes (`SIEM06_`) are unchanged, so deduplication continues across restarts and across SIEM06/07.

### Changed: `SIEM_EXCHANGE_005_AI_Receiver.py` (A-6 to A-8)
- On AI failure, `_PENDING.json` is renamed to `_AI_FAILED_<time>.json` (kept), so a retry is possible.
- At most 2 concurrent AI analyses; beyond that the receiver returns `503`.
- Module-level `EVIDENCE_DIR` (same path as before) and `SHARED_KEY = ""` default (returns 503 instead of a NameError).

### Added
- `tests/test_week2_receivers.py`: 48 offline tests with no network, no SIEM writes and no AI calls. It checks the production snapshot before and after.
- `README.md`: install, configure, start/stop, statuses, evidence, testing, troubleshooting, limitations.
- `WEEK2_ENGINEERING_AUDIT.md`, `WEEK2_TEST_RESULTS.md`, `WEEK2_INTEGRATION_STATUS.md`, this file.

### Documentation edits
- `Week-2\Documentation\Integration-Workflow.md`: outdated SIEM06 startup sentence replaced.
- `Week-2\Documentation\Week-2-Testing-Guide.md`: SIEM07 row reads `OFFLINE PASS / LIVE NOT TESTED`.

### Not changed (needs your decision)
- Exchange destination template (A-1).
- Webhook key (A-0): disclosure only; no rotation (superseded by the 2026-11-28 stage 2 entry above).
- SIEM06 partial-queue reporting (A-9). It was left unchanged because SIEM06 is validated.

Backups and SHA256 values: `Week-2\_BACKUP_W2ENG_20261128T203000Z\SHA256SUMS.txt`.
