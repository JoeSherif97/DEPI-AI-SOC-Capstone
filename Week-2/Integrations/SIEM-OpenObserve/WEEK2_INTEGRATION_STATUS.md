# Week-2 SIEM Integration - Status

**Updated:** 2026-11-29 · **Overall:** ENGINEERING COMPLETE – LIVE VALIDATION PENDING. Closure summary: `WEEK2_FINAL_STATUS.md`. Live procedure: `WEEK2_LIVE_VALIDATION_RUNBOOK.md`.

**Status labels:**

| Label | Meaning |
|---|---|
| OFFLINE PASS | Executed tests with mocks, no network |
| STATIC INTEGRATION PASS | Contract checked against the consumer's source code, or by running the consumer's unmodified code on temporary copies |
| READ-ONLY VERIFICATION PASS | Real records, read and hashed without change |
| LIVE NOT TESTED | Needs the running stack; not executed |
| OWNER ACTION REQUIRED | A decision or step only the project owner may take |

## 1. Pipeline stages (what each state proves)

| Stage | Meaning | Proven by |
|---|---|---|
| Alert received | HTTP 202 from the receiver: key, size, type and payload accepted | Receiver response only |
| Queued | Job is in memory (8 slots; Exchange: 2 concurrent analyses). Lost if the receiver stops | `queued` count in the 202 body |
| Evidence verified | A real firing trigger exists in the last 30 min (SIEM05/06/07 only), and the webhook rows match stored OpenObserve records from the last 7 days | `evidence_verification` / `correlation` in the JSON report |
| AI triage completed | Mistral output passed the schema checks (`SCHEMA_PASS_HUMAN_REVIEW_REQUIRED`) or was flagged (`REVIEW_REQUIRED`) | `qa_status` in the report |
| Human validation required | **Always true.** No report is a verdict; no response action is ever taken | `human_validation_required: true` |

## 2. Component status

| Component | Status | Detail |
|---|---|---|
| SIEM05 Web 001 | OFFLINE PASS · LIVE NOT TESTED | Payloads, identity, evidence verification, report contract |
| SIEM06 Web/SSH/Malware | OFFLINE PASS · LIVE NOT TESTED | Self-test and suite; superseded on 8765 by SIEM07 |
| SIEM07 Web/SSH/Malware/XSS | OFFLINE PASS · LIVE NOT TESTED | Preferred receiver for 8765 |
| Exchange 005 receiver | OFFLINE PASS · LIVE NOT TESTED | Accepts the original and the DEPI string-template shapes |
| Exchange 005 OpenObserve configuration | OWNER ACTION REQUIRED | Card template and static row template; change prepared (section 5) |
| Week-3 input contract | STATIC INTEGRATION PASS | Orchestrator loader/normalizer and SOAR dispatcher run unmodified on copies |
| Week-3 → Week-4 bridge | STATIC INTEGRATION PASS | Filename + SHA256 linking proven, including negative cases |
| `INC-20261128-A1EA21D1` receipt | READ-ONLY VERIFICATION PASS (1 hash owner-side) | See `WEEK2_FINAL_STATUS.md` §4 |
| OpenObserve isolated instance | READ-ONLY VERIFICATION PASS | Migration report: `Week-2\Reports\OPENOBSERVE_ISOLATED_MIGRATION_REPORT.md` |
| Ollama / Mistral | LIVE NOT TESTED | Mocked in all tests |

## 3. OpenObserve configuration (read-only)

| Rule | Stream | Destination | Receiver |
|---|---|---|---|
| `SIEM_WEB_001_HIGH_RATE_HTTP_REQUESTS` | `depi_web_access` | `DEPI_SOC_Webhook` | 8765 `/depi-alerts` |
| `SIEM_AUTH_002_SSH_BRUTE_FORCE` | `depi_auth_logs` | `DEPI_SOC_Webhook` | 8765 |
| `SIEM_MAL_003_SUSPICIOUS_MALWARE_BEHAVIOR` | `depi_malware_sysmon` | `DEPI_SOC_MALWARE_TEST_DEST` | 8765 |
| `SIEM_WEB_004_XSS_ATTACK_DETECTED` | `depi_web_xss` | `DEPI_SOC_XSS_Webhook` | 8765 |
| `SIEM_EXCHANGE_005_SUSPICIOUS_MAILBOX_EXPORT` | `depi_exchange_events` | `DEPI_SOC_EXCHANGE_005_Webhook` | 8766 `/depi-exchange-alerts` |

All 4 destinations send `X-DEPI-Webhook-Key` (value not recorded). Nothing in OpenObserve was changed by this review. Credentials and destination headers stay as they are.

**Observed in the server log (read-only):** the scheduler evaluates the rules about every 10 minutes and reports "Alert conditions not satisfied". The stored replay events are older than the rule lookbacks, so live tests require ingesting replay events with a current `_timestamp` (runbook §0).

## 4. Live validation

The procedure is in `WEEK2_LIVE_VALIDATION_RUNBOOK.md`:
- preflight;
- the alert-scheduler decision;
- SIEM07 Web → SSH → Malware → XSS;
- Exchange;
- expected responses and files;
- SHA256 checks;
- cleanup;
- Week-3/Week-4 integrity.

What to expect:
- Recorded Web, SSH and Malware events, and the 3 recorded XSS transactions, return as **duplicates**: delivery validation only, no AI, no new file.
- Other XSS transactions, and **every** Exchange replay, create **new AI triage and new evidence**. Each needs separate approval.

## 5. Exchange 005 mismatch (configuration change prepared, NOT applied)

1. Destination `DEPI_SOC_EXCHANGE_005_Webhook` uses `DEPI_SOC_EXCHANGE_005_Structured`, a *content* (card) template: `title`, `body`, `fields`, a `rows` display setting. It sends no `alert_name`, `stream_name` or row data in the shape the receiver reads.
2. The alert's row template is static (`project`, `alert_id`, `alert_name`, `severity`, `category`, `detection`, `dataset_type`, `human_validation_required`). None of the event fields the receiver verifies are in it.

Fixing only the destination is not enough (offline test `test_current_configuration_is_rejected`).

- **Exact proposed template, destination change, row template, rollback and checklist:** runbook §9.1–9.3.
- **Receiver side:** done and offline-tested. The original `context` + list shape behaves exactly as before.
- **Live verification required:** how OpenObserve renders a boolean and large integers in a row template (runbook §9.2). If the assumption is wrong, the receiver answers `422` and writes nothing.

## 6. Remaining risks

| Risk | Level |
|---|---|
| No live end-to-end run of SIEM07 or Exchange | High (for any completion claim) |
| Exchange configuration mismatch until the owner decides | High (Exchange only) |
| Live tests require writing fresh replay events to OpenObserve streams | Medium (owner action; ingest each replay once) |
| Rendering of boolean/integer row values is inferred, not observed | Low (fail-safe `422`, no evidence) |
| Webhook key appeared twice in the reviewer's own tool output; disclosure only, no rotation (project rule) | Owner decision |
| Shared static key, plain HTTP on localhost, no replay protection | Medium (lab scope) |
| In-memory queue lost on stop | Low (OpenObserve re-notifies) |
| Week-3 SOAR dispatcher accepts an empty `event_id`; 4 SOAR audit files hold two records on one line (pre-existing) | Low; outside Week-2; documented in `WEEK2_ENGINEERING_AUDIT.md` |

## 7. Week-2 → Week-3 → Week-4

Results and field mapping: `Week-2\Documentation\WEEK2_WEEK3_WEEK4_COMPATIBILITY_MATRIX.md`. No adapter is needed, and no Week-3 or Week-4 file was changed.
