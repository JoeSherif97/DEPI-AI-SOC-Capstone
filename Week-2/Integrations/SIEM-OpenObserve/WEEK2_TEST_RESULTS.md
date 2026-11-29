# Week-2 SIEM Integration - Test Results

**Updated:** 2026-11-29 (final closure run; all suites re-executed on the files currently on disk). Every result below was actually executed. **PASS** = executed and passed. **FAIL / ERROR** = executed and failed. **NOT TESTED / BLOCKED / NOT RUN** = not executed, with the reason given.

Environment: Linux review workspace, Python 3.13, run on copies of the project outside the project folders.
- Network: blocked (OpenObserve, Ollama, receiver ports and any non-local address).
- Credentials: never read.
- Bytecode: `python -B`, none written.

The owner's own Windows run (Python 3.14) is listed separately.

## 1. Week-2 offline suites

| Suite | Ran | PASS | FAIL | ERROR | SKIPPED |
|---|---:|---:|---:|---:|---:|
| `tests\test_week2_receivers.py` | 68 | 68 | 0 | 0 | 0 |
| `Testing\test_week2.py` | 49 | 47 | 0 | 2 (pre-existing) | 0 |
| 15 further `Testing\test_*.py` modules | 268 | 268 | 0 | 0 | 0 |
| `test_unified_soc.py` | 12 | 12 | 0 | 0 | 0 |
| `test_unified_v04_qa.py` | 8 | 8 | 0 | 0 | 0 |
| `SIEM06 --self-test` / `SIEM07 --self-test` | 2 | 2 | 0 | 0 | 0 |
| Syntax (83 Python files, parse only) | 83 | 83 | 0 | 0 | 0 |

`test_week2_receivers.py` covers 68 tests:

| Classes | Tests | Scope |
|---|---:|---|
| T01–T09 | 48 | Unchanged from stage 1 |
| T10 | 5 | **New.** SIEM05 Web 001: count verified against OpenObserve and mismatches (±1) rejected with nothing written; report fields, temp-only write, never overwritten; reserved IP and "internal IP" claim escalate to `REVIEW_REQUIRED` (a negated claim does not); incomplete, non-JSON or non-object AI output; recorded identity reproducible |
| T11 | 4 | **New.** Week-3 input contract: 7 recorded reports pass and legacy SIEM04 fails only on `event_id`; a fresh report from each of the 5 receivers passes; `_PENDING` / `_AI_FAILED_` files are not Week-3 input; the check detects breakage |
| T12 | 6 | **New.** Exchange template mapping: the rendering model reproduces all 3 recorded XSS webhooks exactly; the current card payload and static row template are rejected; the proposed payload verifies, keeps event `21c4515e439a0b3b6a3f` and skips AI (`already_completed`); 7 invalid variants rejected; original shape unchanged; HTTP 202 path |
| T13 | 5 | **New (2026-11-29).** SIEM07 startup/`--check` readiness accepts historical SSH, Malware and XSS data (3,650-day presence window) and still fails when a stream is empty; historical records still fail the 7-day evidence verification (positive control with recent records); the 30-minute trigger window is unchanged |

Production snapshot: Evidence, Data and receiver sources (230 files, including this folder's documents) unchanged.

**Negative control:** the same suite against the previous Exchange receiver gives 4 failures/errors, all in T12 (template support). All other 59 tests pass.

**Pre-existing errors:** `test_wazuh_formats` and `test_triage_one_wazuh_alert_of_many` fail because `Week-2\Data\Wazuh\` was never committed. The git index has no Wazuh fixtures; `fixtures_manifest.json` lists them as to-be-added. This is unchanged since Phase 1B.

**Not run:**

| Item | Status | Reason |
|---|---|---|
| `Testing\run_local_model_tests.py` | NOT RUN | Calls Ollama |
| `Testing\replay_week1_outputs.py` | NOT RUN | Report script that needs Week-1 and writes output |
| Receiver `--check` | NOT RUN | Needs credentials and OpenObserve |
| `Infrastructure\OpenObserve\tests\Test-InventoryUnits.ps1` | BLOCKED here | No PowerShell in the review workspace; installing one was not permitted in this session. It passed 13/13 on the owner's Windows machine |

## 2. Owner's Windows run (reported by the project owner, 2026-11-28)

| Item | Result |
|---|---|
| Receiver suite (48-test version) | 48/48 PASS |
| OpenObserve inventory tests | 13/13 PASS |
| Production data integrity | 230 files unchanged |
| OpenObserve inventory | 5/5 rules active, 4 destinations, 8 streams, 6,965 events, XSS stream 70 events |

The 68-test version has **not** yet been run on Windows: NOT TESTED.

## 3. Week-3 / Week-4 compatibility (temporary copies only)

Details: `Week-2\Documentation\WEEK2_WEEK3_WEEK4_COMPATIBILITY_MATRIX.md`.

| Check | Result |
|---|---|
| Week-3 evidence loader on recorded + 5 new reports | PASS (12 ready, 1 legacy review, 0 rejected) |
| Week-3 normalizer | PASS (0 failures) |
| Week-3 SOAR dispatcher (temp output) | PASS (12 tickets, correct playbooks, Exchange Tier 0) |
| Week-4 bridge with extra reports present | PASS (7 incidents, all LINKED, evidence VERIFIED) |
| Week-4 `test_week3_integration.py` | PASS 26/26 |
| Week-3 `SOAR\tests\run_all.py` (current file on disk) | PASS 14/14 |
| Week-3 loader with invalid/helper files (temp folder) | PASS: broken JSON REJECTED; missing `event_id` and `human_validation_required: false` → REVIEW_REQUIRED; Exchange `_PENDING` / `_AI_FAILED_` not read |
| Week-3 normalizer: today's normalization of the 8 recorded reports vs the stored run | PASS: 8/8 identical (ignoring timestamps and absolute paths); SSH `internal_id` recomputes to `d5c0961e…` |
| Week-3 SOAR on invalid/duplicate files | PASS: unknown `qa_status` and `human_validation_required: false` refused; same content under another name maps to the same ticket (idempotent). **Finding:** an empty `event_id` is accepted (A-18; Week-3, not changed) |
| Week-4 bridge negative cases (copy) | PASS: different SHA256 in the Week-4 case → UNLINKED; different filename → UNLINKED; tampered or renamed evidence → integrity MISMATCH / MISSING; restored → identical to baseline |
| Week-4 `test_week3_integration.py` (re-run 2026-11-29) | PASS 26/26 |
| Week-3 `SOAR\tests\run_all.py` (re-run 2026-11-29) | PASS 14/14 |

No Week-3 or Week-4 file was executed in, or written to, the real project folders.

## 3a. `INC-20261128-A1EA21D1` receipt (read-only, real records)

| Check | Result |
|---|---|
| Incident state | `APPROVED` / response `COMPLETED` / `CLOSED` (audit history: created, investigation, pending approval, human approval with plan SHA256, response started, completed, resolved, closed) |
| Evidence SHA256 = `source_sha256` (incident, receipt, semantic validation) | PASS `cb1ea5fe…37db` |
| Receipt SHA256 = `execution_receipt_sha256` | PASS `20d5f8a8…5447` |
| Receipt `plan_sha256` = `approved_plan_sha256` | PASS `691ea546…797d` |
| Receipt: simulation only, `external_actions_executed: 0`, 8 steps SIMULATED | PASS |
| SOAR ticket `a823d14b…` (PB-01, Tier 1, Approved by Mohammed Walid) and audit (3 records) | PASS (audit line format: A-19) |
| SHA256 of the approved playbook file itself | **OWNER ACTION REQUIRED**: file too deeply nested for this review to read; one `Get-FileHash` (runbook §14) |

## 4. Live

| Check | Result |
|---|---|
| Receiver `--check`, webhook delivery, AI triage, Exchange with the proposed template | **NOT TESTED** (needs approval) |
