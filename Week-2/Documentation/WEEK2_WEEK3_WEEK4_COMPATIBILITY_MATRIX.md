# Week-2 → Week-3 → Week-4 Compatibility Matrix

**Date:** 2026-11-28, re-verified 2026-11-29 · **Basis:** the actual source code and records of the three weeks, read-only, plus offline runs on temporary copies. **Approach:** no new schema and no adapter. Week-2 keeps writing the evidence files that Week-3 already reads, and Week-4 already reads Week-3. No Week-3 or Week-4 file was changed.

## 1. How the weeks connect (as implemented)

| Hop | Mechanism | Where |
|---|---|---|
| Week-2 → Week-3 SOAR | `dispatcher.py --evidence Week-2\Evidence\SIEM-OpenObserve` reads `*_AI_Triage*.json`, routes by alert rule, writes `tickets\<event_id>.json` and `audit\<event_id>.jsonl` | `Week-3\SOAR\dispatcher.py` |
| Week-2 → Week-3 Orchestrator | Evidence loader and normalizer read `*_AI_Triage*.json`. The internal ID is SHA256(filename + file SHA256). The incident manager creates `INC-<date>-<random8>` and stores the evidence path and SHA256 | `Week-3\Scenario-Orchestrator\Core\` |
| Week-3 → Week-4 | `week3_bridge.py` reads `Runs\Orchestration\ORCH-*` read-only and re-hashes the Week-2 evidence. It links an incident to a Week-4 case only when the evidence filename **and** SHA256 both match `Week-4\Output\incident.json` (never by alert name) | `Week-4\Dashboard-V2\Backend\week3_bridge.py` |

## 2. Field matrix

| Concept | Week-2 evidence report | Week-3 SOAR ticket | Week-3 Orchestrator incident | Week-4 |
|---|---|---|---|---|
| Event identity | `event_id` (SHA256 of rule + identifying row fields; Exchange: 20-hex of stored-record identities) | `ticket_id` = `event_id` | `internal_id` = SHA256(filename + file SHA256); `original_event_id` in the normalized record | Case `tickets[].ticket_id` = Week-2 `event_id` (the bridge reports "LINKED" vs "LINKED (no event ID)") |
| Incident identity | - | - | `incident_id` `INC-YYYYMMDD-XXXXXXXX` (random, assigned once; a new run assigns new IDs) | Shown as is; `INC-20261128-A1EA21D1` is the regression reference |
| Alert source | `source_trigger` (OpenObserve firing trigger); Exchange: `alert_rule` + `stream` | `trigger_key`, `trigger_status` | Normalized `classification.stream`, `source.original_mode` | Case `source_kind`, `dataset` |
| Detection rule | `source_trigger.key` prefix, or `alert_rule` | `alert_rule` → `ROUTE` | `alert_type` (WEB_HIGH_RATE, SSH_BRUTE_FORCE, MALWARE, XSS, EXCHANGE) | Case `detection_rule` |
| Severity | `ai_triage.severity` (AI proposal) | `ai_severity` | `severity` (from Week-3 AI reprocessing and validation) | Case `ai` / analyst review |
| Evidence location | `Week-2\Evidence\SIEM-OpenObserve\<file>` | `linked_evidence_file` (relative to Week-2) | `evidence_reference` (absolute path) | `evidence_files[].path` |
| Evidence SHA256 | File bytes, never rewritten (`open('x')`) | - | `source_sha256` | `evidence_files[].sha256`; the bridge re-hashes live |
| AI triage | `ai_triage` object (Exchange: same key) | Copied severity/confidence only | Re-processed by Week-3 (`Logs\*_ai.json`, `Reprocessing\`) | Case `ai` |
| QA status | `qa_status` ∈ {`SCHEMA_PASS_HUMAN_REVIEW_REQUIRED`, `REVIEW_REQUIRED`} | Gate 2: only these two are accepted | Semantic validator result (`Validation\`) | Bridge step "Semantic validation result" |
| Human approval | `human_validation_required: true`, always; never approval | `review_status`, `analyst_decision` (human) | `approval_status` (PENDING/APPROVED/REJECTED, human only) | Case `human_review`; bridge step 7 |
| Playbook identity | - | `PB-01` … `PB-04` (SOAR namespace) | `PB-001` … (Orchestrator `playbooks.json`), `approved_plan_sha256` | Case `playbook`; bridge step 6 |
| Response status | - (Week-2 never executes responses) | `proposed_actions` only; `prohibited_actions` enforced | `response_status` (simulation only) | Bridge step 8 |
| Execution receipt | - | `audit\*.jsonl` | `ExecutionReceipts\<INC>.json`, `execution_receipt_sha256` | Bridge re-hashes the receipt (steps 9–10) |
| Closure status | - | - | `incident_status` (… `CLOSED`) | Bridge step 11, `ir_lifecycle.json` |

AI output is never treated as approval: Week-2 always sets `human_validation_required: true`, SOAR only proposes actions, and Week-3 approval is a separate human step.

## 3. Contract Week-2 must keep (enforced by `tests\test_week2_receivers.py`, class `T11Week3Contract`)

1. The file name matches `*_AI_Triage*.json`. Exchange `_PENDING` and `_AI_FAILED_` files must not match, and don't.
2. `event_id` is non-empty.
3. One of the 5 rule names appears in `source_trigger.key`, `alert_rule`, `phase` or the file name.
4. There is an `ai_triage` object. The Orchestrator normalizer requires this exact key.
5. There is an `evidence` or `correlation` object.
6. `human_validation_required` is `true`.
7. SOAR: either the envelope `event_id, source_trigger, evidence, ai_triage, qa_status` is present (SIEM05/06/07), or `correlation` is present (Exchange), with `qa_status` in the accepted set and a routed rule.

## 4. Verification on temporary copies (2026-11-28, Linux workspace, network blocked)

| Check | Result |
|---|---|
| Recorded evidence: 7 reports meet the contract; legacy SIEM04 lacks `event_id` (known) | **PASS** |
| New reports generated by each receiver with mocks (Web, SSH, Malware, XSS, Exchange) meet the contract | **PASS** (5/5) |
| Week-3 `evidence_loader.py` on recorded + new (13 files) | **PASS**: 12 READY, 1 REVIEW_REQUIRED (SIEM04), 0 rejected |
| Week-3 `normalizer.py` | **PASS**: 0 failures |
| Week-3 SOAR `dispatcher.py` (output to a temp folder) | **PASS**: 12 tickets. Web/XSS → PB-03, SSH → PB-01, Malware → PB-02, Exchange → PB-04 Tier 0. SIEM04 skipped as legacy |
| Week-4 bridge with the extra reports present | **PASS**: 1 run, 7 incidents, all `LINKED`, evidence integrity `VERIFIED` |
| Week-4 `Tests\test_week3_integration.py` on the copy | **PASS** 26/26 |
| Week-3 `SOAR\tests\run_all.py` on the copy | **PASS** 14/14 |
| Copy integrity after all runs | **PASS**: only the 5 deliberately added reports differ |
| Week-3 loader with invalid and helper files | **PASS**: broken JSON REJECTED; empty `event_id` and `human_validation_required: false` → REVIEW_REQUIRED; Exchange `_PENDING` / `_AI_FAILED_` files not read |
| Week-3 normalizer: recorded reports today vs the stored run | **PASS**: 8/8 records identical (ignoring timestamps and absolute paths) |
| Week-3 SOAR on invalid and duplicate files | **PASS**: unknown `qa_status` and missing human flag refused; same content under another name → same ticket. Empty `event_id` accepted (Week-3 finding A-18, not changed) |
| Week-4 bridge, negative cases | **PASS**: SHA256 differs in the Week-4 case → `UNLINKED`; filename differs → `UNLINKED`; tampered or renamed evidence → integrity `MISMATCH` / `MISSING`. Linking never uses the alert name alone |
| Receipt of `INC-20261128-A1EA21D1` (real records, read-only) | **PASS**: evidence, receipt and plan SHA256 chain consistent; APPROVED / COMPLETED / CLOSED. The playbook file's own hash needs one owner `Get-FileHash` (file too deeply nested to read here) |

Semantic validator and incident manager: STATIC INTEGRATION PASS. The validator consumes the normalized record (identical to the stored run) and re-checks `source_sha256`. The incident manager refuses a second incident for the same `internal_id` (SHA256 of filename + file SHA256). Week-2 reports are write-once and named by event ID, so it never produces a second file with the same content.

Observation: `test_week3_integration.py` tries to reach Ollama (`127.0.0.1:11434`) once. The network block refused it, and the suite still passed.

## 5. Rules for live testing (to protect Week-3 and Week-4)

- A live receiver writes new `*_AI_Triage*.json` into the shared evidence folder. That is the designed handoff. Existing files are never modified.
- Recorded Web, SSH, Malware and XSS events map to their existing event IDs and are not written again. Every Exchange replay is a new event (its identity includes the stored `_timestamp`). Only new events create files. Details: `Week-2\Integrations\SIEM-OpenObserve\WEEK2_LIVE_VALIDATION_RUNBOOK.md` §0.
- Do **not** run the Week-3 Orchestrator over the real evidence folder as part of Week-2 testing. It would create a new run with new incident IDs for all files and call Ollama. Feeding new Week-2 evidence into Week-3 is a Week-3 operation, done by its owner.
- SOAR ticket creation is idempotent on `event_id`: existing tickets are not rewritten. A dispatcher run still appends audit lines, so running it is also a Week-3 operation.
