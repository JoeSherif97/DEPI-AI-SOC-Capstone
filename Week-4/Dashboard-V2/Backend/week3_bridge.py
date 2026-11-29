"""Week 3 -> Week 4 read-only integration (Scenario Orchestrator execution history).

What it does
------------
Reads the Scenario Orchestrator runs under
``Week-3/Scenario-Orchestrator/Runs/Orchestration/ORCH-*/`` and presents them to the
Week 4 dashboard:

* run overview counts, computed from the artifacts on every request (nothing cached,
  nothing hard-coded);
* every Week 3 incident with its lifecycle, rebuilt only from recorded artifacts -
  a step with no artifact is reported as NOT RECORDED, never inferred;
* an independent SHA256 check of every execution receipt against its file bytes
  (VERIFIED / INVALID / MISSING / NOT APPLICABLE) - the ``status`` fields stored in the
  JSON are never trusted on their own;
* correlation to the Week 4 SIEM case by evidence, never by alert name.

What it never does
------------------
It opens files for reading only. It does not write, rename, lock or delete anything,
does not call the orchestrator, does not re-run AI, and does not create Week 4
records. Week 3 stays the source of truth for its executions; Week 4 stays the source
of truth for analyst decisions. Removing this module (and its two lines in app.py)
removes the integration.

Path safety: absolute Windows paths stored inside Week 3 JSON are not opened as-is.
Only the part below the run folder (or a bare evidence filename) is used, and every
resolved path must stay inside the run folder or the Week 2 evidence folder.
"""
import hashlib
import json
import re
from pathlib import Path, PureWindowsPath

from flask import Blueprint, abort, jsonify

MAX_BYTES = 10 * 1024 * 1024
RUN_ID_RE = re.compile(r"^ORCH-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
INCIDENT_ID_RE = re.compile(r"^INC-[0-9]{8}-[0-9A-F]{8}$")

APPROVAL_PROVENANCE = {
    "channel": "Scenario Orchestrator CLI (main.py approve/reject, typed confirmation)",
    "authenticated": False,
    "analyst_identity_recorded": False,
    "note": ("Recorded by the Week 3 Scenario Orchestrator. The CLI asks for a typed "
             "confirmation; it does not record an analyst identity and is not a Week 4 "
             "authenticated dashboard decision."),
}

UNLINKED = "UNLINKED / REQUIRES CORRELATION"

bp = Blueprint("week3_bridge", __name__)
_CONFIG = {}


def configure(root_dir, output_dir, runs_dir=None, evidence_dir=None):
    """output_dir may be a path or a zero-argument callable returning one (so the
    dashboard's own OUTPUT_DIR setting is followed at request time)."""
    root = Path(root_dir).resolve()
    _CONFIG.update({
        "root": root,
        "runs": Path(runs_dir).resolve() if runs_dir else
                root / "Week-3" / "Scenario-Orchestrator" / "Runs" / "Orchestration",
        "evidence": Path(evidence_dir).resolve() if evidence_dir else
                    root / "Week-2" / "Evidence" / "SIEM-OpenObserve",
        "output_dir": output_dir,
    })


def _week4_incident_file():
    out = _CONFIG["output_dir"]
    return Path(out() if callable(out) else out) / "incident.json"


# --------------------------------------------------------------------------- io

def _inside(path, base):
    try:
        path.resolve().relative_to(base.resolve())
        return True
    except (ValueError, OSError):
        return False


def _read_bytes(path):
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name} exceeds {MAX_BYTES} bytes")
    with path.open("rb") as fh:          # read-only
        return fh.read()


def _read_json(path, problems, label):
    try:
        raw = _read_bytes(path)
    except (OSError, ValueError) as exc:
        problems.append(f"{label}: unreadable ({exc})")
        return None, None
    if raw is None:
        return None, None
    try:
        return json.loads(raw.decode("utf-8-sig")), raw
    except (UnicodeDecodeError, ValueError) as exc:
        problems.append(f"{label}: malformed JSON ({exc.__class__.__name__})")
        return None, raw


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _hash_match(raw, expected):
    """Exact SHA256, or the same text with only CRLF/LF line endings changed
    (git autocrlf can do that to evidence on Windows). Never anything looser."""
    if raw is None or not expected:
        return None
    if _sha(raw) == expected:
        return "exact"
    lf = raw.replace(b"\r\n", b"\n")
    if _sha(lf) == expected or _sha(lf.replace(b"\n", b"\r\n")) == expected:
        return "line_endings"
    return None


def _run_relative(run_dir, stored_path):
    """Map an absolute path stored in Week 3 JSON onto this run folder."""
    if not stored_path:
        return None
    parts = PureWindowsPath(str(stored_path)).parts if "\\" in str(stored_path) else Path(str(stored_path)).parts
    if run_dir.name in parts:
        rel = parts[parts.index(run_dir.name) + 1:]
        candidate = run_dir.joinpath(*rel) if rel else None
        if candidate is not None and _inside(candidate, run_dir):
            return candidate
    return None


def _evidence_path(stored_path):
    name = PureWindowsPath(str(stored_path or "")).name or Path(str(stored_path or "")).name
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        return None, name
    p = _CONFIG["evidence"] / name
    return (p if _inside(p, _CONFIG["evidence"]) else None), name


# ------------------------------------------------------------------ week 4 side

def _week4_index(problems):
    data, _ = _read_json(_week4_incident_file(), problems, "Week-4 incident.json")
    by_file = {}
    for case in (data or {}).get("cases", []):
        tickets = {t.get("ticket_id") for t in case.get("tickets", []) if t.get("ticket_id")}
        for ev in case.get("evidence_files", []):
            name = Path(str(ev.get("path", ""))).name
            if name:
                by_file.setdefault(name, []).append({
                    "case_id": case.get("case_id"),
                    "title": case.get("title"),
                    "recorded_sha256": ev.get("sha256"),
                    "ticket_ids": sorted(tickets),
                })
    return by_file


def _correlate(filename, source_sha256, event_id, week4):
    """Link only when the evidence itself agrees. Alert names are never used."""
    candidates = week4.get(filename, [])
    if not candidates:
        return {"status": UNLINKED, "case_id": None,
                "reasons": ["No Week 4 case lists this evidence file."]}
    hits = []
    for c in candidates:
        checks = {
            "evidence_filename": True,
            "evidence_sha256": bool(source_sha256) and c["recorded_sha256"] == source_sha256,
            "event_id_is_week4_ticket": bool(event_id) and event_id in c["ticket_ids"],
        }
        if checks["evidence_sha256"]:
            hits.append((c, checks))
    if len(hits) != 1:
        return {"status": UNLINKED, "case_id": None,
                "reasons": [("Evidence SHA256 does not match the Week 4 record."
                             if not hits else "Evidence matches more than one Week 4 case.")],
                "candidates": [c["case_id"] for c in candidates]}
    case, checks = hits[0]
    return {
        "status": "LINKED" if checks["event_id_is_week4_ticket"] else "LINKED (no event ID)",
        "case_id": case["case_id"],
        "case_title": case["title"],
        "checks": checks,
        "basis": ("Same Week 2 evidence file and identical SHA256 recorded by Week 3 and Week 4"
                  + ("; the Week 2 event ID is the Week 3 SOAR ticket on the Week 4 case."
                     if checks["event_id_is_week4_ticket"] else ".")),
    }


# ------------------------------------------------------------------ week 3 side

def _audit(incident, action):
    return [a for a in incident.get("audit_history", []) if a.get("action") == action]


def _status_change(incident, target):
    for a in incident.get("audit_history", []):
        if a.get("action") == "INCIDENT_STATUS_CHANGED" and str(a.get("details", "")).endswith("-> " + target):
            return a
    return None


def _verify_receipt(run_dir, incident, plan_raw):
    """Independent receipt check. Never trusts the receipt's own status field alone."""
    iid = incident["incident_id"]
    path = run_dir / "Runs" / "ExecutionReceipts" / f"{iid}.json"
    expected = incident.get("execution_receipt_sha256")
    response_done = incident.get("response_status") == "COMPLETED"
    try:
        shown = str(path.relative_to(_CONFIG["root"])).replace("\\", "/")
    except ValueError:
        shown = path.name
    out = {"path": shown,
           "expected_sha256": expected, "actual_sha256": None, "reasons": []}

    raw = None
    try:
        raw = _read_bytes(path)
    except (OSError, ValueError) as exc:
        out.update(status="INVALID", reasons=[f"Receipt unreadable: {exc}"])
        return out, None

    if raw is None:
        if expected or response_done:
            out.update(status="MISSING", reasons=["The incident records a completed response "
                                                  "or a receipt hash, but no receipt file exists."])
        else:
            out.update(status="NOT APPLICABLE",
                       reasons=["No response was approved and executed for this incident."])
        return out, None

    out["actual_sha256"] = _sha(raw)
    reasons = []
    if not expected:
        reasons.append("Receipt file exists but the incident records no receipt hash.")
    elif out["actual_sha256"] != expected:
        reasons.append("SHA256 of the receipt file does not match the hash bound to the incident.")
    try:
        receipt = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        out.update(status="INVALID", reasons=reasons + ["Receipt is not valid JSON."])
        return out, None

    steps = receipt.get("steps") if isinstance(receipt.get("steps"), list) else []
    checks = [
        (receipt.get("incident_id") == iid, "incident_id differs"),
        (receipt.get("internal_id") == incident.get("internal_id"), "internal_id differs"),
        (receipt.get("source_sha256") == incident.get("source_sha256"), "source evidence hash differs"),
        (receipt.get("execution_mode") == "SIMULATION_ONLY", "execution mode is not SIMULATION_ONLY"),
        (receipt.get("external_actions_executed") == 0, "external actions recorded"),
        (receipt.get("status") == "COMPLETED", "receipt status is not COMPLETED"),
        (bool(steps) and receipt.get("steps_count") == len(steps), "step count mismatch"),
        (all(s.get("status") == "SIMULATED" and s.get("external_action_executed") is False
             for s in steps), "a step is not SIMULATED or executed an external action"),
        (incident.get("approval_status") == "APPROVED", "incident is not APPROVED"),
        (receipt.get("plan_sha256") == incident.get("approved_plan_sha256"),
         "receipt plan hash differs from the approved plan"),
    ]
    if incident.get("approved_plan_sha256"):
        if plan_raw is None:
            checks.append((False, "approved plan file not found in this run"))
        else:
            checks.append((_sha(plan_raw) == incident.get("approved_plan_sha256"),
                           "approved plan file no longer matches its approved SHA256"))
    reasons += [msg for ok, msg in checks if not ok]
    out["status"] = "INVALID" if reasons else "VERIFIED"
    out["reasons"] = reasons or ["File SHA256 matches the incident binding; identity, plan, "
                                 "simulation-only mode and every step re-checked."]
    out["steps_count"] = len(steps)
    out["external_actions_executed"] = receipt.get("external_actions_executed")
    return out, receipt


def _find_one(run_dir, pattern):
    hits = sorted(p for p in run_dir.glob(pattern) if _inside(p, run_dir))
    return hits[-1] if hits else None


def _incident_view(run_dir, run_id, incident, record, manifest_entry, week4, problems, detail=False):
    iid = incident.get("incident_id")
    ev_path, ev_name = _evidence_path(incident.get("evidence_reference"))
    ev_raw = None
    try:
        ev_raw = _read_bytes(ev_path) if ev_path else None
    except (OSError, ValueError) as exc:
        problems.append(f"{iid}: evidence unreadable ({exc})")
    ev_match = _hash_match(ev_raw, incident.get("source_sha256"))
    evidence_integrity = ("MISSING" if ev_raw is None else
                          "VERIFIED" if ev_match == "exact" else
                          "VERIFIED (line endings only)" if ev_match else "MISMATCH")

    # The approved plan is the one bound to the incident; otherwise the latest plan file.
    plan_path = (_run_relative(run_dir, incident.get("approved_plan_path"))
                 if incident.get("approved_plan_path") else None)
    if plan_path is None or not plan_path.is_file():
        plan_path = _find_one(run_dir, f"Runs/Playbooks/*/{iid}_playbook.json")
    plan, plan_raw = (_read_json(plan_path, problems, f"{iid} playbook") if plan_path else (None, None))
    approved_path = (_run_relative(run_dir, incident.get("approved_plan_path"))
                     if incident.get("approved_plan_path") else None)
    approved_raw = plan_raw if (approved_path is not None and plan_path is not None
                                and approved_path.resolve() == plan_path.resolve()) else None
    receipt, receipt_doc = _verify_receipt(run_dir, incident, approved_raw)

    approvals = _audit(incident, "HUMAN_APPROVAL_APPROVE") + _audit(incident, "HUMAN_APPROVAL_REJECT")
    decision = incident.get("approval_status")
    event_id = (manifest_entry or {}).get("event_id")
    view = {
        "run_id": run_id,
        "incident_id": iid,
        "internal_id": incident.get("internal_id"),
        "alert_type": incident.get("alert_type"),
        "severity": incident.get("severity"),
        "confidence": incident.get("confidence"),
        "evidence_filename": ev_name,
        "evidence_sha256": incident.get("source_sha256"),
        "evidence_integrity": evidence_integrity,
        "event_id": event_id,
        "playbook_id": (plan or {}).get("playbook_id"),
        "playbook_name": (plan or {}).get("playbook_name"),
        "plan_sha256": _sha(plan_raw) if plan_raw is not None else None,
        "human_decision": decision,
        "human_decision_provenance": APPROVAL_PROVENANCE if approvals else None,
        "response_status": incident.get("response_status"),
        "incident_status": incident.get("incident_status"),
        "receipt_status": receipt["status"],
        "correlation": _correlate(ev_name, incident.get("source_sha256"), event_id, week4),
    }
    if not detail:
        return view

    # ---- lifecycle, strictly from artifacts -------------------------------------------
    def step(n, name, status, at=None, **info):
        return {"step": n, "name": name, "status": status, "at": at, "info": info}

    created = _audit(incident, "INCIDENT_CREATED")
    started = _audit(incident, "RESPONSE_STARTED")
    completed = _audit(incident, "RESPONSE_COMPLETED")
    closed = _status_change(incident, "CLOSED")
    ai_path = _run_relative(run_dir, (record or {}).get("ai_result"))
    ai_doc, ai_raw = _read_json(ai_path, problems, f"{iid} AI result") if ai_path else (None, None)
    val_path = _run_relative(run_dir, (record or {}).get("validation_report"))
    val_doc, val_raw = _read_json(val_path, problems, f"{iid} validation") if val_path else (None, None)
    resp_path = _find_one(run_dir, f"Runs/Responses/*/{iid}_response.json")
    resp_doc, _ = _read_json(resp_path, problems, f"{iid} response") if resp_path else (None, None)
    NR = "NOT RECORDED"

    life = [
        step(1, "Evidence received",
             (manifest_entry or {}).get("status") or NR,
             filename=ev_name, manifest_sha256=(manifest_entry or {}).get("sha256")),
        step(2, "Evidence integrity verified (re-checked now)", evidence_integrity,
             expected_sha256=incident.get("source_sha256")),
        step(3, "AI processing result",
             ((record or {}).get("ai_mode") or NR) if ai_raw is not None or record else NR,
             file_present=ai_raw is not None,
             sha256_matches=(None if ai_raw is None else _sha(ai_raw) == (record or {}).get("ai_result_sha256")),
             severity=(ai_doc or {}).get("severity") if isinstance(ai_doc, dict) else None),
        step(4, "Semantic validation result",
             (val_doc or {}).get("validation_status") or (record or {}).get("validation_status") or NR,
             summary=(val_doc or {}).get("summary") or (record or {}).get("validation_summary"),
             sha256_matches=(None if val_raw is None else _sha(val_raw) == (record or {}).get("validation_sha256"))),
        step(5, "Incident created", "RECORDED" if created else NR,
             created[0]["timestamp_utc"] if created else incident.get("created_at_utc")),
        step(6, "Playbook generated", (plan or {}).get("plan_status", "PRESENT") if plan else NR,
             (plan or {}).get("generated_at_utc"), playbook_id=view["playbook_id"],
             plan_sha256=view["plan_sha256"]),
        step(7, "Human approval or rejection",
             decision if approvals else ("PENDING" if decision == "PENDING" else NR),
             approvals[-1]["timestamp_utc"] if approvals else None,
             provenance=APPROVAL_PROVENANCE if approvals else None,
             audit_detail=approvals[-1].get("details") if approvals else None),
        step(8, "Response simulation",
             ((resp_doc or {}).get("status") or ("COMPLETED" if completed else "STARTED")) if (completed or started or resp_doc) else NR,
             completed[-1]["timestamp_utc"] if completed else None,
             steps=len((resp_doc or {}).get("steps", [])) if resp_doc else None,
             external_actions=0 if completed else None),
        step(9, "Execution receipt", "PRESENT" if receipt["actual_sha256"] else
             ("MISSING" if receipt["status"] == "MISSING" else NR),
             (receipt_doc or {}).get("completed_at_utc"),
             path=receipt["path"]),
        step(10, "Receipt integrity verification", receipt["status"], None,
             expected_sha256=receipt["expected_sha256"], actual_sha256=receipt["actual_sha256"],
             reasons=receipt["reasons"]),
        step(11, "Incident closure", "CLOSED" if closed else NR,
             closed["timestamp_utc"] if closed else None, current_status=incident.get("incident_status")),
    ]
    view.update({"lifecycle": life, "receipt": receipt,
                 "audit_history": incident.get("audit_history", [])})
    return view


def _load_run(run_dir, week4, detail_for=None):
    problems = []
    run_id = run_dir.name
    report, _ = _read_json(run_dir / "execution_report.json", problems, "execution_report.json")
    store, _ = _read_json(run_dir / "Runs" / "Incidents" / "incidents.json", problems, "incidents.json")
    manifest, _ = _read_json(run_dir / "Runs" / "evidence_manifest.json", problems, "evidence_manifest.json")
    if report is None:
        problems.append("execution_report.json missing")
    records = {r.get("incident_id"): r for r in (report or {}).get("records", []) if r.get("incident_id")}
    by_file = {f.get("filename"): f for f in (manifest or {}).get("files", [])}
    plans = [p for p in run_dir.glob("Runs/Playbooks/*/INC-*_playbook.json") if _inside(p, run_dir)]

    incidents = []
    for inc in (store or {}).get("incidents", []):
        iid = inc.get("incident_id")
        if not isinstance(iid, str) or not INCIDENT_ID_RE.match(iid):
            problems.append(f"skipped incident with invalid id {iid!r}")
            continue
        if detail_for and iid != detail_for:
            continue
        _, name = _evidence_path(inc.get("evidence_reference"))
        incidents.append(_incident_view(run_dir, run_id, inc, records.get(iid), by_file.get(name),
                                        week4, problems, detail=bool(detail_for)))

    not_incidents = [
        {"source_filename": r.get("source_filename"), "status": r.get("status"),
         "reason": "; ".join(by_file.get(r.get("source_filename"), {}).get("errors", [])) or None}
        for r in (report or {}).get("records", []) if not r.get("incident_created")
    ]
    run = {
        "run_id": run_id,
        "status": (report or {}).get("status"),
        "mode": (report or {}).get("mode"),
        "started_at_utc": (report or {}).get("started_at_utc"),
        "finished_at_utc": (report or {}).get("finished_at_utc"),
        "external_response_executed": (report or {}).get("external_response_executed"),
        "evidence_records": len((report or {}).get("records", [])),
        "incidents_recorded": len((store or {}).get("incidents", [])),
        "playbook_plans": len(plans),
        "manual_review_records": not_incidents,
        "problems": problems,
    }
    return run, incidents


def discover_runs():
    base = _CONFIG["runs"]
    if not base.is_dir():
        return []
    return sorted(p for p in base.iterdir()
                  if p.is_dir() and RUN_ID_RE.match(p.name) and _inside(p, base))


def build_overview():
    problems = []
    week4 = _week4_index(problems)
    runs, incidents = [], []
    for run_dir in discover_runs():
        run, incs = _load_run(run_dir, week4)
        runs.append(run)
        incidents.extend(incs)
    rs = [i["receipt_status"] for i in incidents]
    overview = {
        "orchestration_runs": len(runs),
        "incidents": len(incidents),
        "playbook_plans": sum(r["playbook_plans"] for r in runs),
        "pending_approvals": sum(1 for i in incidents if i["human_decision"] == "PENDING"),
        "approved": sum(1 for i in incidents if i["human_decision"] == "APPROVED"),
        "rejected": sum(1 for i in incidents if i["human_decision"] == "REJECTED"),
        "completed_simulations": sum(1 for i in incidents if i["response_status"] == "COMPLETED"),
        "closed": sum(1 for i in incidents if i["incident_status"] == "CLOSED"),
        "receipts_verified": rs.count("VERIFIED"),
        "receipts_failed_or_invalid": rs.count("INVALID") + rs.count("MISSING"),
        "linked_to_week4": sum(1 for i in incidents if i["correlation"]["case_id"]),
        "unlinked": sum(1 for i in incidents if not i["correlation"]["case_id"]),
        "external_actions_executed": 0 if all(r.get("external_response_executed") is False for r in runs) else None,
    }
    return {
        "source": "Week-3/Scenario-Orchestrator/Runs/Orchestration (read-only)",
        "read_only": True,
        "overview": overview,
        "runs": runs,
        "incidents": incidents,
        "problems": problems,
    }


def build_detail(run_id, incident_id):
    run_dir = _CONFIG["runs"] / run_id
    if not run_dir.is_dir() or not _inside(run_dir, _CONFIG["runs"]):
        return None
    problems = []
    week4 = _week4_index(problems)
    run, incs = _load_run(run_dir, week4, detail_for=incident_id)
    if not incs:
        return None
    detail = incs[0]
    detail["problems"] = problems + run["problems"]
    return detail


# ------------------------------------------------------------------------- routes

@bp.get("/api/week3/executions")
def executions():
    return jsonify(build_overview())


@bp.get("/api/week3/executions/<run_id>/<incident_id>")
def execution_detail(run_id, incident_id):
    if not RUN_ID_RE.match(run_id) or not INCIDENT_ID_RE.match(incident_id):
        abort(404)
    detail = build_detail(run_id, incident_id)
    if detail is None:
        abort(404)
    return jsonify(detail)
