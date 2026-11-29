"""V3 read-time overlay for /api/incidents.

Output/incident.json is a generated snapshot. Two things recorded after it was built
must still show up consistently on every dashboard page:

  * the Week-4 analyst case classification (Week-4/Simulation/case_classifications.json);
  * the live Week-3 ticket review state (Week-3/SOAR/tickets/<id>.json), which the
    snapshot froze at "Pending Review".

Nothing here writes to disk. The recorded snapshot values are kept next to the live
ones (``*_recorded``) so the history stays visible. Every page reads severity, QA status,
human-validation status and disposition from the single ``assessment`` block built here,
so the counts agree across pages.
"""
import json
from collections import Counter
from pathlib import Path


def _read(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def load_classifications(path):
    data = _read(path)
    if not isinstance(data, dict):
        return {}, None
    by_case = {c["case_id"]: c for c in data.get("cases", []) if isinstance(c, dict) and c.get("case_id")}
    meta = {k: data.get(k) for k in ("schema", "generated_at_utc", "analyst", "recorded_by", "authenticated")}
    return by_case, meta


def _ticket_label(live, snap):
    """What distinguishes one ticket from another of the same case (e.g. 3 XSS transactions)."""
    for ioc in ((live or {}).get("enrichment") or {}).get("iocs_extracted", []):
        if ioc.get("type") == "transaction_id":
            return "transaction " + str(ioc.get("value"))
    key = (live or {}).get("trigger_key") or (live or {}).get("alert_rule") or ""
    return "alert " + key.split("/")[-1] if "/" in key else "ticket " + str(snap.get("ticket_id", ""))[:12]


def _human_validation(case, rec):
    if rec:
        if rec.get("human_validation_required"):
            return "Analyst reviewed - further validation required"
        return "Analyst reviewed - closed"
    hr = (case.get("human_review") or {}).get("status")
    return hr or "Not reviewed"


def apply(data, classifications_path, tickets_dir):
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list):
        return data
    classes, meta = load_classifications(classifications_path)
    tickets_dir = Path(tickets_dir)

    for c in cases:
        cid = c.get("case_id")
        # ---- live Week-3 ticket review state -------------------------------------
        for t in c.get("tickets") or []:
            live = _read(tickets_dir / f"{t.get('ticket_id')}.json")
            t["label"] = _ticket_label(live, t)
            if isinstance(live, dict):
                t["review_status_recorded"] = t.get("review_status")
                t["review_status"] = live.get("review_status", t.get("review_status"))
                t["analyst_decision"] = live.get("analyst_decision")
                t["review_source"] = "Week-3/SOAR/tickets (live)"

        # ---- unified assessment ---------------------------------------------------
        ai = c.get("ai") or {}
        rec = classes.get(cid)
        if rec:
            c["classification"] = rec
            assessment = {
                "severity": rec.get("severity"),
                "confidence": rec.get("confidence"),
                "qa_status": rec.get("qa_status"),
                "disposition": rec.get("disposition"),
                "final_classification": rec.get("final_classification"),
                "final_priority": rec.get("final_priority"),
                "human_validation_required": rec.get("human_validation_required"),
                "source": "Week-4 analyst classification",
                "analyst": (meta or {}).get("analyst"),
            }
        else:
            assessment = {
                "severity": ai.get("severity"),
                "confidence": ai.get("confidence"),
                "qa_status": ai.get("qa_status") or ai.get("review_status"),
                "disposition": None,
                "final_classification": None,
                "final_priority": None,
                "human_validation_required": ai.get("human_validation_required"),
                "source": "AI triage (not analyst-classified)",
                "analyst": None,
            }
        # What the AI originally said is kept for comparison.
        assessment["ai_severity"] = ai.get("severity")
        assessment["ai_confidence"] = ai.get("confidence")
        assessment["ai_qa_status"] = ai.get("qa_status") or ai.get("review_status")
        assessment["human_validation_status"] = _human_validation(c, rec)
        c["assessment"] = assessment

        # ---- MITRE review -----------------------------------------------------------
        review = {m.get("technique"): m for m in (rec or {}).get("mitre_review", [])}
        for a in c.get("attack") or []:
            m = review.pop(a.get("technique"), None)
            a["analyst_review"] = (m or {}).get("status", "accepted" if rec else "not reviewed")
            if m and m.get("comment"):
                a["analyst_comment"] = m["comment"]
        for tech, m in review.items():          # techniques the analyst added
            c.setdefault("attack", []).append({
                "technique": tech, "name": m.get("name", ""), "tactic": m.get("tactic", ""),
                "confidence": "analyst_added", "basis": m.get("comment", ""),
                "analyst_review": m.get("status", "added"),
            })

    sev = Counter((c["assessment"].get("severity") or "Unclassified") for c in cases)
    data["classification_summary"] = {
        "total": len(cases),
        "classified": sum(1 for c in cases if c["assessment"].get("severity")),
        "unclassified": sum(1 for c in cases if not c["assessment"].get("severity")),
        "analyst_classified": sum(1 for c in cases if c.get("classification")),
        "by_severity": dict(sev),
        "by_disposition": dict(Counter(c["assessment"].get("disposition") or "Not set" for c in cases)),
        "source": meta,
    }
    return data
