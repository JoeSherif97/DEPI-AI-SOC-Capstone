"""Week-3 SOAR ticket review (analyst decision on a dispatcher ticket).

Records an APPROVE / REJECT / DEFER decision on an existing local ticket through
LocalJSONBackend.update_review() and appends a review entry to the ticket's audit
trail (audit/<ticket_id>.jsonl). Earlier audit lines are never rewritten.

Nothing is executed: an approval authorises the proposed (simulated) actions for the
Week-4 response workflow only. Tier-2 actions stay prohibited.

  python -B Week-3/SOAR/review_ticket.py --ticket <id|prefix> --decision approve \
         --analyst "Mohammed Walid" --note "..."
  python -B Week-3/SOAR/review_ticket.py --list
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ticketing.local_json import LocalJSONBackend  # noqa: E402

STATUS = {"approve": "Approved", "reject": "Rejected", "defer": "Deferred"}


def resolve(backend, ref):
    hits = [p.stem for p in backend.dir.glob("*.json") if p.stem.startswith(ref)]
    if len(hits) != 1:
        raise SystemExit(f"ticket reference {ref!r} matched {len(hits)} tickets")
    return hits[0]


def review(tickets_dir, audit_dir, ticket_ref, decision, analyst, note, via="review_ticket_cli", extra=None):
    if decision not in STATUS:
        raise ValueError(f"decision must be one of {sorted(STATUS)}")
    if not analyst or not analyst.strip():
        raise ValueError("analyst is required")
    if not note or len(note.strip()) < 20:
        raise ValueError("a case-specific reviewer note is required")
    backend = LocalJSONBackend(tickets_dir)
    tid = resolve(backend, ticket_ref)
    before = backend.get(tid)
    now = datetime.now(timezone.utc).isoformat()
    record = {"decision": decision.upper(), "analyst": analyst.strip(), "note": note.strip(),
              "reviewed_utc": now, "via": via,
              "previous_review_status": before.get("review_status")}
    if extra:
        record.update(extra)
    t = backend.update_review(tid, STATUS[decision], record)
    audit_path = Path(audit_dir) / f"{tid}.jsonl"
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts_utc": now, "event_id": tid, "playbook_id": t.get("playbook_id"),
                             "tier": t.get("tier"), "event": "analyst_ticket_review",
                             "decision": decision.upper(), "review_status": STATUS[decision],
                             "analyst": analyst.strip(), "via": via,
                             "actions_executed": []}) + "\n")
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tickets", default=str(HERE / "tickets"))
    ap.add_argument("--audit", default=str(HERE / "audit"))
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--ticket")
    ap.add_argument("--decision", choices=sorted(STATUS))
    ap.add_argument("--analyst")
    ap.add_argument("--note")
    a = ap.parse_args()
    if a.list:
        for p in sorted(Path(a.tickets).glob("*.json")):
            t = json.loads(p.read_text(encoding="utf-8"))
            print(f"{p.stem[:12]}  {t.get('playbook_id')}  {t.get('alert_rule')}  {t.get('review_status')}")
        return
    if not (a.ticket and a.decision and a.analyst and a.note):
        ap.error("--ticket, --decision, --analyst and --note are required")
    t = review(a.tickets, a.audit, a.ticket, a.decision, a.analyst, a.note)
    print(f"{t['ticket_id'][:12]} -> {t['review_status']} by {a.analyst}. No action executed.")


if __name__ == "__main__":
    main()
