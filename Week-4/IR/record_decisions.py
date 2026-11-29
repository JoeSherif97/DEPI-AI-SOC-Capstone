"""Record a reviewed batch of Week-4 response decisions (simulation only).

Applies exactly the rules of the dashboard Decision Center (POST /api/decisions) and of
`ir_cli.py decide`, without rebuilding the reports:

  * T2 items are prohibited by design and are refused;
  * T0 checks accept done / deferred, T1 proposals accept approved / rejected / deferred;
  * every decision needs a written note;
  * each decision is APPENDED to Simulation/analyst_decisions.jsonl (history is never
    rewritten; the last decision per item wins) and mirrored onto the matching item in
    Output/ir_lifecycle.json, the same way the dashboard does.

Nothing is executed. Input is a JSON list of {"item_id", "decision", "note"}.

  python -B Week-4/IR/record_decisions.py decisions.json --analyst "Mohammed Walid"
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DECISIONS_LOG, OUTPUT_DIR, utcnow_iso  # noqa: E402


def allowed_for(tier):
    return ("done", "deferred") if tier == "T0" else ("approved", "rejected", "deferred")


def record(batch, analyst, via="V3_OPERATIONAL_REVIEW", extra=None,
           lifecycle_path=None, log_path=None):
    lifecycle_path = Path(lifecycle_path or OUTPUT_DIR / "ir_lifecycle.json")
    log_path = Path(log_path or DECISIONS_LOG)
    life = json.loads(lifecycle_path.read_text(encoding="utf-8"))
    items = {i["item_id"]: i for i in life["items"]}

    # Validate the whole batch first: nothing is written if any entry is invalid.
    for d in batch:
        it = items.get(d.get("item_id"))
        if it is None:
            raise ValueError(f"unknown response item {d.get('item_id')!r}")
        if it.get("tier") == "T2" or it.get("decision") == "prohibited_by_design":
            raise ValueError(f"{d['item_id']}: T2 items are prohibited by design")
        if d.get("decision") not in allowed_for(it["tier"]):
            raise ValueError(f"{d['item_id']}: {it['tier']} accepts {allowed_for(it['tier'])}")
        if not (d.get("note") or "").strip() or len(d["note"]) > 2000:
            raise ValueError(f"{d['item_id']}: a note of 1-2000 characters is required")

    rows = []
    for d in batch:
        it = items[d["item_id"]]
        ts = utcnow_iso()
        row = {"ts_utc": ts, "item_id": d["item_id"], "decision": d["decision"],
               "analyst": analyst, "note": d["note"].strip(), "tier": it["tier"], "via": via,
               "previous_decision": it.get("decision")}
        if extra:
            row.update(extra)
        rows.append(row)
        it.update({"decision": d["decision"], "decided_by": analyst, "decided_utc": ts,
                   "decision_note": row["note"], "decision_via": via})

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    with log_path.open("r", encoding="utf-8") as fh:
        life["decisions_recorded"] = sum(1 for line in fh if line.strip())
    tmp = lifecycle_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(life, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, lifecycle_path)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("batch")
    ap.add_argument("--analyst", required=True)
    a = ap.parse_args()
    batch = json.loads(Path(a.batch).read_text(encoding="utf-8"))
    rows = record(batch, a.analyst)
    print(f"recorded {len(rows)} decisions by {a.analyst}. No action executed.")


if __name__ == "__main__":
    main()
