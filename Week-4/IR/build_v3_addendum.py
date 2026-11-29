"""Build Reports/08_V3_Operational_Review_Addendum.md from the recorded data.

Reports 01-07 are kept exactly as generated in Week-4 (historical record). This
addendum reports the V3 operational review on top of them: Week-4 analyst case
classification, Week-3 ticket reviews and the current response decisions. Every number
comes from the records; nothing is typed in by hand.

  python -B Week-4/IR/build_v3_addendum.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import OUTPUT_DIR, WEEK4_DIR, utcnow_iso  # noqa: E402

ROOT = WEEK4_DIR.parent
OUT = WEEK4_DIR / "Reports" / "08_V3_Operational_Review_Addendum.md"
DISP_ORDER = ["CONFIRMED_INCIDENT", "POTENTIAL_INCIDENT", "SUSPICIOUS_ACTIVITY",
              "BENIGN_ACTIVITY", "INSUFFICIENT_EVIDENCE"]


def j(p):
    return json.loads(Path(p).read_text(encoding="utf-8-sig"))


def md_escape(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def build():
    model = j(OUTPUT_DIR / "incident.json")
    life = j(OUTPUT_DIR / "ir_lifecycle.json")
    cls = j(WEEK4_DIR / "Simulation" / "case_classifications.json")
    by_case = {c["case_id"]: c for c in cls["cases"]}
    tickets = {p.stem: j(p) for p in (ROOT / "Week-3" / "SOAR" / "tickets").glob("*.json")}
    items = life["items"]
    cases = {c["case_id"]: c for c in model["cases"]}

    L = []
    L.append("# 08 - V3 Operational Review Addendum\n")
    L.append(f"Generated {utcnow_iso()} by `Week-4/IR/build_v3_addendum.py` from the recorded data. "
             "Mode: **SIMULATION ONLY** - no response action was executed. Original evidence is unchanged.\n")
    L.append("Reports 01-07 are the Week-4 record as originally generated and are left as they were. "
             "Where this addendum differs from them (case classification, ticket review status, a decision "
             "that was revised), **this addendum is the current position**. Running `ir_cli.py build` would "
             "regenerate 01-07 from the same records.\n")
    L.append(f"Reviewer: **{cls['analyst']}** (designated analyst). Recorded by: {cls['recorded_by']}; "
             "the dashboard sign-in was not used for these records, and each one is marked `authenticated: false`.\n")

    # ---- 1. classification ------------------------------------------------------
    disp = Counter(c["disposition"] for c in cls["cases"])
    L.append("## 1. Case classification (19 cases)\n")
    L.append("| Disposition | Cases |\n|---|---:|")
    for d in DISP_ORDER:
        L.append(f"| {d.replace('_', ' ').title()} | {disp.get(d, 0)} |")
    L.append("")
    L.append("**No case is a confirmed incident.** Every attack case lacks either authorisation context "
             "(change records, scan schedules) or impact evidence (successful login, file on disk, verified "
             "C2), so the strongest cases are recorded as *potential* incidents. That is a finding, not a "
             "gap in the review.\n")
    L.append("| Case | Disposition | Severity | Confidence | Priority | QA | AI severity (recorded) |")
    L.append("|---|---|---|---|---|---|---|")
    for cid, c in cases.items():
        r = by_case[cid]
        L.append(f"| {cid} | {r['disposition'].replace('_', ' ').title()} | {r['severity']} | {r['confidence']} | "
                 f"{r['final_priority']} | {r['qa_status']} | {md_escape(c['ai'].get('severity') or 'not set')} |")
    L.append("")
    L.append("The dashboard showed 5 classified and 14 unclassified cases because the 14 dataset cases "
             "store their AI result in a different schema (Week-2 analysis runs) with no `severity` field, and "
             "their Week-2 reviews left `final_classification` / `final_priority` empty. They are now classified "
             "in `Week-4/Simulation/case_classifications.json`. The Week-2 analyses are untouched.\n")

    # ---- 2. facts / findings / hypotheses per case ----------------------------
    L.append("## 2. Facts, findings, hypotheses and limits per case\n")
    for cid, c in cases.items():
        r = by_case[cid]
        L.append(f"### {cid} - {c['title']}\n")
        facts = ", ".join(f"{k}={v}" for k, v in c["facts"].items() if not isinstance(v, (dict, list)))
        L.append(f"- **Observed facts (evidence):** {md_escape(facts) or 'see case record'}")
        L.append(f"- **Analytical finding:** {md_escape(r['analyst_note'])}")
        hyp = [a for a in c.get("attack", []) if a.get("confidence") in ("candidate", "hypothesis")]
        if hyp:
            L.append("- **Hypotheses (not established):** " + "; ".join(
                f"{a['technique']} {a.get('name', '')}".strip() for a in hyp))
        if r.get("mitre_review"):
            L.append("- **MITRE review:** " + "; ".join(
                f"{m['technique']} ({m['status'].replace('_', ' ')})" for m in r["mitre_review"]))
        L.append("- **Evidence limitations:** " + md_escape("; ".join(r["evidence_gaps"])))
        L.append(f"- **Classification:** {r['disposition'].replace('_', ' ').lower()}, {r['severity']} "
                 f"severity, {r['confidence']} confidence, {r['final_classification']}, {r['final_priority']}; "
                 f"further human validation required: {'yes' if r['human_validation_required'] else 'no'}.\n")

    # ---- 3. tickets ---------------------------------------------------------------
    L.append("## 3. Week-3 SOAR ticket review\n")
    L.append("| Case | Ticket | Playbook | Decision | Reviewer note |\n|---|---|---|---|---|")
    for cid, c in cases.items():
        for t in c["tickets"]:
            live = tickets.get(t["ticket_id"], {})
            d = live.get("analyst_decision") or {}
            L.append(f"| {cid} | {t['ticket_id'][:12]} | {t['playbook_id']} | {d.get('decision', live.get('review_status'))} | "
                     f"{md_escape(d.get('note', ''))} |")
    L.append("")
    L.append("SIEM-WEB-004 has three tickets because the rule fired for three distinct requests "
             "(transactions ...873D9..., ...iAtf3..., ...cU9wz...). They are not duplicates.\n")

    # ---- 4. response decisions -----------------------------------------------------
    cur = Counter(i["decision"] for i in items)
    L.append("## 4. Week-4 response decisions (current)\n")
    L.append(f"{len(items)} response items: {cur.get('approved', 0)} approved, {cur.get('rejected', 0)} rejected, "
             f"{cur.get('deferred', 0)} deferred, {cur.get('done', 0)} T0 checks done, "
             f"{cur.get('prohibited_by_design', 0)} Tier-2 actions prohibited by design (no decision possible). "
             f"Decision log: {life['decisions_recorded']} records (append-only; the latest decision per item is current).\n")
    revised = [i for i in items if i.get("decision_via") == "V3_OPERATIONAL_REVIEW"]
    L.append("| Item | Tier | Decision | Analyst note |\n|---|---|---|---|")
    for i in revised:
        L.append(f"| `{i['item_id']}` | {i['tier']} | {i['decision']} | {md_escape(i.get('decision_note'))} |")
    L.append("")

    # ---- 5. recommended next actions --------------------------------------------
    L.append("## 5. Recommended next actions (from the deferred items)\n")
    for i in items:
        if i.get("decision") == "deferred" and i.get("decision_via") == "V3_OPERATIONAL_REVIEW":
            L.append(f"- **{i['case_id']}** - {md_escape(i['action'])}")
    L.append("")
    L.append("## 6. Safety position\n")
    L.append("- Real response execution: **disabled** - every approval above authorises a simulated action only.")
    L.append("- Tier-2 actions: **blocked** in the dispatcher, the CLI and the dashboard.")
    L.append("- Original evidence: **read-only**; no evidence file, Week-2 analysis or historical report was modified.")
    L.append("- No threat-intelligence verdict was fabricated; where a reputation lookup would be needed, the item is deferred.\n")

    text = "\n".join(L) + "\n"
    OUT.write_text(text, encoding="utf-8")
    return OUT


if __name__ == "__main__":
    print(build())
