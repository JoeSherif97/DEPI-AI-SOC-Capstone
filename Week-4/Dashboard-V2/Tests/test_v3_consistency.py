#!/usr/bin/env python3
"""DEPI P5 V3 - cross-week consistency and review-workflow tests.

Isolated like test_dashboard_api.py: data the backend reads is copied to a temporary
folder, accounts use random run-time passwords, and nothing in the project is written.
No network, no Ollama, no OpenObserve, no response execution.

Run from any folder:   python -B Week-4/Dashboard-V2/Tests/test_v3_consistency.py
"""
import hashlib
import json
import secrets
import shutil
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "Backend"
WEEK4 = HERE.parent.parent
ROOT = WEEK4.parent
SOAR = ROOT / "Week-3" / "SOAR"
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(WEEK4 / "IR"))
sys.path.insert(0, str(SOAR))

TMP = Path(tempfile.mkdtemp(prefix="depi_v3_"))

import auth  # noqa: E402
auth.INSTANCE_DIR = TMP / "instance"
auth.ACCOUNTS_FILE = auth.INSTANCE_DIR / "analysts.json"
auth.SECRET_FILE = auth.INSTANCE_DIR / "secret_key"

import app as dashboard  # noqa: E402
import case_overlay  # noqa: E402
import record_decisions  # noqa: E402
import review_ticket  # noqa: E402

DATA = TMP / "Week-4"
for name in ("Output", "Reports", "Simulation"):
    shutil.copytree(WEEK4 / name, DATA / name)
dashboard.OUTPUT_DIR = DATA / "Output"
dashboard.REPORTS_DIR = DATA / "Reports"
dashboard.SIMULATION_DIR = DATA / "Simulation"

PASSWORD = "Tt9!" + secrets.token_urlsafe(18)
auth.set_password("mohammed_walid", PASSWORD)

SEVERITY = {"Critical", "High", "Medium", "Low", "Informational"}
CONFIDENCE = {"High", "Moderate", "Low"}
DISPOSITION = {"CONFIRMED_INCIDENT", "POTENTIAL_INCIDENT", "SUSPICIOUS_ACTIVITY",
               "BENIGN_ACTIVITY", "INSUFFICIENT_EVIDENCE"}
TICKET_STATUS = {"Approved", "Rejected", "Deferred", "Corrected", "Pending Review"}

PROTECTED = sorted([p for p in (SOAR / "tickets").glob("*.json")]
                   + [p for p in (SOAR / "audit").glob("*.jsonl")]
                   + [WEEK4 / "Output" / "ir_lifecycle.json",
                      WEEK4 / "Simulation" / "analyst_decisions.jsonl",
                      WEEK4 / "Simulation" / "case_classifications.json"])
BEFORE = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in PROTECTED}


def j(p):
    return json.loads(Path(p).read_text(encoding="utf-8-sig"))


class V3Consistency(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        auth.reset_throttling()
        dashboard.app.config["TESTING"] = True
        cls.client = dashboard.app.test_client()
        r = cls.client.post("/api/auth/login", json={"username": "mohammed_walid", "password": PASSWORD},
                            )
        assert r.status_code == 200, r.data
        cls.incidents = cls.client.get("/api/incidents").get_json()
        cls.lifecycle = cls.client.get("/api/lifecycle").get_json()
        cls.decisions = cls.client.get("/api/decisions").get_json()

    # ---- Task 1: classification ------------------------------------------------
    def test_all_19_cases_accessible_and_classified(self):
        cases = self.incidents["cases"]
        self.assertEqual(len(cases), 19)
        self.assertEqual(len({c["case_id"] for c in cases}), 19)
        s = self.incidents["classification_summary"]
        self.assertEqual((s["classified"], s["unclassified"], s["analyst_classified"]), (19, 0, 19))

    def test_classification_uses_valid_enums(self):
        for c in self.incidents["cases"]:
            a = c["assessment"]
            self.assertIn(a["severity"], SEVERITY, c["case_id"])
            self.assertIn(a["confidence"], CONFIDENCE, c["case_id"])
            self.assertIn(a["disposition"], DISPOSITION, c["case_id"])
            self.assertIn(a["qa_status"], {"Approved", "Corrected"}, c["case_id"])
            self.assertTrue(c["classification"]["analyst_note"].strip())

    def test_no_potential_case_promoted_to_confirmed(self):
        disp = Counter(c["assessment"]["disposition"] for c in self.incidents["cases"])
        self.assertEqual(disp.get("CONFIRMED_INCIDENT", 0), 0)
        for c in self.incidents["cases"]:
            if c["benign_control"]:
                self.assertEqual(c["assessment"]["disposition"], "BENIGN_ACTIVITY", c["case_id"])

    def test_summary_counts_match_case_records(self):
        cases = self.incidents["cases"]
        by_sev = Counter(c["assessment"]["severity"] for c in cases)
        self.assertEqual(by_sev, Counter(self.incidents["classification_summary"]["by_severity"]))

    def test_ai_values_preserved_next_to_analyst_values(self):
        c = next(x for x in self.incidents["cases"] if x["case_id"] == "SIEM-WEB-004")
        self.assertEqual(c["ai"]["severity"], "High")             # recorded AI value untouched
        self.assertEqual(c["assessment"]["ai_severity"], "High")
        self.assertEqual(c["assessment"]["severity"], "Medium")   # analyst value

    # ---- Task 2: tickets ----------------------------------------------------------
    def test_ticket_status_is_live_and_reviewed(self):
        seen = 0
        for c in self.incidents["cases"]:
            for t in c["tickets"]:
                live = j(SOAR / "tickets" / f"{t['ticket_id']}.json")
                self.assertEqual(t["review_status"], live["review_status"])
                self.assertIn(t["review_status"], TICKET_STATUS)
                self.assertNotEqual(t["review_status"], "Pending Review", t["ticket_id"])
                self.assertEqual(t["review_status_recorded"], "Pending Review")   # snapshot kept
                d = t["analyst_decision"]
                self.assertIn(d["decision"], {"APPROVE", "REJECT", "DEFER"})
                self.assertGreater(len(d["note"]), 120)
                seen += 1
        self.assertEqual(seen, 7)

    def test_ticket_notes_are_case_specific(self):
        notes = [t["analyst_decision"]["note"] for c in self.incidents["cases"] for t in c["tickets"]]
        self.assertEqual(len(set(notes)), len(notes))

    def test_web004_three_distinct_tickets_not_duplicates(self):
        c = next(x for x in self.incidents["cases"] if x["case_id"] == "SIEM-WEB-004")
        labels = [t["label"] for t in c["tickets"]]
        self.assertEqual(len(labels), 3)
        self.assertEqual(len(set(labels)), 3)
        self.assertTrue(all(lb.startswith("transaction ") for lb in labels))

    # ---- Task 3/4: response items ---------------------------------------------------
    def test_exch005_has_case_level_response_items(self):
        items = [i for i in self.lifecycle["items"] if i["case_id"] == "SIEM-EXCH-005"]
        self.assertTrue(items)
        self.assertTrue(all(not i.get("ticket_id") for i in items))   # catalog + T2 only
        self.assertEqual(len([i for i in items if i["tier"] != "T2"]), 5)

    def test_every_decidable_item_has_a_current_decision_and_note(self):
        for i in self.lifecycle["items"]:
            if i["tier"] == "T2":
                self.assertEqual(i["decision"], "prohibited_by_design")
                continue
            self.assertIn(i["decision"], record_decisions.allowed_for(i["tier"]), i["item_id"])
            self.assertTrue((i.get("decision_note") or "").strip(), i["item_id"])
            self.assertEqual(i["decided_by"], "Mohammed Walid", i["item_id"])

    def test_lifecycle_matches_latest_log_entry(self):
        latest = {}
        for r in self.decisions["records"]:
            latest[r["item_id"]] = r
        for i in self.lifecycle["items"]:
            if i["tier"] == "T2":
                self.assertNotIn(i["item_id"], latest)
                continue
            self.assertEqual(latest[i["item_id"]]["decision"], i["decision"], i["item_id"])

    def test_history_preserved_and_new_records_marked(self):
        recs = self.decisions["records"]
        self.assertGreaterEqual(len(recs), 47 + 45)
        v3 = [r for r in recs if r.get("via") == "V3_OPERATIONAL_REVIEW"]
        self.assertEqual(len(v3), 45)
        for r in v3:
            self.assertIs(r["authenticated"], False)
            self.assertIn("recorded_by", r)
            self.assertIn("previous_decision", r)
        notes = [r["note"] for r in v3]
        self.assertEqual(len(set(notes)), len(notes))
        # the 47 historical records are still first and unchanged in order
        self.assertEqual(recs[0]["ts_utc"], "2026-11-24T15:25:41+00:00")

    def test_no_duplicate_response_items(self):
        ids = [i["item_id"] for i in self.lifecycle["items"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_tier2_still_refused_by_api(self):
        t2 = next(i for i in self.lifecycle["items"] if i["tier"] == "T2")
        csrf = self.client.get("/api/auth/me").get_json()["csrf_token"]
        r = self.client.post("/api/decisions", json={"item_id": t2["item_id"], "decision": "approved", "note": "x"},
                             headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 403)

    # ---- MITRE ------------------------------------------------------------------------
    def test_mitre_review_annotated(self):
        lt02 = next(x for x in self.incidents["cases"] if x["case_id"] == "LT-02")
        techs = {a["technique"]: a for a in lt02["attack"]}
        self.assertIn("T1548.001", techs)
        self.assertEqual(techs["T1548.003"]["analyst_review"], "retained_secondary")

    # ---- reports ----------------------------------------------------------------------
    def test_addendum_report_listed_and_consistent(self):
        names = [r["filename"] for r in self.client.get("/api/reports").get_json()["reports"]]
        self.assertIn("08_V3_Operational_Review_Addendum.md", names)
        text = (DATA / "Reports" / "08_V3_Operational_Review_Addendum.md").read_text(encoding="utf-8")
        self.assertIn("| Confirmed Incident | 0 |", text)
        self.assertIn("SIMULATION ONLY", text)

    def test_original_reports_unchanged(self):
        # Reports 01-07 are the historical Week-4 record; V3 adds 08 only.
        for n in ("01", "04", "06"):
            text = next((WEEK4 / "Reports").glob(n + "_*.md")).read_text(encoding="utf-8")
            self.assertNotIn("V3_OPERATIONAL_REVIEW", text)


class V3Workflows(unittest.TestCase):
    """The two recording tools, exercised on throw-away copies."""

    def test_ticket_review_changes_only_review_fields(self):
        d = Path(tempfile.mkdtemp(dir=TMP))
        src = next((SOAR / "tickets").glob("*.json"))
        (d / "tickets").mkdir()
        (d / "audit").mkdir()
        raw = json.loads(src.read_text(encoding="utf-8"))
        raw["review_status"], raw["analyst_decision"] = "Pending Review", None
        p = d / "tickets" / src.name
        p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        before = json.loads(p.read_text(encoding="utf-8"))
        review_ticket.review(d / "tickets", d / "audit", src.stem[:8], "defer", "Tester",
                             "Deferred in a unit test pending more evidence.")
        after = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(after["review_status"], "Deferred")
        for k in before:
            if k not in ("review_status", "analyst_decision"):
                self.assertEqual(before[k], after[k], k)
        self.assertEqual(len((d / "audit" / f"{src.stem}.jsonl").read_text().splitlines()), 1)

    def test_ticket_review_refuses_bad_input(self):
        d = Path(tempfile.mkdtemp(dir=TMP))
        shutil.copytree(SOAR / "tickets", d / "tickets")
        with self.assertRaises(ValueError):
            review_ticket.review(d / "tickets", d / "audit", "a823d14b", "execute", "T", "x" * 40)
        with self.assertRaises(ValueError):
            review_ticket.review(d / "tickets", d / "audit", "a823d14b", "approve", "T", "too short")

    def test_record_decisions_is_atomic_and_enforces_tiers(self):
        d = Path(tempfile.mkdtemp(dir=TMP))
        life, log = d / "ir_lifecycle.json", d / "log.jsonl"
        shutil.copy(WEEK4 / "Output" / "ir_lifecycle.json", life)
        log.write_text("", encoding="utf-8")
        items = j(life)["items"]
        t0 = next(i for i in items if i["tier"] == "T0")
        t1 = next(i for i in items if i["tier"] == "T1")
        t2 = next(i for i in items if i["tier"] == "T2")
        bad_batches = [
            [{"item_id": t1["item_id"], "decision": "approved", "note": "ok"},
             {"item_id": t2["item_id"], "decision": "approved", "note": "x"}],          # T2
            [{"item_id": t0["item_id"], "decision": "rejected", "note": "x"}],          # T0 cannot be rejected
            [{"item_id": t1["item_id"], "decision": "approved", "note": " "}],          # no note
            [{"item_id": "nope", "decision": "approved", "note": "x"}],
        ]
        snap = life.read_bytes()
        for b in bad_batches:
            with self.assertRaises(ValueError):
                record_decisions.record(b, "T", lifecycle_path=life, log_path=log)
            self.assertEqual(life.read_bytes(), snap)
            self.assertEqual(log.read_text(), "")
        record_decisions.record([{"item_id": t1["item_id"], "decision": "deferred", "note": "unit test"}],
                                "T", lifecycle_path=life, log_path=log)
        self.assertEqual(next(i for i in j(life)["items"] if i["item_id"] == t1["item_id"])["decision"], "deferred")
        self.assertEqual(len(log.read_text().splitlines()), 1)


def tearDownModule():
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in PROTECTED}
    changed = [str(p) for p in PROTECTED if after[p] != BEFORE[p]]
    shutil.rmtree(TMP, ignore_errors=True)
    if changed:
        raise AssertionError("project files were modified by the tests: " + ", ".join(changed))
    print("PROJECT DATA UNCHANGED:", len(PROTECTED), "files verified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
