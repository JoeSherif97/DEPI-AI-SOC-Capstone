#!/usr/bin/env python3
"""Week 3 -> Week 4 read-only integration tests (week3_bridge.py).

* Synthetic runs are built in a temporary folder with the Scenario Orchestrator's real
  file layout and field names: valid / missing / tampered receipts, approved /
  rejected / pending incidents, several runs, a malformed run, unlinked evidence.
  Real project evidence is never altered to test failures.
* The real run (ORCH-20261128T024937Z-e200e196) is read in place, read-only, if present.
  Set DEPI_WEEK3_RUNS to point at a copy of the Orchestration folder to test a copy.
* Every project file the tests read is hashed before and after: the suite fails if
  anything changed.

Run from any folder:   python -B Week-4/Dashboard-V2/Tests/test_week3_integration.py
"""
import hashlib
import json
import os
import secrets
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "Backend"
WEEK4 = HERE.parent.parent
ROOT = WEEK4.parent
sys.path.insert(0, str(BACKEND))

TMP = Path(tempfile.mkdtemp(prefix="depi_w3w4_"))

import auth  # noqa: E402
auth.INSTANCE_DIR = TMP / "instance"
auth.ACCOUNTS_FILE = auth.INSTANCE_DIR / "analysts.json"
auth.SECRET_FILE = auth.INSTANCE_DIR / "secret_key"
import app as dashboard  # noqa: E402
import week3_bridge as wb  # noqa: E402

REAL_RUNS = Path(os.environ.get("DEPI_WEEK3_RUNS") or
                 ROOT / "Week-3" / "Scenario-Orchestrator" / "Runs" / "Orchestration")
REAL_RUN = REAL_RUNS / "ORCH-20261128T024937Z-e200e196"
SSH = "INC-20261128-A1EA21D1"
SSH_RECEIPT_SHA = "20d5f8a808f19578671c17d4251c20b8bfc7c752c9880764316cc6d521285447"
SSH_EVIDENCE_SHA = "cb1ea5fe6e96eb4d67f57fc8727599e638dd6a507e666d4668a29a87c56137db"
SSH_PLAN_SHA = "691ea54666b83ca4c61acded7d1855ff170f70b2577795c7317494410887797d"


def snapshot(paths):
    out = {}
    for base in paths:
        if base.is_file():
            out[str(base)] = hashlib.sha256(base.read_bytes()).hexdigest()
        elif base.is_dir():
            for p in base.rglob("*"):
                if p.is_file():
                    out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


WATCHED = [REAL_RUNS, ROOT / "Week-2" / "Evidence" / "SIEM-OpenObserve",
           WEEK4 / "Output", WEEK4 / "Simulation", ROOT / "Week-3" / "SOAR" / "tickets"]
BEFORE = snapshot(WATCHED)


# ------------------------------------------------------------------ fixture builder

def sha(b):
    return hashlib.sha256(b).hexdigest()


def wjson(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2).encode("utf-8")
    path.write_bytes(raw)
    return raw


class Fixture:
    """A miniature repository: Week-2 evidence, a Week-4 incident.json, and runs."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(dir=TMP))
        self.ev = self.root / "Week-2" / "Evidence" / "SIEM-OpenObserve"
        self.runs = self.root / "Week-3" / "Scenario-Orchestrator" / "Runs" / "Orchestration"
        self.out = self.root / "Week-4" / "Output"
        self.cases = []

    def evidence(self, name, event_id):
        raw = wjson(self.ev / name, {"event_id": event_id, "fixture": True})
        return sha(raw)

    def week4_case(self, case_id, name, digest, tickets):
        self.cases.append({"case_id": case_id, "title": case_id + " fixture",
                           "tickets": [{"ticket_id": t} for t in tickets],
                           "evidence_files": [{"path": "Week-2/Evidence/SIEM-OpenObserve/" + name,
                                               "sha256": digest}]})
        wjson(self.out / "incident.json", {"cases": self.cases})

    def run(self, run_id, incidents, manifest_files, plans=None, receipts=None):
        rd = self.runs / run_id
        win = "D:\\Desktop\\DEPI-P5-OFFICIAL\\Week-3\\Scenario-Orchestrator\\Runs\\Orchestration\\" + run_id
        records = []
        for inc in incidents:
            records.append({"source_filename": inc["_file"], "source_sha256": inc["source_sha256"],
                            "status": "INCIDENT_PENDING_HUMAN_REVIEW", "incident_created": True,
                            "incident_id": inc["incident_id"], "ai_mode": "NEW_PROCESSING",
                            "validation_status": "PASS",
                            "validation_report": win + "\\Runs\\Validation\\" + inc["incident_id"] + "_v.json",
                            "validation_sha256": "0" * 64})
        wjson(rd / "execution_report.json", {"run_id": run_id, "status": "COMPLETED",
                                             "mode": "LAB_EXECUTION", "external_response_executed": False,
                                             "records": records})
        wjson(rd / "Runs" / "evidence_manifest.json", {"files": manifest_files})
        clean = [{k: v for k, v in i.items() if not k.startswith("_")} for i in incidents]
        wjson(rd / "Runs" / "Incidents" / "incidents.json", {"schema_version": "1.2.0", "incidents": clean})
        for iid, plan in (plans or {}).items():
            wjson(rd / "Runs" / "Playbooks" / "PB-RUN-000000000001" / f"{iid}_playbook.json", plan)
        for iid, body in (receipts or {}).items():
            p = rd / "Runs" / "ExecutionReceipts" / f"{iid}.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body)
        return rd

    def configure(self):
        wb.configure(self.root, self.out)


def incident(iid, name, digest, approval="PENDING", response="NOT_STARTED", status="NEW", audit=None, **extra):
    d = {"incident_id": iid, "internal_id": "i-" + iid, "alert_type": "SSH_BRUTE_FORCE",
         "severity": "Medium", "confidence": "Moderate", "incident_status": status,
         "approval_status": approval, "response_status": response,
         "evidence_reference": "D:\\Desktop\\DEPI-P5-OFFICIAL\\Week-2\\Evidence\\SIEM-OpenObserve\\" + name,
         "source_sha256": digest, "created_at_utc": "2026-11-28T02:51:10+00:00",
         "audit_history": audit or [{"timestamp_utc": "2026-11-28T02:51:10+00:00",
                                     "action": "INCIDENT_CREATED", "details": "x"}],
         "_file": name}
    d.update(extra)
    return d


def completed_incident(fx, run_id, iid, name, digest, receipt_ok=True, write_receipt=True, tamper=False):
    plan = {"incident_id": iid, "internal_id": "i-" + iid, "playbook_id": "PB-002",
            "playbook_name": "SSH Brute Force", "plan_status": "PENDING_HUMAN_APPROVAL",
            "investigation": [{"step_id": "INV-01", "description": "Review"}],
            "proposed_response": [], "recovery": []}
    plan_raw = json.dumps(plan, indent=2).encode()
    plan_sha = sha(plan_raw)
    receipt = {"incident_id": iid, "internal_id": "i-" + iid, "plan_sha256": plan_sha,
               "source_sha256": digest, "execution_mode": "SIMULATION_ONLY", "status": "COMPLETED",
               "external_actions_executed": 0, "steps_count": 1, "completed_at_utc": "2026-11-28T03:13:22+00:00",
               "steps": [{"phase": "investigation", "step_id": "INV-01", "description": "Review",
                          "status": "SIMULATED", "external_action_executed": False}]}
    receipt_raw = json.dumps(receipt, indent=2).encode()
    bound = sha(receipt_raw)
    if tamper:
        receipt["external_actions_executed"] = 1
        receipt_raw = json.dumps(receipt, indent=2).encode()     # bytes no longer match `bound`
    win = ("D:\\Desktop\\DEPI-P5-OFFICIAL\\Week-3\\Scenario-Orchestrator\\Runs\\Orchestration\\"
           + run_id + "\\Runs\\Playbooks\\PB-RUN-000000000001\\" + iid + "_playbook.json")
    inc = incident(iid, name, digest, approval="APPROVED", response="COMPLETED", status="CLOSED",
                   audit=[{"timestamp_utc": "t1", "action": "INCIDENT_CREATED", "details": "x"},
                          {"timestamp_utc": "t2", "action": "HUMAN_APPROVAL_APPROVE",
                           "details": "Approved playbook SHA256: " + plan_sha},
                          {"timestamp_utc": "t3", "action": "RESPONSE_STARTED", "details": "x"},
                          {"timestamp_utc": "t4", "action": "RESPONSE_COMPLETED", "details": "x"},
                          {"timestamp_utc": "t5", "action": "INCIDENT_STATUS_CHANGED",
                           "details": "RESOLVED -> CLOSED"}],
                   approved_plan_path=win, approved_plan_sha256=plan_sha,
                   execution_receipt_sha256=bound)
    return inc, plan, (receipt_raw if write_receipt else None)


def build_standard_fixture():
    fx = Fixture()
    files = {}
    for key, ev_id in (("ok", "aaa1"), ("missing", "aaa2"), ("tampered", "aaa3"),
                       ("rejected", "aaa4"), ("pending", "aaa5"), ("orphan", "aaa6")):
        name = f"SIEM_FX_{key}.json"
        files[key] = (name, fx.evidence(name, ev_id), ev_id)
    for key, cid in (("ok", "SIEM-FX-OK"), ("missing", "SIEM-FX-MISS"), ("tampered", "SIEM-FX-TAMP"),
                     ("rejected", "SIEM-FX-REJ"), ("pending", "SIEM-FX-PEND")):
        n, d, e = files[key]
        fx.week4_case(cid, n, d, [e])           # "orphan" deliberately has no Week 4 case
    run1 = "ORCH-20261128T000001Z-0000aaaa"
    inc_ok, plan_ok, r_ok = completed_incident(fx, run1, "INC-20261128-0000000A", *files["ok"][:2])
    inc_ms, plan_ms, _ = completed_incident(fx, run1, "INC-20261128-0000000B", *files["missing"][:2],
                                            write_receipt=False)
    inc_tp, plan_tp, r_tp = completed_incident(fx, run1, "INC-20261128-0000000C", *files["tampered"][:2],
                                               tamper=True)
    manifest = [{"filename": n, "sha256": d, "status": "READY_FOR_AI_REPROCESSING", "event_id": e}
                for n, d, e in files.values()]
    fx.run(run1, [inc_ok, inc_ms, inc_tp], manifest,
           plans={inc_ok["incident_id"]: plan_ok, inc_ms["incident_id"]: plan_ms,
                  inc_tp["incident_id"]: plan_tp},
           receipts={inc_ok["incident_id"]: r_ok, inc_tp["incident_id"]: r_tp})
    run2 = "ORCH-20261128T000002Z-0000bbbb"
    rej = incident("INC-20261128-0000000D", *files["rejected"][:2], approval="REJECTED",
                   response="CANCELLED", status="UNDER_INVESTIGATION",
                   audit=[{"timestamp_utc": "t1", "action": "INCIDENT_CREATED", "details": "x"},
                          {"timestamp_utc": "t2", "action": "HUMAN_APPROVAL_REJECT",
                           "details": "Human rejection recorded."}])
    pend = incident("INC-20261128-0000000E", *files["pending"][:2])
    orphan = incident("INC-20261128-0000000F", *files["orphan"][:2])
    fx.run(run2, [rej, pend, orphan], manifest)
    # a third, malformed run directory must be reported, not crash the page
    bad = fx.runs / "ORCH-20261128T000003Z-0000cccc"
    (bad / "Runs" / "Incidents").mkdir(parents=True)
    (bad / "execution_report.json").write_text("{not json", encoding="utf-8")
    # a folder that is not a run is ignored
    (fx.runs / "not-a-run").mkdir()
    fx.configure()
    return fx


class SyntheticRuns(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fx = build_standard_fixture()
        cls.before = snapshot([cls.fx.root])
        cls.data = wb.build_overview()
        cls.by_id = {i["incident_id"]: i for i in cls.data["incidents"]}

    def test_01_discovers_multiple_runs_and_skips_non_runs(self):
        ids = [r["run_id"] for r in self.data["runs"]]
        self.assertEqual(ids, ["ORCH-20261128T000001Z-0000aaaa", "ORCH-20261128T000002Z-0000bbbb",
                               "ORCH-20261128T000003Z-0000cccc"])

    def test_02_malformed_run_reported_gracefully(self):
        bad = self.data["runs"][2]
        self.assertTrue(any("malformed JSON" in p for p in bad["problems"]))
        self.assertEqual(bad["incidents_recorded"], 0)

    def test_03_receipt_verified(self):
        r = self.by_id["INC-20261128-0000000A"]
        self.assertEqual(r["receipt_status"], "VERIFIED")

    def test_04_receipt_missing_detected(self):
        self.assertEqual(self.by_id["INC-20261128-0000000B"]["receipt_status"], "MISSING")

    def test_05_receipt_tampered_detected_despite_completed_status(self):
        r = self.by_id["INC-20261128-0000000C"]
        self.assertEqual(r["receipt_status"], "INVALID")
        d = wb.build_detail("ORCH-20261128T000001Z-0000aaaa", "INC-20261128-0000000C")
        reasons = " ".join(d["receipt"]["reasons"])
        self.assertIn("does not match the hash bound", reasons)
        self.assertIn("external actions recorded", reasons)

    def test_06_not_applicable_for_rejected_and_pending(self):
        self.assertEqual(self.by_id["INC-20261128-0000000D"]["receipt_status"], "NOT APPLICABLE")
        self.assertEqual(self.by_id["INC-20261128-0000000E"]["receipt_status"], "NOT APPLICABLE")

    def test_07_states_displayed_as_recorded(self):
        self.assertEqual(self.by_id["INC-20261128-0000000A"]["human_decision"], "APPROVED")
        self.assertEqual(self.by_id["INC-20261128-0000000D"]["human_decision"], "REJECTED")
        self.assertEqual(self.by_id["INC-20261128-0000000E"]["human_decision"], "PENDING")
        o = self.data["overview"]
        self.assertEqual((o["orchestration_runs"], o["incidents"], o["approved"], o["rejected"],
                          o["pending_approvals"], o["completed_simulations"], o["closed"],
                          o["receipts_verified"], o["receipts_failed_or_invalid"], o["playbook_plans"]),
                         (3, 6, 3, 1, 2, 3, 3, 1, 2, 3))

    def test_08_correlation_by_evidence(self):
        c = self.by_id["INC-20261128-0000000A"]["correlation"]
        self.assertEqual((c["status"], c["case_id"]), ("LINKED", "SIEM-FX-OK"))
        self.assertTrue(all(c["checks"].values()))

    def test_09_unlinked_incident_labelled(self):
        c = self.by_id["INC-20261128-0000000F"]["correlation"]
        self.assertEqual(c["status"], wb.UNLINKED)
        self.assertIsNone(c["case_id"])

    def test_10_hash_mismatch_is_not_linked(self):
        # same filename as a Week 4 case but different bytes recorded -> must not link
        name = "SIEM_FX_ok.json"
        w4 = {name: [{"case_id": "SIEM-FX-OK", "title": "t", "recorded_sha256": "f" * 64, "ticket_ids": []}]}
        c = wb._correlate(name, "e" * 64, None, w4)
        self.assertEqual(c["status"], wb.UNLINKED)

    def test_11_lifecycle_does_not_invent_steps(self):
        d = wb.build_detail("ORCH-20261128T000002Z-0000bbbb", "INC-20261128-0000000E")
        steps = {s["name"]: s["status"] for s in d["lifecycle"]}
        self.assertEqual(steps["Human approval or rejection"], "PENDING")
        self.assertEqual(steps["Response simulation"], "NOT RECORDED")
        self.assertEqual(steps["Incident closure"], "NOT RECORDED")
        self.assertEqual(steps["Execution receipt"], "NOT RECORDED")
        self.assertEqual(len(d["lifecycle"]), 11)

    def test_12_approval_provenance_not_authenticated(self):
        d = wb.build_detail("ORCH-20261128T000001Z-0000aaaa", "INC-20261128-0000000A")
        prov = d["human_decision_provenance"]
        self.assertIs(prov["authenticated"], False)
        self.assertIs(prov["analyst_identity_recorded"], False)

    def test_13_path_traversal_refused(self):
        self.assertIsNone(wb.build_detail("ORCH-20261128T000001Z-0000aaaa", "INC-20261128-FFFFFFFF"))
        p, name = wb._evidence_path("..\\..\\secret.json")       # only the basename is ever used
        self.assertEqual((p.parent, name), (wb._CONFIG["evidence"], "secret.json"))
        rd = self.fx.runs / "ORCH-20261128T000001Z-0000aaaa"
        self.assertIsNone(wb._run_relative(rd, "C:\\Windows\\system32\\config\\SAM"))

    def test_14_fixture_untouched_by_reads(self):
        self.assertEqual(snapshot([self.fx.root]), self.before)


class RealRun(unittest.TestCase):
    """The actual Week 3 execution, read in place."""

    @classmethod
    def setUpClass(cls):
        if not (REAL_RUN / "execution_report.json").is_file():
            raise unittest.SkipTest("real orchestration run not present")
        wb.configure(ROOT, WEEK4 / "Output", runs_dir=REAL_RUNS)
        cls.data = wb.build_overview()
        cls.run_rec = next(r for r in cls.data["runs"] if r["run_id"] == REAL_RUN.name)
        cls.incs = [i for i in cls.data["incidents"] if i["run_id"] == REAL_RUN.name]
        cls.ssh = next(i for i in cls.incs if i["incident_id"] == SSH)

    def test_r1_execution_report_read(self):
        self.assertEqual(self.run_rec["status"], "COMPLETED")
        self.assertEqual(self.run_rec["evidence_records"], 8)
        self.assertIs(self.run_rec["external_response_executed"], False)
        self.assertEqual(len(self.run_rec["manual_review_records"]), 1)

    def test_r2_all_seven_incidents(self):
        self.assertEqual(len(self.incs), 7)

    def test_r3_ssh_correlates_to_siem_auth_002(self):
        c = self.ssh["correlation"]
        self.assertEqual(c["case_id"], "SIEM-AUTH-002")
        self.assertEqual(c["status"], "LINKED")
        self.assertEqual(self.ssh["evidence_sha256"], SSH_EVIDENCE_SHA)
        self.assertEqual(self.ssh["evidence_filename"], "SIEM06_Auth_002_AI_Triage_a823d14b61f061f795.json")

    def test_r4_every_incident_links_by_evidence_or_is_labelled(self):
        for i in self.incs:
            c = i["correlation"]
            self.assertTrue(c["case_id"] or c["status"] == wb.UNLINKED, i["incident_id"])
        linked = {i["incident_id"]: i["correlation"]["case_id"] for i in self.incs}
        self.assertEqual(sorted(set(linked.values())),
                         ["SIEM-AUTH-002", "SIEM-EXCH-005", "SIEM-MAL-003", "SIEM-WEB-001", "SIEM-WEB-004"])

    def test_r5_ssh_receipt_sha256(self):
        d = wb.build_detail(REAL_RUN.name, SSH)
        r = d["receipt"]
        self.assertEqual(r["actual_sha256"], SSH_RECEIPT_SHA)
        self.assertEqual(r["expected_sha256"], SSH_RECEIPT_SHA)
        plan_present = any((REAL_RUN / "Runs" / "Playbooks").glob(f"*/{SSH}_playbook.json"))
        if plan_present:
            self.assertEqual(r["status"], "VERIFIED", r["reasons"])
            self.assertEqual(d["plan_sha256"], SSH_PLAN_SHA)
        else:   # copy without the (deeply nested) playbook folder
            self.assertEqual(r["reasons"], ["approved plan file not found in this run"])

    def test_r6_recorded_states(self):
        self.assertEqual((self.ssh["human_decision"], self.ssh["response_status"], self.ssh["incident_status"]),
                         ("APPROVED", "COMPLETED", "CLOSED"))
        states = sorted(i["human_decision"] for i in self.incs)
        self.assertEqual(states.count("PENDING"), 5)
        self.assertEqual(states.count("REJECTED"), 1)
        others = [i for i in self.incs if i["incident_id"] != SSH]
        self.assertTrue(all(i["receipt_status"] == "NOT APPLICABLE" for i in others))

    def test_r7_ssh_lifecycle(self):
        d = wb.build_detail(REAL_RUN.name, SSH)
        s = {x["name"]: x for x in d["lifecycle"]}
        self.assertEqual(s["Human approval or rejection"]["status"], "APPROVED")
        self.assertEqual(s["Incident closure"]["status"], "CLOSED")
        self.assertIs(s["Human approval or rejection"]["info"]["provenance"]["authenticated"], False)


class DashboardApi(unittest.TestCase):
    """New routes behind the existing sign-in; existing routes unchanged."""

    @classmethod
    def setUpClass(cls):
        cls.fx = build_standard_fixture()
        pw = "Tt9!" + secrets.token_urlsafe(18)
        auth.set_password("mohammed_walid", pw)
        auth.reset_throttling()
        dashboard.app.config["TESTING"] = True
        cls.client = dashboard.app.test_client()
        cls.anon = dashboard.app.test_client()
        r = cls.client.post("/api/auth/login", json={"username": "mohammed_walid", "password": pw})
        assert r.status_code == 200

    def setUp(self):
        self.fx.configure()

    def test_a1_requires_sign_in(self):
        self.assertEqual(self.anon.get("/api/week3/executions").status_code, 401)

    def test_a2_overview_and_detail(self):
        d = self.client.get("/api/week3/executions").get_json()
        self.assertEqual(d["overview"]["incidents"], 6)
        r = self.client.get("/api/week3/executions/ORCH-20261128T000001Z-0000aaaa/INC-20261128-0000000A")
        self.assertEqual(r.get_json()["receipt"]["status"], "VERIFIED")

    def test_a3_bad_ids_404(self):
        for url in ("/api/week3/executions/..%2F..%2Fetc/INC-20261128-0000000A",
                    "/api/week3/executions/ORCH-20261128T000001Z-0000aaaa/INC-..",
                    "/api/week3/executions/ORCH-20261128T000001Z-0000aaaa/INC-20261128-FFFFFFFF"):
            self.assertEqual(self.client.get(url).status_code, 404, url)

    def test_a4_write_methods_not_allowed(self):
        csrf = self.client.get("/api/auth/me").get_json()["csrf_token"]
        r = self.client.post("/api/week3/executions", headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 405)

    def test_a5_existing_routes_unchanged(self):
        for route in ("/api/health", "/api/incidents", "/api/lifecycle", "/api/decisions",
                      "/api/timeline", "/api/reports", "/api/report-center"):
            self.assertEqual(self.client.get(route).status_code, 200, route)
        inc = self.client.get("/api/incidents").get_json()
        self.assertEqual(len(inc["cases"]), 19)
        self.assertNotIn("week3_execution", inc)      # no second source of truth injected


def tearDownModule():
    after = snapshot(WATCHED)
    changed = sorted(k for k in set(BEFORE) | set(after) if BEFORE.get(k) != after.get(k))
    shutil.rmtree(TMP, ignore_errors=True)
    if changed:
        raise AssertionError("project files changed during tests: " + ", ".join(changed[:10]))
    print(f"SOURCE DATA UNCHANGED: {len(after)} files verified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
