#!/usr/bin/env python3
"""DEPI P5 Dashboard-V2 - API, authentication and authorisation tests (Phase 1B).

Fully isolated:
  * Week-4 Output/, Reports/ and Simulation/ are copied to a temporary folder and
    the backend is pointed at the copy - committed project data is never written.
  * Analyst accounts and the session secret are created in a temporary folder with
    random passwords generated at run time (no password exists in source code).
  * No network, no Ollama, no OpenObserve, no response execution.

Run from any folder:   python -B Week-4/Dashboard-V2/Tests/test_dashboard_api.py
Requires Flask (Week-4/Dashboard-V2/requirements.txt).
"""
import hashlib
import json
import secrets
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "Backend"
WEEK4 = HERE.parent.parent
sys.path.insert(0, str(BACKEND))

TMP = Path(tempfile.mkdtemp(prefix="depi_p1b_dash_"))

import auth  # noqa: E402

# Redirect account storage BEFORE the app is imported (it reads the secret at import).
auth.INSTANCE_DIR = TMP / "instance"
auth.ACCOUNTS_FILE = auth.INSTANCE_DIR / "analysts.json"
auth.SECRET_FILE = auth.INSTANCE_DIR / "secret_key"

import app as dashboard  # noqa: E402

# Isolated copy of the data the backend reads and writes.
DATA = TMP / "Week-4"
for name in ("Output", "Reports", "Simulation"):
    shutil.copytree(WEEK4 / name, DATA / name)
dashboard.OUTPUT_DIR = DATA / "Output"
dashboard.REPORTS_DIR = DATA / "Reports"
dashboard.SIMULATION_DIR = DATA / "Simulation"
dashboard.REPORT_CENTER_SOURCES["final_reports"] = dashboard.REPORTS_DIR
dashboard.REPORT_CENTER_SOURCES["ai_assessments"] = dashboard.OUTPUT_DIR / "ai_assessments"
dashboard.REPORT_CENTER_SOURCES["ai_drafts"] = dashboard.OUTPUT_DIR / "ai_drafts"

PASSWORDS = {u: "Tt9!" + secrets.token_urlsafe(18) for u in auth.ANALYSTS}
for user, pw in PASSWORDS.items():
    auth.set_password(user, pw)

PROTECTED = [WEEK4 / "Output" / "ir_lifecycle.json", WEEK4 / "Simulation" / "analyst_decisions.jsonl"]
PROTECTED_HASHES = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in PROTECTED}


def lifecycle_item(tier, pending_only=False):
    data = json.loads((dashboard.OUTPUT_DIR / "ir_lifecycle.json").read_text(encoding="utf-8-sig"))
    for item in data["items"]:
        if item.get("tier") == tier and item.get("decision") != "prohibited_by_design":
            return item
    raise AssertionError("no item for tier " + tier)


def prohibited_item():
    data = json.loads((dashboard.OUTPUT_DIR / "ir_lifecycle.json").read_text(encoding="utf-8-sig"))
    return next(i for i in data["items"] if i.get("decision") == "prohibited_by_design")


class DashboardTests(unittest.TestCase):

    def setUp(self):
        auth.reset_throttling()
        dashboard.app.config["TESTING"] = True
        self.client = dashboard.app.test_client()

    def login(self, user="mohammed_walid", password=None, client=None):
        client = client or self.client
        r = client.post("/api/auth/login", json={"username": user,
                                                  "password": password or PASSWORDS[user]})
        return r

    def signed_in(self, user="mohammed_walid"):
        r = self.login(user)
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()["csrf_token"]

    # ---------------------------------------------------------------- authentication
    def test_unauthenticated_api_is_refused(self):
        for path in ("/api/incidents", "/api/lifecycle", "/api/decisions", "/api/reports",
                     "/api/report-center", "/api/timeline", "/api/ai/assessments", "/api/auth/me"):
            self.assertEqual(self.client.get(path).status_code, 401, path)

    def test_unauthenticated_page_redirects_to_login(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/login"))
        self.assertEqual(self.client.get("/login").status_code, 200)

    def test_health_is_public_and_identifies_instance(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["instance_id"], dashboard.INSTANCE_ID)
        self.assertTrue(body["authentication"]["required"])
        self.assertFalse(body["real_response_execution"])

    def test_wrong_password_and_unknown_user_refused(self):
        self.assertEqual(self.login(password="Wrong-password-123!").status_code, 401)
        self.assertEqual(self.login(user="not_an_analyst", password="Whatever-123!").status_code, 401)

    def test_login_sets_secure_session_cookie(self):
        r = self.login()
        self.assertEqual(r.status_code, 200)
        cookie = r.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn(PASSWORDS["mohammed_walid"], cookie)
        me = self.client.get("/api/auth/me").get_json()
        self.assertEqual(me["user"]["username"], "mohammed_walid")
        self.assertEqual(me["user"]["display_name"], "Mohammed Walid")

    def test_bruteforce_lockout(self):
        for _ in range(auth.MAX_FAILURES):
            self.assertEqual(self.login(user="youssef_sherif", password="Bad-pass-0000!").status_code, 401)
        r = self.login(user="youssef_sherif")   # correct password, but locked
        self.assertEqual(r.status_code, 429)
        auth.reset_throttling()
        self.assertEqual(self.login(user="youssef_sherif").status_code, 200)

    def test_logout_ends_session(self):
        csrf = self.signed_in()
        self.assertEqual(self.client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code, 200)
        self.assertEqual(self.client.get("/api/incidents").status_code, 401)

    def test_disabled_account_cannot_sign_in_and_loses_session(self):
        self.signed_in("shahinda_jamal")
        auth.set_active("shahinda_jamal", False)
        try:
            self.assertEqual(self.client.get("/api/incidents").status_code, 401)
            self.assertEqual(self.login("shahinda_jamal").status_code, 401)
        finally:
            auth.set_active("shahinda_jamal", True)

    def test_cross_origin_login_refused(self):
        r = self.client.post("/api/auth/login", headers={"Origin": "http://evil.example"},
                             json={"username": "mohammed_walid", "password": PASSWORDS["mohammed_walid"]})
        self.assertEqual(r.status_code, 403)

    def test_foreign_host_header_refused(self):
        self.assertEqual(self.client.get("/api/health", headers={"Host": "evil.example:5050"}).status_code, 403)

    def test_passwords_stored_only_as_hashes(self):
        text = auth.ACCOUNTS_FILE.read_text(encoding="utf-8")
        for pw in PASSWORDS.values():
            self.assertNotIn(pw, text)
        accounts = json.loads(text)["accounts"]
        self.assertEqual(set(accounts), set(auth.ANALYSTS))
        for a in accounts.values():
            self.assertTrue(a["password_hash"].startswith(("scrypt:", "pbkdf2:")), a["password_hash"][:10])

    def test_weak_password_rejected(self):
        with self.assertRaises(ValueError):
            auth.set_password("youssef_sherif", "short")
        with self.assertRaises(ValueError):
            auth.set_password("youssef_sherif", "youssef_sherif_2026!")
        with self.assertRaises(ValueError):
            auth.set_password("someone_else", "Valid-Password-2026!")

    def test_security_headers(self):
        r = self.client.get("/login")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")

    # ---------------------------------------------------------------- decisions
    def test_decision_requires_csrf(self):
        self.signed_in()
        item = lifecycle_item("T1")
        r = self.client.post("/api/decisions", json={"item_id": item["item_id"], "decision": "deferred"})
        self.assertEqual(r.status_code, 403)

    def test_decision_identity_comes_from_session(self):
        csrf = self.signed_in("youssef_sherif")
        item = lifecycle_item("T1")
        r = self.client.post("/api/decisions", headers={"X-CSRF-Token": csrf},
                             json={"item_id": item["item_id"], "decision": "deferred",
                                   "analyst": "Spoofed Name", "note": "isolated test"})
        self.assertEqual(r.status_code, 200, r.get_json())
        rec = r.get_json()["record"]
        self.assertEqual(rec["analyst"], "Youssef Sherif")
        self.assertEqual(rec["analyst_username"], "youssef_sherif")
        self.assertTrue(rec["authenticated"])
        self.assertFalse(r.get_json()["execution"])
        last = (dashboard.SIMULATION_DIR / "analyst_decisions.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1]
        self.assertEqual(json.loads(last)["analyst"], "Youssef Sherif")
        # schema the Week-4 lifecycle rebuild relies on (ir_lifecycle.latest_decisions)
        for key in ("ts_utc", "item_id", "decision", "analyst", "note", "tier", "via"):
            self.assertIn(key, json.loads(last))

    def test_tier_rules_match_cli(self):
        sys.path.insert(0, str(WEEK4 / "IR"))
        import ir_cli
        for tier in ("T0", "T1"):
            self.assertEqual(dashboard.allowed_decisions(tier), ir_cli.allowed_for(tier))
        csrf = self.signed_in()
        h = {"X-CSRF-Token": csrf}
        t0, t1 = lifecycle_item("T0"), lifecycle_item("T1")
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": t0["item_id"], "decision": "approved"}).status_code, 400)
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": t0["item_id"], "decision": "done"}).status_code, 200)
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": t1["item_id"], "decision": "done"}).status_code, 400)
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": t1["item_id"], "decision": "approved"}).status_code, 200)

    def test_prohibited_and_unknown_items(self):
        csrf = self.signed_in()
        h = {"X-CSRF-Token": csrf}
        p = prohibited_item()
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": p["item_id"], "decision": "approved"}).status_code, 403)
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": "nope", "decision": "deferred"}).status_code, 404)
        self.assertEqual(self.client.post("/api/decisions", headers=h, json={"item_id": p["item_id"], "decision": "execute"}).status_code, 400)

    # ---------------------------------------------------------------- data & report center
    def test_data_endpoints_serve_project_data(self):
        self.signed_in()
        inc = self.client.get("/api/incidents").get_json()
        self.assertEqual(len(inc["cases"]), 19)
        tl = self.client.get("/api/timeline").get_json()
        self.assertEqual(tl["count"], 192)
        rep = self.client.get("/api/reports").get_json()
        self.assertEqual(rep["count"], 8)   # 01-07 + V3 addendum 08

    def test_report_center_cross_week_sources(self):
        self.signed_in()
        rc = self.client.get("/api/report-center").get_json()
        for cat in ("final_reports", "week1_ai_evaluation", "week2_siem_evidence",
                    "week3_soar_tickets", "week3_validation"):
            self.assertIn(cat, rc["categories"], cat)
        nested = next(r for r in rc["records"] if r["category"] == "week3_validation" and "/" in r["filename"])
        r = self.client.get(nested["preview_url"])
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["read_only"])

    def test_report_center_traversal_blocked(self):
        self.signed_in()
        for url in ("/api/report-center/final_reports/../../Output/incident.json",
                    "/api/report-center/week2_siem_evidence/../../README.md",
                    "/api/report-center/final_reports/..%2F..%2FREADME.md",
                    "/api/report-center/unknown/x.md",
                    "/api/reports/..%2Fincident.json"):
            self.assertIn(self.client.get(url).status_code, (403, 404), url)

    # ---------------------------------------------------------------- isolation guard
    @classmethod
    def tearDownClass(cls):
        for p, digest in PROTECTED_HASHES.items():
            assert hashlib.sha256(p.read_bytes()).hexdigest() == digest, f"committed file modified: {p}"
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
