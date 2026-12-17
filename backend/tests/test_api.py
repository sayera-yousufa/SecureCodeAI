"""HTTP integration tests against real routes, SQLite, queue and source engines.

External advisory requests are disabled. The real sandbox capability is used;
without Docker runtime evidence is correctly blocked, never fabricated.
"""
import csv
import io
import json
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import config
from app.main import create_app


class APIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app("sqlite:///" + str(Path(self.temp.name) / "api.db"))
        self.client = self.enterContext(TestClient(self.app))
        if config.ACCESS_TOKEN:
            self.client.headers["Authorization"] = "Bearer " + config.ACCESS_TOKEN

    def completed_job(self, response):
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            polled = self.client.get(f"/api/jobs/{job_id}")
            self.assertEqual(polled.status_code, 200, polled.text)
            job = polled.json()
            if job["status"] in {"completed", "failed"}:
                self.assertEqual(job["status"], "completed", job.get("error"))
                self.assertEqual(job["progress"], 100)
                return job["result"]
            time.sleep(.01)
        self.fail("Local integration job did not finish within 35 seconds.")

    def create_project(self, files=None, name="API test project"):
        response = self.client.post("/api/projects", json={
            "name": name, "language": "python", "files": files or {"app.py": "value = 1\n"}})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def scan(self, project, **overrides):
        return self.completed_job(self.client.post(f"/api/projects/{project['id']}/scan", json={
            "bandit": False, "semgrep": False, "llm": False, "dependencies_online": False, **overrides}))

    def test_generate_local_then_read_update_download_delete(self):
        project = self.completed_job(self.client.post("/api/generate", json={
            "name": "Offline generation", "requirement": "Create a task repository", "provider": "local", "language": "python"}))
        self.assertEqual(project["generation"]["provider"], "local")
        self.assertIn("template", project["generation"]["explanation"].lower())
        self.assertIn("app.py", project["files"])
        fetched = self.client.get(f"/api/projects/{project['id']}")
        self.assertEqual(fetched.json()["files"], project["files"])
        self.assertIn(project["id"], [p["id"] for p in self.client.get("/api/projects").json()])
        updated_files = {**project["files"], "notes.md": "Tested API edit.\n"}
        response = self.client.put(f"/api/projects/{project['id']}", json={"files": updated_files, "expected_revision": 1})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["revision"], 2)
        stale = self.client.put(f"/api/projects/{project['id']}", json={"files": updated_files, "expected_revision": 1})
        self.assertEqual(stale.status_code, 409)
        archive = self.client.get(f"/api/projects/{project['id']}/download")
        self.assertEqual(archive.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(archive.content)) as bundle:
            self.assertEqual(bundle.read("notes.md").decode(), updated_files["notes.md"])
        self.assertEqual(self.client.delete(f"/api/projects/{project['id']}").status_code, 200)
        self.assertEqual(self.client.get(f"/api/projects/{project['id']}").status_code, 404)

    def test_full_sql_scan_tests_fix_validate_apply_flow(self):
        examples = self.client.get("/api/examples").json()
        self.assertIn("sqlite-demo", [e["id"] for e in examples])
        loaded = self.client.post("/api/examples/sqlite-demo")
        self.assertEqual(loaded.status_code, 201)
        project = loaded.json()
        report = self.scan(project)
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in report["findings"]))
        tests = self.completed_job(self.client.post(f"/api/projects/{project['id']}/tests", json={"provider": "local", "scan_id": report["id"]}))
        self.assertIn("tests/test_securecodeai_sql_inputs.py", tests["files"])
        downloaded_tests = self.client.get(f"/api/tests/{tests['id']}/download")
        self.assertEqual(downloaded_tests.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(downloaded_tests.content)) as bundle:
            self.assertTrue(any("sql_inputs" in p for p in bundle.namelist()))
        proposed = self.completed_job(self.client.post(f"/api/projects/{project['id']}/repair", json={"scan_id": report["id"], "strategy": "deterministic"}))
        self.assertTrue(proposed["changes"])
        self.assertIn("WHERE name = ?", proposed["files"]["accounts.py"])
        self.assertEqual(proposed["files"]["tests/test_accounts.py"], project["files"]["tests/test_accounts.py"])
        self.assertIn(proposed["validation"]["status"], {"partial", "verified"})
        self.assertEqual(proposed["validation"]["after_count"], 0)
        self.assertTrue(proposed["validation"]["resolved"])
        # This explicit validation disables execution so that the blocked branch
        # and explicit acknowledgement gate are covered on every workstation.
        validated = self.completed_job(self.client.post(f"/api/patches/{proposed['id']}/validate", json={"run_tests": False}))
        self.assertEqual(validated["validation"]["status"], "partial")
        self.assertEqual(validated["validation"]["tests"]["status"], "blocked")
        gated = self.client.post(f"/api/patches/{proposed['id']}/apply", json={"expected_revision": 1})
        self.assertEqual(gated.status_code, 400)
        applied = self.client.post(f"/api/patches/{proposed['id']}/apply", json={"expected_revision": 1, "acknowledge_unverified": True})
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["revision"], 2)
        self.assertEqual(applied.json()["files"], proposed["files"])
        repeated = self.client.post(f"/api/patches/{proposed['id']}/apply", json={"expected_revision": 1, "acknowledge_unverified": True})
        self.assertEqual(repeated.status_code, 409)
        history = self.client.get(f"/api/projects/{project['id']}/history").json()
        self.assertGreaterEqual(len(history["scans"]), 3)
        self.assertTrue(history["patches"][0]["applied"])
        self.assertEqual(len(history["test_bundles"]), 1)
        self.assertEqual(self.client.get(f"/api/scans/{report['id']}").json()["id"], report["id"])
        proposal_zip = self.client.get(f"/api/patches/{proposed['id']}/download")
        with zipfile.ZipFile(io.BytesIO(proposal_zip.content)) as archive:
            self.assertIn("WHERE name = ?", archive.read("accounts.py").decode())

    def test_multipart_import_and_zip_traversal_rejection(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("my-repository/app.py", "print('never executed')\n")
            archive.writestr("my-repository/.venv/ignored.py", "raise RuntimeError('ignored')")
        response = self.client.post("/api/projects/import", files={"file": ("repository.zip", data.getvalue(), "application/zip")}, data={"name": "Imported fixture"})
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.json()["name"], "Imported fixture")
        self.assertEqual(response.json()["files"], {"app.py": "print('never executed')\n"})
        self.assertTrue(response.json()["import_skipped"])
        malicious = io.BytesIO()
        with zipfile.ZipFile(malicious, "w") as archive:
            archive.writestr("../escape.py", "pass\n")
        rejected = self.client.post("/api/projects/import", files={"file": ("bad.zip", malicious.getvalue(), "application/zip")})
        self.assertEqual(rejected.status_code, 400)
        self.assertIn("Unsafe", rejected.json()["detail"])

    def test_reports_escape_html_and_csv_and_export_valid_json_sarif(self):
        project = self.create_project({"=1+1.py": "eval(input())\n"}, name="<script>alert('x')</script>")
        report = self.scan(project)
        report_json = self.client.get(f"/api/scans/{report['id']}/export?format=json")
        self.assertEqual(report_json.status_code, 200)
        self.assertTrue(report_json.headers["content-type"].startswith("application/json"))
        self.assertEqual(report_json.headers["x-content-type-options"], "nosniff")
        self.assertEqual(report_json.json()["id"], report["id"])
        html = self.client.get(f"/api/scans/{report['id']}/export?format=html")
        self.assertNotIn("<script>", html.text)
        self.assertIn("&lt;script&gt;", html.text)
        sarif = self.client.get(f"/api/scans/{report['id']}/export?format=sarif").json()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])
        rows = list(csv.DictReader(io.StringIO(self.client.get(f"/api/scans/{report['id']}/export?format=csv").text)))
        self.assertTrue(rows)
        self.assertEqual(rows[0]["file"], "'=1+1.py")
        self.assertEqual(self.client.get(f"/api/scans/{report['id']}/export?format=exe").status_code, 400)

    def test_unconfigured_gemini_preserves_local_scan_and_reports_error_stage(self):
        project = self.create_project({"app.py": "eval(input())\n"})
        # Clear configuration only. No transport or analyzer is mocked, and no
        # external provider request is made without a configured API key.
        with patch.dict(os.environ, {"GEMINI_API_KEY": "", "GEMINI_MODEL": ""}):
            report = self.scan(project, llm=True, provider="gemini")
        self.assertTrue(report["findings"])
        self.assertEqual(next(s for s in report["stages"] if s["name"] == "llm")["status"], "error")
        self.assertEqual(next(s for s in report["stages"] if s["name"] == "builtin")["status"], "completed")

    def test_paths_cross_origin_and_request_size_rejected(self):
        for filename in ("../escape.py", "/tmp/escape.py", "C:\\escape.py"):
            response = self.client.post("/api/projects", json={"name": "Rejected", "files": {filename: "pass"}})
            self.assertEqual(response.status_code, 400, filename)
        cross_origin = self.client.post("/api/projects", json={"files": {"app.py": "pass"}}, headers={"Origin": "https://attacker.example"})
        self.assertEqual(cross_origin.status_code, 403)
        oversized = self.client.post("/api/projects", content=b"{}", headers={"Content-Length": str(config.MAX_UPLOAD_BYTES + 1), "Content-Type": "application/json"})
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(self.client.get("/api/projects/missing").status_code, 404)
        self.assertEqual(self.client.get("/api/health", headers={"Host": "attacker.example"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
