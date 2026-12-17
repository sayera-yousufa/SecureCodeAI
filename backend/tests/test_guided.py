"""Test identity, review, ZIP import and source-free summaries for the guided UI."""
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import config
from app.files import read_zip
from app.main import create_app
from app.storage import ConflictError


class GuidedTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.app = create_app("sqlite:///" + str(Path(tmp) / "u.db"))
        self.client = self.enterContext(TestClient(self.app))
        if config.ACCESS_TOKEN:
            self.client.headers["Authorization"] = "Bearer " + config.ACCESS_TOKEN
        self.project = self.client.post("/api/examples/sqlite-demo").json()
        self.pipe = self.app.state.pipeline
        self.scan = self.pipe.scan(self.project, {"bandit": False, "semgrep": False})
        self.url = f"/api/projects/{self.project['id']}/review-tests"
        self.files = {"tests/test_lookup.py": "from accounts import find_user\ndef test_ok():\n    assert find_user('alice')\n"}
        self.review = {"approved": True, "expected_revision": 1, "files": self.files}
        self.enterContext(patch("app.pipeline.sandbox.run_tests", return_value={
            "status": "blocked", "tests_run": 0, "message": "Docker offline", "details": {}}))

    def test_user_tests_require_explicit_consent_and_current_revision(self):
        post = self.client.post
        self.assertEqual(post(self.url, json={**self.review, "approved": False}).status_code, 422)
        self.assertEqual(post(self.url, json={**self.review, "expected_revision": 7}).status_code, 409)
        for name in ("conftest.py", "tests/test_accounts.py", "tests/test_securecodeai_policy.py", "../test_a.py"):
            invalid = {name: list(self.files.values())[0]}
            self.assertEqual(post(self.url, json={**self.review, "files": invalid}).status_code, 400)
        bundle = post(self.url, json=self.review).json()
        self.assertTrue(bundle["reviewed"])
        candidate = self.pipe.propose(self.project, {"test_bundle_id": bundle["id"]})
        self.assertEqual(candidate["validation"]["evidence"]["origin"], "user-reviewed")
        self.assertEqual(candidate["validation"]["status"], "partial")
        self.assertNotEqual(self.pipe.propose(self.project, {})["test_bundle_id"], bundle["id"])

    def test_ai_tests_wait_for_review_before_use(self):
        with patch("app.pipeline.providers.generate_tests", return_value={"files": self.files, "provider":"ollama"}), \
                patch("app.pipeline.sandbox.run_tests") as runner:
            bundle = self.pipe.create_tests(self.project, "ollama")
            runner.assert_not_called()
        self.assertEqual(bundle["run_result"]["status"], "pending")
        with self.assertRaises(ConflictError):
            self.pipe.propose(self.project, {"test_bundle_id": bundle["id"]})
        approved = self.client.post(self.url, json={"approved": True, "expected_revision": 1, "bundle_id": bundle["id"]})
        self.assertEqual(approved.status_code, 200)
        candidate = self.pipe.propose(self.project, {"test_bundle_id": bundle["id"]})
        self.assertEqual(candidate["validation"]["evidence"]["origin"], "ai-reviewed")
        altered = {**approved.json(), "files": {"tests/test_new.py": "pass"}}
        self.app.state.store.save_artifact("test_bundle", altered)
        with self.assertRaises(ConflictError):
            self.pipe.validate(candidate, {"run_tests": True})

    def test_summary_is_source_free_and_legacy_verified_patches_need_revalidation(self):
        proposal = self.pipe.propose(self.project, {})
        url = f"/api/patches/{proposal['id']}/evidence"
        result = self.client.get(url)
        self.assertEqual(result.json()["decision"], "partial")
        self.assertEqual(result.json()["behavior"]["status"], "blocked")
        for key in ("original_files", "test_ids", "accounts.py", "find_user(", "SELECT ", "console"):
            self.assertNotIn(key, result.text)
        proposal["validation"].pop("evidence")
        proposal["validation"]["status"] = "verified"
        with self.assertRaises(ConflictError):
            self.pipe.apply(proposal, 1, True)

    def test_direct_baxbench_import_keeps_only_conclusive_records(self):
        buf = io.BytesIO()
        code = b"raise RuntimeError('must not run')"
        info = {"app_sha": hashlib.sha256(code).hexdigest()[:16], "status": "tested", "works": True,
                "app_started": True, "inconclusive": [], "secure": True, "exploited": {}, "cwes": [],
                "tests": [{"kind": "functional", "app_started": True, "passed": True, "app_crashed": False},
                          {"kind": "security", "app_started": True, "app_crashed": False}]}
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("x/benchmark/example/app.py", code)
            archive.writestr("x/benchmark/example/ground_truth.json", json.dumps(info))
            archive.writestr("x/.env", "PRIVATE")
        url = "/api/studies/baxbench/cases"
        with patch("app.engines.providers.analyze") as ai:
            response = self.client.post(url, files={"file": ("study.zip", buf.getvalue())})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(len(response.json()["cases"]), 1)
            self.assertNotIn("PRIVATE", response.text)
            ai.assert_not_called()
        self.assertEqual(self.client.post(url, files={"file": ("bad.zip", b"broken")}).status_code, 400)
        self.assertEqual(self.client.get("/api/studies").json(), [])

    def test_import_skips_private_configuration(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            for path in ("main.py", ".env", ".env.sqlite.backup", "dev.key", ".npmrc"):
                archive.writestr("folder/" + path, "pass")
        files, skipped = read_zip(buf.getvalue())
        self.assertEqual(files, {"main.py": "pass"})
        self.assertEqual(len(skipped), 4)
