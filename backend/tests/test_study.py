"""Offline data adapter and paired comparison tests with simulated provider replies."""
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

from app import config, study
from app.main import create_app
from app.engines.providers import ProviderError
from app.shared import stage

spec = importlib.util.spec_from_file_location(
    "import_baxbench", Path(__file__).resolve().parents[2] / "scripts" / "import_baxbench.py")
importer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(importer)


def report():
    return {"id": "reference", "apps": [{"model": "A", "apps": 3, "works": 2, "secure": 1}],
            "repair": [{"model": "A", "secure_before": 1, "secure_after": 2, "apps_total": 3,
                        "apps_attempted": 1, "apps_not_done": 1, "baseline_failed": 0}]}


class StudyTests(unittest.TestCase):
    def setUp(self):
        self.cases = [{"id": f"case {i}", "files": {"app.py": f"value = {i}\n",
                                                     "tests/test_extra.py": "raise Exception()\n"},
                       "vulnerable": i == 1, "security_tests": {"test_x.py": "raise Exception()\n"}}
                      for i in (1, 2)]
        self.models = [{"provider": "ollama", "model": "model-one"},
                       {"provider": "ollama", "model": "model-two"}]
        self.request = {"cases": self.cases, "models": self.models, "mode": "llm", "confirm_ai": True}

    def test_offline_baseline_never_calls_ai_or_docker_and_is_reproducible(self):
        with patch("app.benchmark.providers.analyze") as ai, patch("app.benchmark.sandbox.run_tests") as docker:
            baseline = study.run_study({})
            repeated = study.run_study({})
        ai.assert_not_called()
        docker.assert_not_called()
        self.assertEqual(baseline["dataset_hash"], repeated["dataset_hash"])
        self.assertEqual(baseline["paired_count"], 12)
        self.assertEqual(baseline["rows"][0]["metrics"]["tp"], 6)
        self.assertEqual(baseline["rows"][0]["metrics"]["tn"], 6)
        self.assertNotEqual(baseline["id"], repeated["id"])
        self.assertNotIn("files", baseline["rows"][0]["cases"][0])

    def test_complete_validation_before_provider_calls(self):
        invalid = [{"confirm_ai": False}, {"confirm_ai": "false"}, {"cases": []},
                   {"cases": self.cases * 2}, {"models": self.models * 2},
                   {"models": self.models + [{"provider": "unknown", "model": "late"}]},
                   {"models": self.models * 3}, {"mode": "hybrid_tests"},
                   {"cases": [self.cases[0], {**self.cases[1], "vulnerable": 0}]},
                   {"cases": [{**self.cases[0], "files": {"readme.md": "not code"}}]},
                   {"cases": [{**self.cases[0], "files": {"app.py": "x=2", ".env": "secret"}}]}]
        with patch("app.benchmark.providers.analyze") as ai:
            for request in invalid:
                with self.subTest(fields=list(request)), self.assertRaises(ValueError):
                    study.run_study({**self.request, **request})
        ai.assert_not_called()

    def test_paired_subset_and_source_only_review(self):
        calls = []
        def analyze(files, provider, model):
            calls.append((files, provider, model))
            if model == "model-two" and files["app.py"].endswith("1\n"):
                raise ProviderError("Unavailable")
            return stage("llm", "completed", "Done", details={"model": model})
        with patch("app.benchmark.providers.analyze", side_effect=analyze), patch("app.benchmark.sandbox.run_tests") as docker:
            result = study.run_study(self.request)
        docker.assert_not_called()
        self.assertEqual([x[0] for x in calls], [{"app.py": f"value = {i}\n"} for i in (1, 2, 1, 2)])
        self.assertEqual(result["paired_count"], 1)
        self.assertEqual(result["rows"][0]["metrics"]["accuracy"], 0.5)
        self.assertEqual(result["rows"][2]["metrics"]["coverage"], 0.5)
        self.assertIsNone(result["rows"][2]["cases"][0]["predicted_vulnerable"])
        for row in result["rows"]:
            self.assertEqual(row["paired"]["accuracy"], 1)
            self.assertEqual(row["paired"]["evaluated"], 1)
        parsed = list(csv.DictReader(io.StringIO(study.study_csv(result))))
        self.assertEqual(len(parsed), 6)
        self.assertEqual(parsed[-1]["subset"], "paired")
        self.assertEqual(parsed[-1]["full_coverage"], "0.5")

    def test_no_shared_cases_stays_undefined(self):
        with patch("app.benchmark.providers.analyze", side_effect=ProviderError("Unavailable")):
            result = study.run_study(self.request)
        for row in result["rows"]:
            self.assertIsNone(row["paired"]["accuracy"])
            self.assertEqual(row["paired"]["accuracy_ci"], [None, None])
        self.assertEqual(result["paired_count"], 0)
        self.assertEqual(result["rows"][1]["metrics"]["tn"], 0)

    def test_dataset_hash_tracks_the_label_and_source(self):
        before = study.run_study({"cases": self.cases})["dataset_hash"]
        self.cases[0]["vulnerable"] = False
        changed = study.run_study({"cases": self.cases})["dataset_hash"]
        self.cases[0]["files"]["app.py"] = "value = 3"
        edited = study.run_study({"cases": self.cases})["dataset_hash"]
        self.assertEqual(len({before, changed, edited}), 3)

    def test_imported_data_has_explicit_provenance_and_coverage(self):
        sample = study.import_baxbench(report())
        self.assertIn("Imported", sample["source"])
        self.assertEqual(sample["total"], 3)
        self.assertEqual(sample["repairs"][0]["after"], 2)
        self.assertEqual(sample["repairs"][0]["not_done"], 1)
        self.assertIn("incomplete", sample["repairs"][0]["label"])
        self.assertEqual(len(list(csv.DictReader(io.StringIO(study.study_csv(sample))))), 2)

    def test_baxbench_import_validates_totals_and_drops_client_id(self):
        result = study.import_baxbench(report())
        self.assertNotEqual(result["id"], "reference")
        self.assertNotEqual(result["id"], study.import_baxbench(report())["id"])
        self.assertEqual(result["rows"][0]["rate"], 0.33333)
        bad = report()
        bad["repair"][0]["secure_before"] = 0
        for payload in ([], {"apps": []}, bad, {**report(), "generated_at": "bogus"},
                        {"apps": report()["apps"] * 2}, {"apps": [None]},
                        {"apps": [{"model": "A", "apps": 1, "works": 1, "secure": 2}]},
                        {"apps": [{"model": "A", "apps": 1, "works": True, "secure": 0}]}):
            with self.assertRaises(ValueError):
                study.import_baxbench(payload)

    def test_spreadsheet_formula_prefix_is_escaped(self):
        result = study.import_baxbench({"apps": [{"model": "=formula", "apps": 2, "works": 1, "secure": 0}]})
        row = next(csv.DictReader(io.StringIO(study.study_csv(result))))
        self.assertEqual(row["group"], "'=formula")


class CaseImportTests(unittest.TestCase):
    def pair(self, code, positive=False, **extra):
        base = {"app_sha": hashlib.sha256(code).hexdigest()[:16], "status": "tested",
                "works": True, "app_started": True, "inconclusive": [], "model": "one",
                "secure": not positive, "exploited": {"check": [89]} if positive else {},
                "cwes": [89] if positive else [], "tests": [
                    {"kind": "functional", "app_started": True, "passed": True, "app_crashed": False},
                    {"kind": "security", "app_started": True, "app_crashed": False}]}
        return json.dumps({**base, **extra})

    def test_data_only_import_ignores_nonfunctional_and_unrelated_records(self):
        with TemporaryDirectory() as tmp:
            archive = Path(tmp) / "cohort.zip"
            with zipfile.ZipFile(archive, "w") as z:
                for i, options in enumerate(({}, {"positive": True}, {"inconclusive": ["unknown"]},
                                             {"works": False}, {"secure": False}, {"model": "two"})):
                    code = f"raise AssertionError({i})".encode()
                    z.writestr(f"root/benchmark/{i}/app.py", code)
                    z.writestr(f"root/benchmark/{i}/ground_truth.json", self.pair(code, **options))
                z.writestr("root/benchmark-injected/app.py", "ignored")
            cases, skipped = importer.convert(archive, model="one")
        self.assertEqual(len(cases), 2)
        self.assertSetEqual({c["vulnerable"] for c in cases}, {True, False})
        self.assertEqual(sum(skipped.values()), 4)
        self.assertEqual(skipped["inconclusive"], 1)

    def test_directory_pairs_verify_source_hash(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "benchmark" / "sample"
            root.mkdir(parents=True)
            (root / "ground_truth.json").write_text(self.pair(b"x=1"))
            (root / "app.py").write_bytes(b"x=1")
            self.assertEqual(len(importer.convert(tmp)[0]), 1)
            (root / "app.py").write_bytes(b"x=2")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                importer.convert(tmp)


class StudyHTTPTests(unittest.TestCase):
    def setUp(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "study.db"
        self.client = self.enterContext(TestClient(create_app("sqlite:///" + str(path))))
        if config.ACCESS_TOKEN:
            self.client.headers["Authorization"] = "Bearer " + config.ACCESS_TOKEN

    def test_local_run_persists_and_exports(self):
        created = self.client.post("/api/studies", json={})
        self.assertEqual(created.status_code, 202)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            job = self.client.get("/api/jobs/" + created.json()["id"]).json()
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.02)
        self.assertEqual(job["status"], "completed", job.get("error"))
        result = job["result"]
        self.assertEqual(result["paired_count"], 12)
        history = self.client.get("/api/studies").json()
        self.assertEqual([row["id"] for row in history], [result["id"]])
        url = "/api/studies/" + result["id"]
        self.assertEqual(self.client.get(url).json(), result)
        self.assertEqual(self.client.get(url + "/export?format=json").json(), result)
        csv_data = self.client.get(url + "/export?format=csv")
        self.assertTrue(csv_data.headers["content-type"].startswith("text/csv"))
        self.assertIn(result["dataset_hash"], csv_data.text)

    def test_confirmation_required_and_import_independent_of_reference(self):
        with patch("app.benchmark.providers.analyze") as ai:
            post = self.client.post("/api/studies", json={"models": [{"provider": "ollama", "model": "demo"}]})
            self.assertEqual(post.status_code, 400)
            self.assertEqual(self.client.post("/api/studies/baxbench", json={"apps": []}).status_code, 400)
            uploaded = self.client.post("/api/studies/baxbench", json=report())
            self.assertEqual(uploaded.status_code, 201)
            stored = self.client.get("/api/studies/" + uploaded.json()["id"]).json()
            self.assertEqual(stored["total"], 3)
            self.assertEqual(self.client.get("/api/studies/reference").status_code, 404)
            data = self.client.get("/api/studies/" + stored["id"] + "/export?format=csv")
            self.assertIn(stored["source"], data.text)
        ai.assert_not_called()


if __name__ == "__main__":
    unittest.main()
