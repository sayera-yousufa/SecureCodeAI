"""Review and repair integration tests. All model and sandbox responses are simulated."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app import retries, triage
from app.engines import providers
from app.pipeline import Pipeline
from app.shared import make_finding, stage
from app.storage import ConflictError, Store


class TriageTests(unittest.TestCase):
    files = {"app.py": "print('hello')\n", "private.txt": "unneeded context"}

    def make_report(self, n=1):
        return {
            "config": {"llm": True, "triage": True, "provider": "ollama", "model": "example"},
            "findings": [make_finding("TEST", f"Warning {i}", file="app.py") for i in range(n)],
            "stages": [stage("llm", "completed")],
        }

    def test_both_flags_required(self):
        for key in ("llm", "triage"):
            report = self.make_report()
            report["config"][key] = False
            with patch.object(providers, "_call") as send:
                triage.review(self.files, report)
            send.assert_not_called()
            self.assertNotIn("triage", report)

    def test_skip_if_prior_review_failed_or_no_findings(self):
        for report in (self.make_report(), self.make_report(0)):
            if report["findings"]:
                report["stages"][0]["status"] = "error"
            with patch.object(providers, "_call") as send:
                triage.review(self.files, report)
            send.assert_not_called()
            self.assertEqual(report["triage"]["status"], "skipped")

    def test_bounded_review_and_uncertain_fallback(self):
        report = self.make_report(triage.MAX_REVIEW + 2)
        before = deepcopy(report["findings"])
        review = {"ref": "F2", "verdict": "supported", "reason": "The risk is visible here."}
        with patch.object(providers, "_call", return_value=({"reviews": [review]}, {})) as send:
            triage.review(self.files, report)
        send.assert_called_once()
        self.assertNotIn("unneeded context", send.call_args.args[1])
        self.assertEqual(len(json.loads(send.call_args.args[1])["warnings"]), triage.MAX_REVIEW)
        self.assertEqual(report["triage"]["status"], "partial")
        self.assertEqual(report["triage"]["counts"]["uncertain"], len(before)-1)
        self.assertEqual(report["triage"]["reviewed"], 1)
        self.assertFalse(report["findings"][0]["triage"]["reviewed"])
        self.assertTrue(report["findings"][1]["triage"]["reviewed"])
        self.assertEqual([{k: v for k, v in f.items() if k != "triage"} for f in report["findings"]], before)

    def test_reject_invalid_references_and_verdicts(self):
        row = {"ref": "F1", "verdict": "supported", "reason": "Explanation"}
        for invalid in ([row, row], [{**row, "ref": "F5"}], [{**row, "verdict": "ignore"}],
                        [{**row, "reason": ""}], [None], [{**row, "reason": []}]):
            report = self.make_report(2)
            with patch.object(providers, "_call", return_value=({"reviews": invalid}, {})):
                triage.review(self.files, report)
            self.assertEqual(report["triage"]["status"], "error")
            self.assertEqual(report["triage"]["counts"]["uncertain"], 2)

    def test_provider_error_preserves_scan(self):
        report = self.make_report()
        with patch.object(providers, "_call", side_effect=providers.ProviderError("private data")):
            triage.review(self.files, report)
        self.assertEqual(report["triage"]["status"], "error")
        self.assertNotIn("private data", json.dumps(report))
        self.assertEqual(len(report["findings"]), 1)


class RepairTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.store = Store("sqlite:///" + str(Path(temp) / "test.db"))
        self.pipeline = Pipeline(self.store)
        self.original = "import requests\ndef fetch(url):\n    return requests.get(url, verify=False)\n"
        self.repaired = self.original.replace("verify=False", "verify=True")
        self.project = self.store.create_project("Review", "python", {"app.py": self.original})
        self.config = {"bandit": False, "semgrep": False}
        self.scan = self.pipeline.scan(self.project, self.config)
        self.assertEqual(len(self.scan["findings"]), 1)
        self.request = {"strategy": "llm", "provider": "ollama", "scan_id": self.scan["id"]}
        blocked = {"status": "blocked", "message": "No Docker", "tests_run": 0,
                   "output": "private console text", "details": {}}
        self.enterContext(patch("app.pipeline.sandbox.run_tests", return_value=blocked))

    def response(self, text):
        return ({"files": [{"path": "app.py", "content": text}], "explanation": "Proposed edit."},
                {"provider": "ollama", "model": "test"})

    def test_false_positive_label_advisory_and_persisted(self):
        verdict = {"ref": "F1", "verdict": "likely_false_positive", "reason": "This line may be an example."}
        with patch.object(providers, "analyze", return_value=stage("llm", "completed")), \
                patch.object(providers, "_call", return_value=({"reviews": [verdict]}, {})) as send:
            report = self.pipeline.scan(self.project, {**self.config, "llm": True, "triage": True})
        send.assert_called_once()
        saved = self.store.artifact(report["id"], "scan")
        self.assertEqual(saved["summary"], self.scan["summary"])
        self.assertEqual(saved["triage"]["counts"]["likely_false_positive"], 1)
        self.assertEqual(saved["findings"][0]["triage"]["reason"], verdict["reason"])
        self.assertEqual(saved["triage"]["status"], "completed")

    def test_feedback_uses_original_and_pins_scan_and_tests(self):
        with patch.object(providers, "_call", side_effect=[
                self.response(self.original + "# updated\n"), self.response(self.repaired)]) as send:
            result = self.pipeline.propose(self.project, {**self.request, "attempts": 3})
        self.assertEqual(send.call_count, 2)  # missing Docker alone cannot trigger an extra round
        a, b = [json.loads(call.args[1]) for call in send.call_args_list]
        self.assertNotIn("previous_validation", a)
        self.assertEqual(a["files"], b["files"])
        self.assertTrue(b["previous_validation"]["remaining"])
        self.assertNotIn("private console text", json.dumps(b))
        self.assertEqual(result["validation"]["status"], "partial")
        self.assertEqual(result["files"]["app.py"], self.repaired)
        self.assertEqual([h["selected"] for h in result["attempts"]], [False, True])
        previous = self.store.artifact(result["attempts"][0]["patch_id"], "patch")
        self.assertEqual(previous["test_bundle_id"], result["test_bundle_id"])
        self.assertEqual(previous["scan_id"], result["scan_id"])
        self.assertEqual(self.store.artifact(result["id"], "patch")["attempts"], result["attempts"])
        self.assertEqual(self.project, self.store.project(self.project["id"]))

    def test_default_single_attempt_and_bounds(self):
        with patch.object(providers, "_call", return_value=self.response(self.original)) as send:
            result = self.pipeline.propose(self.project, self.request)
            for value in (True, -1, 0, 4, 1.5):
                with self.assertRaises(ValueError):
                    self.pipeline.propose(self.project, {**self.request, "attempts": value})
        send.assert_called_once()
        self.assertEqual(result["attempt_limit"], 1)
        self.assertFalse(result["applied"])

    def test_integrity_failure_gets_feedback_and_next_proposal_is_checked(self):
        with patch.object(providers, "_call", side_effect=[
                self.response(self.repaired + "# nosemgrep\n"), self.response(self.repaired)]) as send:
            result = self.pipeline.propose(self.project, {**self.request, "attempts": 2})
        self.assertEqual(send.call_count, 2)
        prompt = json.loads(send.call_args_list[1].args[1])
        self.assertIn("Patch integrity", prompt["previous_validation"]["checks_failed"])
        self.assertIn("suppression", prompt["previous_validation"]["reason"])
        self.assertEqual([attempt["status"] for attempt in result["attempts"]], ["failed", "partial"])
        self.assertEqual(result["files"]["app.py"], self.repaired)

    def test_failed_later_attempt_does_not_displace_reviewable_earlier_one(self):
        with patch.object(providers, "_call", side_effect=[
                self.response(self.original + "# first\n"), self.response("def fetch(url):\n")]):
            result = self.pipeline.propose(self.project, {**self.request, "attempts": 2})
        self.assertEqual([x["status"] for x in result["attempts"]], ["partial", "failed"])
        self.assertTrue(result["attempts"][0]["selected"])
        self.assertEqual(result["files"]["app.py"], self.original + "# first\n")

    def test_repeat_stops_early(self):
        with patch.object(providers, "_call", return_value=self.response(self.original)) as send:
            result = self.pipeline.propose(self.project, {**self.request, "attempts": 3})
        self.assertEqual(send.call_count, 2)
        self.assertIn("repeated", result["stop_reason"])

    def test_provider_failure_does_not_retry_or_expose_raw_response(self):
        error = providers.ProviderError("private response")
        with patch.object(providers, "_call", side_effect=[self.response(self.original), error]) as send:
            result = self.pipeline.propose(self.project, {**self.request, "attempts": 3})
        self.assertEqual(send.call_count, 2)
        self.assertEqual(result["attempts"][-1]["status"], "error")
        self.assertNotIn("private response", json.dumps(result))
        with patch.object(providers, "_call", side_effect=error) as send, self.assertRaises(providers.ProviderError):
            self.pipeline.propose(self.project, {**self.request, "attempts": 3})
        send.assert_called_once()

    def test_stale_source_before_retry(self):
        original = self.pipeline._propose_once
        def first(*args, **kwargs):
            proposal = original(*args, **kwargs)
            self.store.update_project(self.project["id"], {"app.py": self.repaired}, 1)
            return proposal
        with patch.object(self.pipeline, "_propose_once", side_effect=first), \
                patch.object(providers, "_call", return_value=self.response(self.original)) as send:
            with self.assertRaises(ConflictError):
                self.pipeline.propose(self.project, {**self.request, "attempts": 3})
        send.assert_called_once()

    def test_assertions_are_actionable_but_collection_errors_are_not(self):
        tests = {"status": "failed", "details": {"failures": 1, "report_valid": True}}
        validation = {"checks": [], "status": "failed", "tests": tests, "after_report": {"stages": []}}
        self.assertTrue(retries._summary({"validation": validation})[0])
        tests["details"]["errors"] = 1
        self.assertFalse(retries._summary({"validation": validation})[0])
        validation["status"] = "verified"
        self.assertFalse(retries._summary({"validation": validation})[0])


if __name__ == "__main__":
    unittest.main()
