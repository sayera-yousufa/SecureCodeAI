import unittest
from unittest.mock import patch

from app.benchmark import _metrics, run_benchmark
from app.engines.providers import ProviderError


class BenchmarkIntegrityTests(unittest.TestCase):
    def test_null_labels_rejected_before_any_provider_request(self):
        cases = [{"id": "first", "files": {"x.py": "x=1\n"}, "vulnerable": False},
                 {"id": "second", "files": {"x.py": "x=1\n"}, "vulnerable": None}]
        with patch("app.benchmark.providers.analyze") as analyze, self.assertRaises(ValueError):
            run_benchmark({"mode": "llm", "cases": cases})
        analyze.assert_not_called()

    def test_provider_outage_is_excluded_instead_of_a_true_negative(self):
        cases = [{"id": "first", "files": {"x.py": "x=1\n"}, "vulnerable": False}]
        with patch("app.benchmark.providers.analyze", side_effect=ProviderError("Provider unavailable")):
            result = run_benchmark({"mode": "llm", "cases": cases})
        self.assertEqual(result["metrics"]["coverage"], 0)
        self.assertEqual(result["metrics"]["tn"], 0)
        self.assertIsNone(result["metrics"]["precision"])
        self.assertEqual(result["cases"][0]["status"], "incomplete")

    def test_reported_metrics_use_completed_cases_and_correct_denominators(self):
        cases = ([{"status": "completed", "predicted_vulnerable": True, "expected_vulnerable": True}] * 8
                 + [{"status": "completed", "predicted_vulnerable": True, "expected_vulnerable": False}] * 2
                 + [{"status": "completed", "predicted_vulnerable": False, "expected_vulnerable": True}] * 4
                 + [{"status": "completed", "predicted_vulnerable": False, "expected_vulnerable": False}] * 6
                 + [{"status": "incomplete"}] * 5)
        result = _metrics(cases)
        self.assertEqual((result["tp"], result["fp"], result["tn"], result["fn"]), (8, 2, 6, 4))
        self.assertEqual(result["precision"], .8)
        self.assertEqual(result["recall"], .6667)
        self.assertEqual(result["f1"], .7273)
        self.assertEqual(result["accuracy"], .7)
        self.assertEqual(result["coverage"], .8)


if __name__ == "__main__":
    unittest.main()
