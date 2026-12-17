"""Analyzer/repair behavior tests. Fixtures are parsed; none are executed here."""
import ast
import sqlite3
import unittest
from unittest.mock import patch

from app.engines.static import scan, validate_syntax
from app.engines.repair import propose


class StaticAnalysisTests(unittest.TestCase):
    def findings(self, source):
        return scan({"app.py": source})["findings"]

    def rules(self, source):
        return {f["rule_id"] for f in self.findings(source)}

    def test_sql_parameterization_and_safe_control(self):
        source = "import sqlite3\ndef lookup(name):\n    db = sqlite3.connect(':memory:')\n    return db.execute(f\"SELECT id FROM users WHERE name = '{name}'\").fetchall()\n"
        findings = self.findings(source)
        self.assertEqual({f["rule_id"] for f in findings}, {"SC-PY-001"})
        self.assertTrue(findings[0]["auto_fixable"])
        proposal = propose({"app.py": source}, findings)
        repaired = proposal["files"]["app.py"]
        self.assertIn("WHERE name = ?", repaired)
        self.assertIn("(name,)", repaired)
        self.assertNotIn("SC-PY-001", self.rules(repaired))
        self.assertEqual(proposal["unfixed"], [])
        self.assertEqual(proposal["changes"][0]["rule_id"], "SC-PY-001")
        ast.parse(repaired)

    def test_repaired_sql_preserves_lookup_and_blocks_injection(self):
        source = "import sqlite3\ndef lookup(name):\n    db = sqlite3.connect(':memory:')\n    return db.execute(f\"SELECT id FROM users WHERE name = '{name}'\").fetchall()\n"
        repaired = propose({"app.py": source}, self.findings(source))["files"]["app.py"]
        tree = ast.parse(repaired)
        query = next(node.args[0].value for node in ast.walk(tree)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                     and node.func.attr == "execute")
        # We test the known literal query with trusted test code, without
        # importing or executing any submitted/generated Python program.
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE users(id INTEGER, name TEXT)")
            db.executemany("INSERT INTO users VALUES (?, ?)", [(1, "Alice"), (2, "O'Neil")])
            self.assertEqual(db.execute(query, ("Alice",)).fetchall(), [(1,)])
            self.assertEqual(db.execute(query, ("O'Neil",)).fetchall(), [(2,)])
            self.assertEqual(db.execute(query, ("' OR 1=1 --",)).fetchall(), [])

    def test_sql_unknown_dialect_is_not_guessed(self):
        source = "def lookup(cursor, name):\n    return cursor.execute(f\"SELECT id FROM users WHERE name = '{name}'\")\n"
        findings = self.findings(source)
        self.assertFalse(findings[0]["auto_fixable"])
        proposal = propose({"app.py": source}, findings)
        self.assertEqual(proposal["files"]["app.py"], source)
        self.assertEqual(len(proposal["unfixed"]), 1)

    def test_sql_identifier_is_not_parameterized(self):
        source = "import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.execute(f\"SELECT * FROM '{table}'\")\n"
        findings = self.findings(source)
        self.assertFalse(findings[0]["auto_fixable"])
        self.assertEqual(propose({"app.py": source}, findings)["files"]["app.py"], source)

    def test_sql_format_spec_is_not_rewritten(self):
        source = "import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.execute(f\"SELECT id FROM users WHERE name = '{name!s}'\")\n"
        self.assertFalse(self.findings(source)[0]["auto_fixable"])

    def test_sql_reassignment_removes_dialect_proof(self):
        source = "import sqlite3\ndb = sqlite3.connect(':memory:')\ndb = get_other_database()\ndb.execute(f\"SELECT id FROM users WHERE name = '{name}'\")\n"
        self.assertFalse(self.findings(source)[0]["auto_fixable"])

    def test_sql_branch_ambiguity_removes_dialect_proof(self):
        source = "import sqlite3\nif use_other:\n    db = other_database()\nelse:\n    db = sqlite3.connect(':memory:')\ndb.execute(f\"SELECT id FROM users WHERE name = '{name}'\")\n"
        self.assertFalse(self.findings(source)[0]["auto_fixable"])

    def test_sql_custom_connection_factory_is_not_guessed(self):
        source = "import sqlite3\ndb = sqlite3.connect(':memory:', factory=custom_factory)\ndb.execute(f\"SELECT id FROM users WHERE name = '{name}'\")\n"
        self.assertFalse(self.findings(source)[0]["auto_fixable"])

    def test_rebound_library_alias_is_not_trusted(self):
        source = "import requests\nrequests = custom_client()\nrequests.get(url, verify=False)\n"
        # The textual name is still requests; the binding must not masquerade as the library.
        self.assertFalse(any(f["auto_fixable"] for f in self.findings(source)))

    def test_sql_aliased_cursor_two_values(self):
        source = "import sqlite3 as sql\nconn = sql.connect(':memory:')\ncur = conn.cursor()\ncur.execute(f\"SELECT id FROM users WHERE name = '{name}' AND role = '{role}'\")\n"
        proposal = propose({"app.py": source}, self.findings(source))
        self.assertIn("(name, role)", proposal["files"]["app.py"])
        self.assertNotIn("SC-PY-001", self.rules(proposal["files"]["app.py"]))

    def test_sql_bound_and_constant_queries_are_not_flagged(self):
        source = "import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.execute('SELECT id FROM users WHERE name = ?', (name,))\ndb.execute('SELECT ' + '1')\n"
        self.assertEqual(self.findings(source), [])

    def test_unsafe_loader_tls_debug_repaired(self):
        source = "import yaml as y\nimport requests as r\nfrom flask import Flask\napp = Flask(__name__)\ndef parse(text):\n    return y.load(text, Loader=y.Loader)\nr.get('https://example.com', verify=False)\napp.run(debug=True)\n"
        findings = self.findings(source)
        self.assertEqual({f["rule_id"] for f in findings}, {"SC-PY-005", "SC-PY-008", "SC-PY-009"})
        proposal = propose({"app.py": source, "README.md": "keep me\n"}, findings)
        self.assertEqual(proposal["files"]["README.md"], "keep me\n")
        repaired = proposal["files"]["app.py"]
        self.assertIn("y.safe_load(text)", repaired)
        self.assertIn("verify=True", repaired)
        self.assertIn("debug=False", repaired)
        self.assertEqual(self.findings(repaired), [])

    def test_safe_yaml_and_tls_are_not_flagged(self):
        source = "import yaml\nimport requests\na = yaml.safe_load(text)\nb = yaml.load(text, Loader=yaml.SafeLoader)\nrequests.get('https://example.com', verify=True)\n"
        self.assertEqual(self.findings(source), [])

    def test_eval_shell_pickle_crypto_and_temp_are_findings(self):
        source = "import subprocess, pickle, hashlib, tempfile\neval(user_input)\nsubprocess.run(command, shell=True)\npickle.loads(blob)\nhashlib.md5(blob)\ntempfile.mktemp()\n"
        self.assertEqual(self.rules(source), {"SC-PY-002", "SC-PY-003", "SC-PY-004", "SC-PY-007", "SC-PY-013"})

    def test_non_security_hash_opt_out(self):
        self.assertEqual(self.rules("import hashlib\nhashlib.md5(data, usedforsecurity=False)\n"), set())

    def test_secret_report_redacts_literal(self):
        finding = self.findings("API_KEY = 'realistic-private-secret-123'\n")[0]
        self.assertEqual(finding["rule_id"], "SC-PY-006")
        self.assertNotIn("realistic-private-secret-123", str(finding))

    def test_invalid_python_is_failed_coverage_not_clean_pass(self):
        result = scan({"broken.py": "def broken(:\n    pass"})
        self.assertEqual(result["syntax"][0]["status"], "failed")
        self.assertEqual(result["coverage"]["parse_failed"], 1)
        self.assertEqual(result["coverage"]["python_ast"], 0)

    def test_source_never_executes_on_syntax_check(self):
        source = "raise RuntimeError('MUST NOT EXECUTE')\n"
        self.assertEqual(validate_syntax({"app.py": source})[0]["status"], "passed")

    def test_unicode_offsets_and_comments_preserved(self):
        source = "import requests\n# Preserve this comment π\nname = 'é'; response = requests.get('https://example.com', verify=False)  # keep\n"
        repaired = propose({"app.py": source}, self.findings(source))["files"]["app.py"]
        self.assertEqual(repaired, source.replace("verify=False", "verify=True"))

    def test_repair_is_idempotent(self):
        source = "import requests\nrequests.get(url, verify=False)\n"
        one = propose({"app.py": source}, self.findings(source))["files"]
        two = propose(one, scan(one)["findings"])["files"]
        self.assertEqual(one, two)

    def test_only_requested_builtin_findings_are_patched(self):
        source = "import requests\nrequests.get(url, verify=False)\n"
        findings = self.findings(source)
        findings[0]["source"] = "llm"
        self.assertEqual(propose({"app.py": source}, findings)["files"]["app.py"], source)

    def test_typescript_is_lexical_and_not_claimed_syntax_valid(self):
        result = scan({"app.ts": "const result = eval(req.body.code);"})
        self.assertEqual(result["findings"][0]["rule_id"], "SC-JS-001")
        self.assertEqual(result["syntax"][0]["status"], "skipped")
        self.assertEqual(result["coverage"]["lexical"], 1)

    def test_lexical_comments_not_reported(self):
        result = scan({"app.ts": "// eval(userInput)\n/* eval(userInput) */\nconst a = 1;"})
        self.assertEqual(result["findings"], [])

    def test_missing_node_marks_js_syntax_skipped(self):
        with patch("app.engines.static.shutil.which", return_value=None):
            self.assertEqual(validate_syntax({"app.js": "export const x = 1;"})[0]["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
