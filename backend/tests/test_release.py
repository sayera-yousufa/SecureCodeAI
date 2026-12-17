"""Regression checks for release boundaries not covered by engine fixtures."""
import io
import unittest
import zipfile

from app.engines.static import validate_syntax
from app.files import normalize_files, read_zip


class ReleaseBoundaryTests(unittest.TestCase):
    def test_python_compile_rejects_parseable_invalid_context_without_execution(self):
        for source in ["return 1\n", "break\n", "nonlocal missing\n"]:
            with self.subTest(source=source):
                self.assertEqual(validate_syntax({"bad.py": source})[0]["status"], "failed")
        # Compiling a raise statement must not execute it.
        self.assertEqual(validate_syntax({"safe_to_parse.py": "raise RuntimeError('must not run')\n"})[0]["status"], "passed")

    def test_paths_are_portable_and_have_no_directory_collisions(self):
        for files in [{"a.py": "", "a.py/b.py": ""}, {"App.py": "", "app.py": ""}, {"CON.txt": ""}, {"src/file.py.": ""}]:
            with self.subTest(files=files), self.assertRaises(ValueError):
                normalize_files(files)

    def test_single_source_directory_is_not_stripped_as_a_zip_wrapper(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("src/main.py", "x = 1\n")
        files, _ = read_zip(output.getvalue())
        self.assertIn("src/main.py", files)


if __name__ == "__main__":
    unittest.main()
