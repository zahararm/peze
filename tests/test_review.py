"""Unit tests for code_gate/review.py.

Run with: python -m unittest discover -s tests
"""

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "peze_review", ROOT / "code_gate" / "review.py"
)
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        review.findings.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workdir = Path(self.tmp.name)

    def run_main(self, argv):
        old_cwd = os.getcwd()
        os.chdir(self.workdir)
        try:
            with mock.patch.object(sys, "argv", argv):
                with contextlib.redirect_stdout(io.StringIO()):
                    with contextlib.redirect_stderr(io.StringIO()):
                        review.main()
        finally:
            os.chdir(old_cwd)

    def test_crafted_js_filename_runs_nothing(self):
        # A pull request could add a file whose name looks like shell
        # syntax. Checking its syntax must treat the name as a plain
        # path and never run anything from it.
        crafted = self.workdir / "$(touch PWNED).js"
        crafted.write_text("const answer = 42;\n")
        review.scan_file(str(crafted))
        self.assertFalse((self.workdir / "PWNED").exists())
        self.assertFalse((Path.cwd() / "PWNED").exists())
        blocks = [f for f in review.findings if f[0] == "BLOCK"]
        self.assertEqual(blocks, [])

    def test_secret_in_non_code_text_file_is_found(self):
        planted = "sk-" + "A" * 24
        (self.workdir / "config.yml").write_text(f"key: {planted}\n")
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["review.py", "--base", "origin/main"])
        self.assertEqual(ctx.exception.code, 1)
        secret_hits = [
            f for f in review.findings
            if f[0] == "BLOCK" and f[1] == "secrets" and "config.yml" in f[2]
        ]
        self.assertTrue(secret_hits)

    def test_invalid_base_is_rejected(self):
        self.assertTrue(review.is_valid_base("origin/main"))
        self.assertTrue(review.is_valid_base("feature/my-branch_1.2"))
        self.assertFalse(review.is_valid_base("-rf"))
        self.assertFalse(review.is_valid_base("main..HEAD"))
        self.assertFalse(review.is_valid_base("main; echo hi"))
        self.assertFalse(review.is_valid_base("main$(touch PWNED)"))
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["review.py", "--base", "main$(touch PWNED)"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertFalse((self.workdir / "PWNED").exists())

    def test_invalid_json_is_blocked(self):
        bad = self.workdir / "data.json"
        bad.write_text("{not valid json")
        review.scan_file(str(bad))
        blocks = [
            f for f in review.findings
            if f[0] == "BLOCK" and f[1] == "syntax" and "data.json" in f[2]
        ]
        self.assertTrue(blocks)

    def test_valid_json_passes(self):
        good = self.workdir / "data.json"
        good.write_text('{"ok": true}\n')
        review.scan_file(str(good))
        self.assertEqual(review.findings, [])


if __name__ == "__main__":
    unittest.main()
