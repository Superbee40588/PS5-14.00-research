"""Offline tests for the issue #371 triage validator."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import validate_issue371_triage as v

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tools" / "validate_issue371_triage.py"


class TriageValidatorTests(unittest.TestCase):
    def make_root(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        (root / "exploit" / "webkit").mkdir(parents=True)
        (root / "findings").mkdir()
        arw = root / "exploit" / "webkit" / "arw.js"
        arw.write_text(
            "\n".join(f"const {name} = {value};" for name, value in v.CONSTANTS.items())
            + "\n"
            + "\n".join(
                (f"winner_view[{name}] = {value};"
                 if name in {"LOAD_BEHAVIOR_OFFSET", "STATUS_OFFSET", "OVERRIDE_OFFSET"}
                 else f"put32(winner_view, {name}, {value});")
                for name, value in v.DISARM_WRITES
            )
            + "\n",
            encoding="utf-8",
        )
        doc = root / "findings" / "ISSUE_371_1423_CAL_ADD_TRIAGE_2026-12-12.md"
        doc.write_text(" ".join(v.DOC_TOKENS), encoding="utf-8")
        return root, arw, doc

    def test_clean_fixture_passes(self):
        root, _, _ = self.make_root()
        self.assertEqual(v.validate(root), [])

    def test_constant_drift_is_detected(self):
        root, arw, _ = self.make_root()
        text = arw.read_text(encoding="utf-8")
        arw.write_text(text.replace("const TABLE_OFFSET = 88;", "const TABLE_OFFSET = 89;"), encoding="utf-8")
        self.assertTrue(any("constant drift TABLE_OFFSET" in e for e in v.check_arw(arw)))

    def test_missing_disarm_write_is_detected(self):
        root, arw, _ = self.make_root()
        text = arw.read_text(encoding="utf-8")
        arw.write_text(text.replace("put32(winner_view, MAX_OP_OFFSET, 512);", ""), encoding="utf-8")
        self.assertTrue(any("disarm write missing: MAX_OP_OFFSET=512" in e for e in v.check_arw(arw)))

    def test_doc_token_removal_is_detected(self):
        root, _, doc = self.make_root()
        doc.write_text("no tokens here", encoding="utf-8")
        self.assertEqual(len(v.check_doc(doc)), len(v.DOC_TOKENS))


class RepositorySnapshotTests(unittest.TestCase):
    def test_committed_chain_and_doc_pass_cli(self):
        proc = subprocess.run(
            [sys.executable, str(RUNNER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("issue #371 triage pins OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
