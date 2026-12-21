#!/usr/bin/env python3
"""Offline tests for ported deterministic Python scripts under skills/."""
from __future__ import annotations

import pathlib
import shutil
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills/gemini-file-ops/scripts"))
sys.path.insert(0, str(ROOT / "skills/gemini-ponytail-review/scripts"))
sys.path.insert(0, str(ROOT / "skills/gemini-design/scripts"))
sys.path.insert(0, str(ROOT / "skills/gemini-workflow/scripts"))

import _ast_probes  # noqa: E402
import _cache_store  # noqa: E402
import build_3hop_review_pack  # noqa: E402
import freeze_signatures  # noqa: E402
import pack_repo_snapshot  # noqa: E402


class DevkitScriptsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="gwm_scripts_"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "app.py").write_text(
            "import subprocess\n\n"
            "def bad(items=[]):\n"
            "    try:\n"
            "        subprocess.run('echo hi', shell=True)\n"
            "    except:\n"
            "        pass\n",
            encoding="utf-8",
        )
        (self.repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (self.repo / "priv.key").write_text("KEY\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ast_probes_and_cache(self) -> None:
        r1 = _ast_probes.scan_repo(self.repo, no_cache=False)
        r2 = _ast_probes.scan_repo(self.repo, no_cache=False)
        joined = "\n".join(r1["findings"])
        self.assertIn("PY_SHELL_TRUE", joined)
        self.assertIn("BARE_EXCEPT_PASS", joined)
        self.assertIn("MUTABLE_DEFAULT_ARG", joined)
        self.assertEqual(r1["findings"], r2["findings"])
        self.assertGreaterEqual(r2["cache_hits"], 1)

    def test_freeze_signatures(self) -> None:
        sigs = freeze_signatures.extract_python_contracts(self.repo / "app.py", "app.py", set())
        self.assertTrue(any("def bad" in s for s in sigs))

    def test_snapshot_excludes_secrets(self) -> None:
        self.assertTrue(pack_repo_snapshot._should_exclude(".env"))
        self.assertTrue(pack_repo_snapshot._should_exclude("certs/priv.key"))
        self.assertTrue(pack_repo_snapshot._should_exclude(".ssh/id_rsa"))
        self.assertFalse(pack_repo_snapshot._should_exclude("app.py"))

    def test_review_pack_runs_without_git(self) -> None:
        txt = build_3hop_review_pack.build_pack(self.repo, no_cache=True)
        self.assertIn("3-Hop Review Pack", txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
