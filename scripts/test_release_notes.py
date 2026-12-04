"""Tests for scripts/release-notes.py: python3 scripts/test_release_notes.py"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "release-notes.py"

CHANGELOG = """# Changelog

## [Unreleased]

### Fixed

- not yet released

## [0.19.3] - 2026-12-05

### Changed

- JSON report schema 25; provenance sidecar schema 2.

### Fixed

- something

## [0.19.2] - 2026-11-25

### Fixed

- older

[0.19.3]: https://example.test/0.19.3
"""


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


class ReleaseNotes(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".md")
        os.close(fd)
        Path(self.path).write_text(CHANGELOG, encoding="utf-8")

    def tearDown(self):
        os.remove(self.path)

    def test_the_version_section_only(self):
        r = run("v0.19.3", self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("## Changes (CHANGELOG.md, 0.19.3)\n"))
        self.assertIn("JSON report schema 25; provenance sidecar schema 2.", r.stdout)
        self.assertIn("- something", r.stdout)
        self.assertNotIn("not yet released", r.stdout)
        self.assertNotIn("older", r.stdout)
        self.assertNotIn("example.test", r.stdout)

    def test_the_last_section_runs_to_the_end(self):
        r = run("v0.19.2", self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("- older", r.stdout)

    def test_a_version_still_under_unreleased_fails(self):
        r = run("v0.19.4", self.path)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertIn("rename [Unreleased]", r.stderr)

    def test_a_prefix_is_not_the_version(self):
        Path(self.path).write_text("## [0.19.30] - x\n\n- other\n", encoding="utf-8")
        self.assertEqual(run("v0.19.3", self.path).returncode, 2)

    def test_an_empty_section_fails(self):
        Path(self.path).write_text("## [0.19.3] - x\n\n## [0.19.2] - y\n\n- a\n", encoding="utf-8")
        self.assertEqual(run("v0.19.3", self.path).returncode, 2)

    def test_not_a_release_tag(self):
        self.assertEqual(run("v0.19.3-rc.1", self.path).returncode, 2)

    def test_the_repository_changelog_reads(self):
        # Every released section of the real file extracts; the newest is the
        # shape the next release will have.
        r = run("v0.19.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Hummingbird", r.stdout)


if __name__ == "__main__":
    unittest.main()
