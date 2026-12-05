"""README must name the latest dataset release as current.

Regression guard: the r4 release shipped while README still pointed
readers at r3 (external evaluator finding, evidence score 76 -> 70).
This test fails whenever a newer release directory exists than the
release README calls current, or when the quick-start commands use a
different release than the current one.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASES_DIR = ROOT / "datasets" / "releases"
README = ROOT / "README.md"

RELEASE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:-r(\d+))?$")


def release_sort_key(name):
    match = RELEASE_RE.match(name)
    if not match:
        return None
    return (name[:10], int(match.group(1) or 1))


def latest_release():
    candidates = [
        (release_sort_key(p.name), p.name)
        for p in RELEASES_DIR.iterdir()
        if p.is_dir() and release_sort_key(p.name) is not None
    ]
    if not candidates:
        raise AssertionError("no release directories found")
    return max(candidates)[1]


class ReadmeReleaseConsistencyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = README.read_text(encoding="utf-8")
        cls.latest = latest_release()

    def test_current_release_is_latest_dataset_release(self):
        match = re.search(
            r"The current evidence release is \*\*([^*]+)\*\*", self.readme
        )
        self.assertIsNotNone(match, "README lacks a current-release line")
        self.assertEqual(
            match.group(1),
            self.latest,
            "README current release is stale vs datasets/releases/",
        )

    def test_quick_start_uses_current_release(self):
        used = re.findall(r"--release (\S+)", self.readme)
        self.assertTrue(used, "README has no --release commands")
        self.assertEqual(
            set(used),
            {self.latest},
            "README commands must all audit the current release",
        )

    def test_provenance_path_uses_current_release(self):
        self.assertIn(
            f"`datasets/releases/{self.latest}/provenance/SHA256SUMS`",
            self.readme,
        )


if __name__ == "__main__":
    unittest.main()
