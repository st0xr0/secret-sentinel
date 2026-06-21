from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from secret_sentinel.config import Config
from secret_sentinel.scanner import Scanner


class ScannerTests(unittest.TestCase):
    def test_detects_github_token(self) -> None:
        token = "ghp_" + "A" * 36
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "app.py"
            sample.write_text(f'GITHUB_TOKEN = "{token}"\n', encoding="utf-8")

            findings = Scanner(root=root, config=Config()).scan(root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "github-token")
        self.assertEqual(findings[0].path.as_posix(), "app.py")
        self.assertNotIn(token, findings[0].to_dict()["secret"])

    def test_detects_generic_sensitive_assignment(self) -> None:
        secret = "local-ci-" + "secret-value-" + "123456"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "settings.env"
            sample.write_text(f'CLIENT_SECRET="{secret}"\n', encoding="utf-8")

            findings = Scanner(root=root, config=Config()).scan(root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "sensitive-assignment")

    def test_inline_allow_suppresses_line(self) -> None:
        token = "ghp_" + "B" * 36
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "app.py"
            sample.write_text(f'GITHUB_TOKEN = "{token}"  # secret-sentinel: allow\n', encoding="utf-8")

            findings = Scanner(root=root, config=Config()).scan(root)

        self.assertEqual(findings, [])

    def test_baseline_suppresses_existing_finding(self) -> None:
        token = "ghp_" + "C" * 36
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "app.py"
            sample.write_text(f'GITHUB_TOKEN = "{token}"\n', encoding="utf-8")

            first_scan = Scanner(root=root, config=Config()).scan(root)
            baseline = frozenset(finding.fingerprint for finding in first_scan)
            second_scan = Scanner(root=root, config=Config(), baseline=baseline).scan(root)

        self.assertGreater(len(first_scan), 0)
        self.assertEqual(second_scan, [])

    def test_respects_excluded_paths(self) -> None:
        token = "ghp_" + "D" * 36
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vendor = root / "node_modules"
            vendor.mkdir()
            (vendor / "package.js").write_text(f'const token = "{token}"\n', encoding="utf-8")

            findings = Scanner(root=root, config=Config()).scan(root)

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
