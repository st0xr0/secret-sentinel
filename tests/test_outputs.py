from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from secret_sentinel.config import Config
from secret_sentinel.formatters import format_json
from secret_sentinel.sarif import format_sarif
from secret_sentinel.scanner import Scanner


class OutputTests(unittest.TestCase):
    def test_json_output_is_redacted(self) -> None:
        token = "glpat-" + "Z" * 24
        finding = self._single_finding(token)

        payload = json.loads(format_json([finding]))

        self.assertEqual(payload["summary"]["high"], 1)
        self.assertNotEqual(payload["findings"][0]["secret"], token)
        self.assertIn("fingerprint", payload["findings"][0])

    def test_sarif_output_contains_result(self) -> None:
        token = "glpat-" + "Y" * 24
        finding = self._single_finding(token)

        payload = json.loads(format_sarif([finding]))

        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "gitlab-token")

    def _single_finding(self, token: str):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "settings.ini"
            sample.write_text(f'access_token = "{token}"\n', encoding="utf-8")
            findings = Scanner(root=root, config=Config()).scan(root)
            return findings[0]


if __name__ == "__main__":
    unittest.main()
