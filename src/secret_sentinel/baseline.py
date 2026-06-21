from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding


BASELINE_VERSION = 1


def load_baseline(path: Path | None) -> frozenset[str]:
    if path is None or not path.exists():
        return frozenset()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON in {path}: {exc}") from exc

    if data.get("version") != BASELINE_VERSION:
        raise ValueError(f"Unsupported baseline version in {path}")

    fingerprints = data.get("fingerprints")
    if not isinstance(fingerprints, list) or not all(isinstance(item, str) for item in fingerprints):
        raise ValueError(f"Invalid fingerprints array in {path}")

    return frozenset(fingerprints)


def write_baseline(path: Path, findings: list[Finding]) -> None:
    payload = {
        "version": BASELINE_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fingerprints": sorted({finding.fingerprint for finding in findings}),
        "findings": [
            {
                "fingerprint": finding.fingerprint,
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "path": finding.path.as_posix(),
                "line": finding.line,
                "secret": finding.redacted_secret(),
            }
            for finding in findings
        ],
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
