from __future__ import annotations

import json

from .models import Finding
from .rules import DEFAULT_RULES


SARIF_VERSION = "2.1.0"


def format_sarif(findings: list[Finding]) -> str:
    rules = [
        {
            "id": rule.id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "defaultConfiguration": {"level": _sarif_level(rule.severity)},
            "properties": {
                "tags": list(rule.tags),
                "severity": rule.severity,
            },
        }
        for rule in DEFAULT_RULES
    ]

    results = [
        {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {
                "text": (
                    f"{finding.title}: {finding.description} "
                    f"Matched value: {finding.redacted_secret()}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path.as_posix()},
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column,
                            "snippet": {"text": finding.to_dict(redact=True)["context"]},
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "secretSentinelFingerprint": finding.fingerprint,
            },
            "properties": {
                "severity": finding.severity,
                "tags": list(finding.tags),
            },
        }
        for finding in findings
    ]

    payload = {
        "version": SARIF_VERSION,
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Secret Sentinel",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }[severity]
