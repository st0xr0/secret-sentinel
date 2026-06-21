from __future__ import annotations

import json

from .models import Finding


def format_text(findings: list[Finding], redact: bool = True) -> str:
    if not findings:
        return "No findings.\n"

    lines: list[str] = []
    for finding in findings:
        secret = finding.redacted_secret() if redact else finding.secret
        context = finding.to_dict(redact=redact)["context"]
        lines.append(
            f"{finding.severity.upper()} {finding.rule_id} "
            f"{finding.path.as_posix()}:{finding.line}:{finding.column} {secret}"
        )
        lines.append(f"  {finding.title}: {finding.description}")
        lines.append(f"  context: {context}")
        lines.append(f"  fingerprint: {finding.fingerprint}")
    lines.append("")
    lines.append(summary(findings))
    return "\n".join(lines) + "\n"


def format_json(findings: list[Finding], redact: bool = True) -> str:
    payload = {
        "summary": count_by_severity(findings),
        "findings": [finding.to_dict(redact=redact) for finding in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def summary(findings: list[Finding]) -> str:
    counts = count_by_severity(findings)
    total = sum(counts.values())
    parts = ", ".join(f"{severity}={counts[severity]}" for severity in ("critical", "high", "medium", "low"))
    return f"Summary: total={total}, {parts}"


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] += 1
    return counts
