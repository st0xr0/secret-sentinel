from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


SEVERITY_ORDER = {
    "none": 99,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    pattern: str
    description: str
    tags: tuple[str, ...] = field(default_factory=tuple)
    entropy_min: float | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    path: Path
    line: int
    column: int
    secret: str
    fingerprint: str
    description: str
    context: str
    tags: tuple[str, ...] = field(default_factory=tuple)

    def redacted_secret(self) -> str:
        value = self.secret.strip()
        if "\n" in value or len(value) > 96:
            return "<redacted>"
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}...{value[-4:]}"

    def to_dict(self, redact: bool = True) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "path": self.path.as_posix(),
            "line": self.line,
            "column": self.column,
            "secret": self.redacted_secret() if redact else self.secret,
            "fingerprint": self.fingerprint,
            "description": self.description,
            "context": self._redacted_context() if redact else self.context,
            "tags": list(self.tags),
        }

    def _redacted_context(self) -> str:
        return self.context.replace(self.secret, self.redacted_secret())


def severity_meets(value: str, threshold: str) -> bool:
    if threshold == "none":
        return False
    return SEVERITY_ORDER[value] >= SEVERITY_ORDER[threshold]
