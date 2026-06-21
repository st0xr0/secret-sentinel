from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path

from .config import Config
from .entropy import shannon_entropy
from .models import Finding, Rule
from .rules import DEFAULT_RULES


ALLOW_MARKERS = (
    "secret-sentinel: allow",
    "secret-sentinel allow",
    "pragma: allowlist secret",
)


class Scanner:
    def __init__(
        self,
        root: Path,
        config: Config,
        baseline: frozenset[str] | None = None,
        rules: tuple[Rule, ...] = DEFAULT_RULES,
    ) -> None:
        self.root = root.resolve()
        self.config = config
        self.baseline = baseline or frozenset()
        self.rules = tuple(rule for rule in rules if rule.id not in config.disabled_rules)
        self._compiled_rules = [(rule, re.compile(rule.pattern)) for rule in self.rules]
        self._ignore_patterns = tuple(config.exclude_paths) + tuple(self._load_gitignore_patterns())

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []
        for path in self._iter_files(target.resolve()):
            findings.extend(self.scan_file(path))
        return sorted(findings, key=lambda item: (item.path.as_posix(), item.line, item.column, item.rule_id))

    def scan_file(self, path: Path) -> list[Finding]:
        relative = self._relative_path(path)
        if self._is_excluded(relative):
            return []

        try:
            stat = path.stat()
        except OSError:
            return []
        if stat.st_size > self.config.max_file_size:
            return []

        try:
            data = path.read_bytes()
        except OSError:
            return []

        if b"\x00" in data[:4096]:
            return []

        text = data.decode("utf-8", errors="replace")
        return self.scan_text(text, relative)

    def scan_text(self, text: str, relative_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if self._has_inline_allow(line):
                continue

            seen_spans: set[tuple[int, int]] = set()
            for rule, regex in self._compiled_rules:
                for match in regex.finditer(line):
                    secret = match.groupdict().get("secret") or match.group(0)
                    secret = secret.strip("\"'")
                    if not secret:
                        continue
                    span = match.span("secret") if "secret" in match.groupdict() else match.span(0)
                    if span in seen_spans:
                        continue
                    if rule.entropy_min is not None and shannon_entropy(secret) < rule.entropy_min:
                        continue
                    if self._is_allowed(secret, line):
                        continue

                    finding = self._build_finding(
                        rule=rule,
                        path=relative_path,
                        line=line,
                        line_number=line_number,
                        column=span[0] + 1,
                        secret=secret,
                    )
                    seen_spans.add(span)
                    if finding.fingerprint not in self.baseline:
                        findings.append(finding)
        return findings

    def _build_finding(
        self,
        rule: Rule,
        path: Path,
        line: str,
        line_number: int,
        column: int,
        secret: str,
    ) -> Finding:
        fingerprint = self._fingerprint(rule.id, path, secret)
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            path=path,
            line=line_number,
            column=column,
            secret=secret,
            fingerprint=fingerprint,
            description=rule.description,
            context=line.strip(),
            tags=rule.tags,
        )

    def _iter_files(self, target: Path) -> list[Path]:
        if target.is_file():
            return [target]
        if not target.is_dir():
            return []

        files: list[Path] = []
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            relative = self._relative_path(path)
            if not self._is_excluded(relative):
                files.append(path)
        return files

    def _relative_path(self, path: Path) -> Path:
        try:
            return path.resolve().relative_to(self.root)
        except ValueError:
            return Path(path.name)

    def _is_excluded(self, relative: Path) -> bool:
        value = relative.as_posix()
        for pattern in self._ignore_patterns:
            normalized = pattern.strip().lstrip("/")
            if not normalized:
                continue
            if normalized.endswith("/"):
                normalized = f"{normalized}**"
            if fnmatch.fnmatch(value, normalized):
                return True
            if normalized.endswith("/**") and value == normalized[:-3]:
                return True
        return False

    def _load_gitignore_patterns(self) -> list[str]:
        gitignore = self.root / ".gitignore"
        if not gitignore.is_file():
            return []
        patterns: list[str] = []
        for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("!"):
                continue
            patterns.append(stripped)
        return patterns

    def _has_inline_allow(self, line: str) -> bool:
        lowered = line.lower()
        return any(marker in lowered for marker in ALLOW_MARKERS)

    def _is_allowed(self, secret: str, line: str) -> bool:
        return any(pattern.search(secret) or pattern.search(line) for pattern in self.config.allow_patterns)

    @staticmethod
    def _fingerprint(rule_id: str, path: Path, secret: str) -> str:
        secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        raw = f"{rule_id}|{path.as_posix()}|{secret_hash}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
