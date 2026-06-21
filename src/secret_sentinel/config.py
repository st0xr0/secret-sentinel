from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_EXCLUDES = [
    ".git/**",
    ".hg/**",
    ".svn/**",
    ".venv/**",
    "venv/**",
    "env/**",
    "__pycache__/**",
    "node_modules/**",
    "dist/**",
    "build/**",
    "*.egg-info/**",
    ".pytest_cache/**",
    ".mypy_cache/**",
    ".ruff_cache/**",
    ".coverage",
    "htmlcov/**",
    ".secret-sentinel.baseline.json",
    "*.sarif",
]


@dataclass(frozen=True)
class Config:
    fail_on: str = "high"
    max_file_size: int = 1_048_576
    exclude_paths: tuple[str, ...] = field(default_factory=lambda: tuple(DEFAULT_EXCLUDES))
    disabled_rules: frozenset[str] = field(default_factory=frozenset)
    allow_patterns: tuple[re.Pattern[str], ...] = field(default_factory=tuple)


def find_config(root: Path) -> Path | None:
    for name in (".secret-sentinel.toml", "secret-sentinel.toml"):
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def load_config(root: Path, path: Path | None = None) -> Config:
    config_path = path or find_config(root)
    if config_path is None:
        return Config()

    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML in {config_path}: {exc}") from exc

    fail_on = str(raw.get("fail_on", "high")).lower()
    if fail_on not in {"none", "low", "medium", "high", "critical"}:
        raise ValueError("fail_on must be one of: none, low, medium, high, critical")

    max_file_size = int(raw.get("max_file_size", 1_048_576))
    if max_file_size <= 0:
        raise ValueError("max_file_size must be positive")

    exclude_paths = tuple(str(item) for item in raw.get("exclude_paths", DEFAULT_EXCLUDES))
    disabled_rules = frozenset(str(item) for item in raw.get("disabled_rules", []))

    compiled = []
    for pattern in raw.get("allow_patterns", []):
        try:
            compiled.append(re.compile(str(pattern)))
        except re.error as exc:
            raise ValueError(f"Invalid allow pattern {pattern!r}: {exc}") from exc

    return Config(
        fail_on=fail_on,
        max_file_size=max_file_size,
        exclude_paths=exclude_paths,
        disabled_rules=disabled_rules,
        allow_patterns=tuple(compiled),
    )
