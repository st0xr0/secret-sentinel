from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .baseline import load_baseline, write_baseline
from .config import load_config
from .formatters import format_json, format_text, summary
from .models import severity_meets
from .sarif import format_sarif
from .scanner import Scanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-sentinel",
        description="Defensive repository secret scanner.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Scan a file or directory for exposed secrets.")
    scan.add_argument("path", nargs="?", default=".", help="File or directory to scan.")
    scan.add_argument("--config", type=Path, help="Path to a .secret-sentinel.toml config file.")
    scan.add_argument("--baseline", type=Path, help="Path to a baseline JSON file.")
    scan.add_argument(
        "--update-baseline",
        action="store_true",
        help="Write current findings to the baseline and return success.",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format.",
    )
    scan.add_argument("--output", type=Path, help="Write report to this path instead of stdout.")
    scan.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        help="Return exit code 1 when a finding meets this severity threshold.",
    )
    scan.add_argument(
        "--no-redact",
        action="store_true",
        help="Print raw matched values. Use only in trusted local environments.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help(sys.stderr)
        return 2

    try:
        return _run_scan(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        raise ValueError(f"scan target does not exist: {target}")

    root = target if target.is_dir() else target.parent
    config = load_config(root=root, path=args.config)
    baseline_path = args.baseline or (root / ".secret-sentinel.baseline.json")
    baseline = frozenset() if args.update_baseline else load_baseline(baseline_path if baseline_path.exists() else None)

    scanner = Scanner(root=root, config=config, baseline=baseline)
    findings = scanner.scan(target)

    if args.update_baseline:
        write_baseline(baseline_path, findings)
        report = f"Wrote {len(findings)} findings to {baseline_path}\n"
    elif args.format == "json":
        report = format_json(findings, redact=not args.no_redact)
    elif args.format == "sarif":
        report = format_sarif(findings)
    else:
        report = format_text(findings, redact=not args.no_redact)

    if args.output:
        args.output.write_text(report, encoding="utf-8")
        if args.format != "sarif" or args.update_baseline:
            print(summary(findings) if findings else "No findings.")
    else:
        print(report, end="")

    fail_on = args.fail_on or config.fail_on
    if args.update_baseline:
        return 0
    return 1 if any(severity_meets(finding.severity, fail_on) for finding in findings) else 0
