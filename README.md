# Secret Sentinel

Secret Sentinel is a defensive secret-auditing CLI for source repositories. It scans local files for leaked credentials, sensitive tokens, private-key material, and high-entropy strings before they reach a remote repository or CI artifact.

The project is intentionally scoped for authorized defensive work:

- pre-commit and CI checks for internal repositories
- bug bounty report preparation, where evidence must be minimized and redacted
- incident-response triage after accidental credential exposure
- GitHub Code Scanning ingestion through SARIF output

It does not perform exploitation, credential validation, brute force, network probing, or account access.

## Features

- Built-in rules for common cloud, developer, API, and private-key secrets
- Redacted text and JSON output by default
- SARIF export for GitHub Code Scanning
- Stable baselines for known findings during staged cleanup
- Inline allow markers for verified false positives
- TOML configuration with path excludes, rule disables, and custom allow patterns
- No runtime dependencies

## Quick Start

Requirements: Python 3.11 or newer.

```bash
python3.12 -m pip install -e .
secret-sentinel scan .
```

Run without installation:

```bash
PYTHONPATH=src python3.12 -m secret_sentinel scan .
```

Generate SARIF for GitHub Code Scanning:

```bash
secret-sentinel scan . --format sarif --output secret-sentinel.sarif --fail-on high
```

Create a baseline for existing findings:

```bash
secret-sentinel scan . --update-baseline
secret-sentinel scan . --baseline .secret-sentinel.baseline.json
```

## Configuration

Create `.secret-sentinel.toml` at the repository root:

```toml
fail_on = "high"
max_file_size = 1048576

exclude_paths = [
  ".git/**",
  "node_modules/**",
  "dist/**",
  "build/**",
  ".secret-sentinel.baseline.json",
  "*.sarif"
]

disabled_rules = [
  # "high-entropy-string"
]

allow_patterns = [
  "placeholder-value-for-docs",
  "test-only-token"
]
```

Inline allow marker for a reviewed false positive:

```text
api_key = "placeholder-value-for-docs"  # secret-sentinel: allow
```

## Exit Codes

- `0`: scan completed and no finding met the configured failure threshold
- `1`: at least one finding met the failure threshold
- `2`: invalid CLI arguments, configuration, or baseline data

## Rule Coverage

The default rules focus on high-signal defensive detection:

- AWS access key IDs
- GitHub, GitLab, Slack, Stripe, and Google API tokens
- JWT-like bearer tokens
- private-key headers
- credential-bearing URLs
- generic sensitive variable assignments
- high-entropy quoted strings

See [docs/rule-reference.md](docs/rule-reference.md) for details.

## Security Model

Secret Sentinel is an offline scanner. It never sends file contents, findings, or hashes to a network service. Reports redact matched values unless `--no-redact` is explicitly used.

See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).
