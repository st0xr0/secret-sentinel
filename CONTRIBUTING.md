# Contributing

Secret Sentinel accepts defensive security improvements only.

Good contributions include:

- new detection rules with tests and low false-positive risk
- parser and scanner hardening
- redaction, baseline, or SARIF improvements
- documentation for authorized defensive workflows

Out of scope:

- credential validation against live services
- exploit automation
- brute force or rate-limit bypass logic
- network scanning

## Development

```bash
PYTHONPATH=src python3.12 -m unittest discover -s tests
PYTHONPATH=src python3.12 -m secret_sentinel scan . --fail-on low
```

When adding tests, avoid committing complete live-looking secrets. Build synthetic tokens at runtime or mark reviewed examples with `secret-sentinel: allow`.
