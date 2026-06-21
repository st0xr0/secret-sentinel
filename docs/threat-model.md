# Threat Model

## Assets

- Source code and configuration files scanned by the CLI
- Detected secret values
- Redacted findings exported as text, JSON, or SARIF
- Baseline fingerprints

## Trust Boundaries

Secret Sentinel runs locally. It reads files from a path selected by the operator and writes reports only when an output path is provided. It does not call external services.

## Security Controls

- Findings redact matched values by default.
- Baseline fingerprints store one-way hashes rather than raw secrets.
- Files larger than `max_file_size` are skipped by default.
- Binary files and common dependency/build directories are skipped.
- SARIF output uses redacted snippets.

## Non-Goals

- Credential validation
- Network discovery or exploitation
- Brute forcing
- Secret revocation
- Authorization decisions

Operators should rotate any credential that Secret Sentinel reports as exposed.
