# Rule Reference

Secret Sentinel uses deterministic local rules. Rules are intentionally conservative and optimized for defensive repository scanning.

| Rule ID | Severity | Purpose |
| --- | --- | --- |
| `aws-access-key-id` | high | Detects AWS access key identifiers. |
| `github-token` | high | Detects GitHub personal access tokens and related token prefixes. |
| `gitlab-token` | high | Detects GitLab personal access tokens. |
| `slack-token` | high | Detects Slack bot, app, user, and refresh tokens. |
| `stripe-live-secret-key` | critical | Detects Stripe live secret keys. |
| `google-api-key` | high | Detects Google API key-shaped values. |
| `private-key-header` | critical | Detects PEM/OpenSSH private-key headers. |
| `jwt-token` | medium | Detects JWT-shaped bearer tokens. |
| `credential-url` | high | Detects URLs containing username and password material. |
| `sensitive-assignment` | medium | Detects sensitive variable assignments such as `api_key`, `token`, and `client_secret`. |
| `high-entropy-string` | low | Detects quoted high-entropy strings that may represent opaque secrets. |

## False Positives

Use one of these approaches for reviewed false positives:

- Add `# secret-sentinel: allow` to the same line.
- Add a narrow `allow_patterns` entry in `.secret-sentinel.toml`.
- Add an existing finding to `.secret-sentinel.baseline.json` during staged cleanup.

Prefer baselines for temporary cleanup plans and inline allow markers for durable test fixtures or documentation examples.
