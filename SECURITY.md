# Security Policy

## Defensive Scope

Secret Sentinel is designed for authorized defensive scanning of repositories and local file trees. It does not validate credentials, contact third-party APIs, exploit systems, or attempt account access.

Appropriate uses include:

- preventing accidental secret commits
- reviewing internal repositories for leaked credentials
- producing redacted evidence for vulnerability reports
- triaging exposure during incident response

Do not use this project to access accounts, infrastructure, or data that you do not own or do not have written authorization to test.

## Reporting Vulnerabilities

If you find a vulnerability in Secret Sentinel, open a private advisory or email the project maintainer. Include:

- affected version or commit
- impact
- minimal reproduction steps
- suggested remediation, if available

Please do not include live credentials or secrets in reports.
