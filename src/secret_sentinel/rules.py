from __future__ import annotations

from .models import Rule


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule(
        id="aws-access-key-id",
        title="AWS access key ID",
        severity="high",
        pattern=r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        description="AWS access key identifiers should not be committed to source control.",
        tags=("cloud", "aws", "credential"),
    ),
    Rule(
        id="github-token",
        title="GitHub token",
        severity="high",
        pattern=r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b",
        description="GitHub tokens can grant repository, package, workflow, or organization access.",
        tags=("developer-platform", "github", "credential"),
    ),
    Rule(
        id="gitlab-token",
        title="GitLab token",
        severity="high",
        pattern=r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
        description="GitLab personal access tokens can grant repository and CI access.",
        tags=("developer-platform", "gitlab", "credential"),
    ),
    Rule(
        id="slack-token",
        title="Slack token",
        severity="high",
        pattern=r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        description="Slack tokens can expose workspace messages, users, and bot actions.",
        tags=("saas", "slack", "credential"),
    ),
    Rule(
        id="stripe-live-secret-key",
        title="Stripe live secret key",
        severity="critical",
        pattern=r"\bsk_live_[A-Za-z0-9]{16,}\b",
        description="Stripe live secret keys can authorize payment operations.",
        tags=("payment", "stripe", "credential"),
    ),
    Rule(
        id="google-api-key",
        title="Google API key",
        severity="high",
        pattern=r"\bAIza[0-9A-Za-z\-_]{35}\b",
        description="Google API keys can authorize cloud and platform API calls.",
        tags=("cloud", "google", "credential"),
    ),
    Rule(
        id="private-key-header",
        title="Private key material",
        severity="critical",
        pattern=r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |)?PRIVATE KEY-----",
        description="Private-key material should never be stored in source control.",
        tags=("crypto", "private-key", "credential"),
    ),
    Rule(
        id="jwt-token",
        title="JWT-like token",
        severity="medium",
        pattern=r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
        description="JWT-like values may carry bearer access or session privileges.",
        tags=("token", "bearer", "credential"),
    ),
    Rule(
        id="credential-url",
        title="Credential in URL",
        severity="high",
        pattern=r"\b[a-z][a-z0-9+\-.]*://[^/\s:@]{1,64}:[^/\s:@]{8,}@[^/\s]+",
        description="URLs containing user and password material can expose credentials in logs and source.",
        tags=("url", "credential"),
    ),
    Rule(
        id="sensitive-assignment",
        title="Sensitive variable assignment",
        severity="medium",
        pattern=(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret|"
            r"access[_-]?token|refresh[_-]?token|private[_-]?key)\b\s*[:=]\s*"
            r"[\"'](?P<secret>[^\"'\s]{16,})[\"']"
        ),
        description="Sensitive-looking assignments should be reviewed and moved to a secret manager.",
        tags=("generic", "credential"),
    ),
    Rule(
        id="high-entropy-string",
        title="High entropy string",
        severity="low",
        pattern=r"[\"'](?P<secret>[A-Za-z0-9+/=_\-]{32,})[\"']",
        description="High-entropy strings may be opaque credentials, keys, or tokens.",
        tags=("generic", "entropy"),
        entropy_min=4.2,
    ),
)
