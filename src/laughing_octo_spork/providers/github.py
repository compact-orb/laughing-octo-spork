"""GitHub App 1-hour installation token minter with strict allowlist."""

from __future__ import annotations

import json
import re
import time
from typing import Any

from .. import __version__
from ..config import BrokerError, GitHubAppConfig
from ..scrub import SecretScrubber
from ._common import (
    CONNECT_TIMEOUT_S,
    READ_TIMEOUT_S,
    check_http_error,
    http_request,
    parse_json_object,
    sign_rs256_jwt,
    token_fingerprint,
)

GITHUB_TOKEN_VM_PATH = "/content/.laughing-octo-spork/github-token"
GITHUB_API_VERSION = "2022-11-28"
USER_AGENT = f"laughing-octo-spork/{__version__}"
# Strict four-key allowlist prevents minting admin, secrets, or actions tokens.
ALLOWED_PERMISSIONS: dict[str, frozenset[str]] = {
    "metadata": frozenset({"read"}),
    "contents": frozenset({"read", "write"}),
    "pull_requests": frozenset({"read", "write"}),
    "workflows": frozenset({"read", "write"}),
}
# Owner decision: workflows:write is enabled by default (accepting feature-
# branch Actions-secrets risk); tighten in GitHub App settings if undesired.
DEFAULT_PERMISSIONS: dict[str, str] = {
    "contents": "write",
    "pull_requests": "write",
    "workflows": "write",
    "metadata": "read",
}

__all__ = [
    "ALLOWED_PERMISSIONS",
    "CONNECT_TIMEOUT_S",
    "DEFAULT_PERMISSIONS",
    "GITHUB_API_VERSION",
    "GITHUB_TOKEN_VM_PATH",
    "READ_TIMEOUT_S",
    "USER_AGENT",
    "build_app_jwt",
    "build_setup_snippet",
    "mint_token",
    "validate_permissions",
    "validate_repositories",
]

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_permissions(
    permissions: dict[str, Any] | None,
) -> dict[str, str]:
    """Validate requested permissions against strict allowlist."""
    if permissions is None:
        return dict(DEFAULT_PERMISSIONS)
    if not isinstance(permissions, dict) or not permissions:
        raise BrokerError(
            "policy_rejected", "permissions must be a non-empty object"
        )
    allowed_keys = ", ".join(sorted(ALLOWED_PERMISSIONS))
    validated: dict[str, str] = {}
    for key, level in permissions.items():
        allowed_levels = ALLOWED_PERMISSIONS.get(key)
        if allowed_levels is None:
            raise BrokerError(
                "policy_rejected",
                f"GitHub permission '{key}' is not in allowlist "
                f"(allowed keys: {allowed_keys})",
            )
        if not isinstance(level, str) or level not in allowed_levels:
            valid = ", ".join(sorted(allowed_levels))
            raise BrokerError(
                "policy_rejected",
                f"GitHub permission '{key}:{level}' is not allowed "
                f"(allowed levels for '{key}': {valid})",
            )
        validated[key] = level
    return validated


def build_app_jwt(
    cfg: GitHubAppConfig,
    now_s: int | None = None,
    scrubber: SecretScrubber | None = None,
) -> str:
    now = int(time.time()) if now_s is None else now_s
    # Backdate iat by 60s for clock skew while staying within GitHub's 10m cap.
    claims: dict[str, Any] = {
        "iss": cfg.app_id,
        "iat": now - 60,
        "exp": now + 540,
    }
    return sign_rs256_jwt(
        claims,
        cfg.private_key or cfg.private_key_pem,
        scrubber,
        key_label="github",
    )


def build_setup_snippet(path: str = GITHUB_TOKEN_VM_PATH) -> str:
    return (
        f'export GH_TOKEN="$(cat {path})"\n'
        "git config --global credential.helper "
        f"'!f() {{ echo username=x-access-token; "
        f'echo password="$(cat {path})"; }}; f\''
    )


def validate_repositories(repositories: Any) -> list[str] | None:
    """Validate optional GitHub App bare repository scope list."""
    if repositories is None:
        return None
    if not isinstance(repositories, list) or not repositories:
        raise BrokerError(
            "policy_rejected",
            "repositories must be a non-empty list of repo names "
            "(omit for all)",
        )
    cleaned: list[str] = []
    for repo in repositories:
        if not isinstance(repo, str):
            raise BrokerError(
                "policy_rejected", "repositories must be non-empty strings"
            )
        name = repo.strip()
        if (
            not name
            or name in (".", "..")
            or _GITHUB_REPO_RE.fullmatch(name) is None
        ):
            raise BrokerError(
                "policy_rejected",
                "repositories must be bare repository names "
                "(no 'owner/' prefix or path segments)",
            )
        cleaned.append(name)
    return cleaned


def _build_request_body(
    permissions: dict[str, Any] | None,
    repositories: list[str] | None,
) -> tuple[dict[str, str], dict[str, Any]]:
    perms = validate_permissions(permissions)
    req_body: dict[str, Any] = {"permissions": perms}
    cleaned_repos = validate_repositories(repositories)
    if cleaned_repos is not None:
        req_body["repositories"] = cleaned_repos
    return perms, req_body


# Override http_transport default for 401 (token_expired -> auth_error);
# 403 (policy_rejected) and 404 (runtime_not_found) keep their defaults.
_GITHUB_STATUS_OVERRIDES: dict[int, str] = {
    401: "auth_error",
}


def _check_token_error(
    status: int, raw: bytes, scrubber: SecretScrubber
) -> None:
    check_http_error(
        status,
        raw,
        scrubber,
        label="GitHub token",
        status_prefixes={
            401: (
                "GitHub App auth failed (HTTP 401; check github_app.json "
                "app_id and github_app.pem)"
            ),
            403: (
                "GitHub App permission denied (HTTP 403; check installation "
                "permissions)"
            ),
            404: (
                "GitHub installation or repository not found (HTTP 404; "
                "check installation_id and repositories)"
            ),
        },
        status_overrides=_GITHUB_STATUS_OVERRIDES,
    )


def _parse_token_response(
    raw: bytes,
    perms: dict[str, str],
    repositories: list[str] | None,
    scrubber: SecretScrubber,
) -> dict[str, Any]:
    data = parse_json_object(raw, "GitHub token")
    token = data.get("token")
    if not isinstance(token, str) or not token:
        raise BrokerError("upstream_error", "GitHub response missing token")
    raw_repos = data.get("repositories")
    if raw_repos is not None and not isinstance(raw_repos, list):
        raise BrokerError(
            "upstream_error", "GitHub response has invalid repositories field"
        )
    scrubber.register_secret(token)
    eff_repos = [
        r.get("full_name") or r.get("name")
        for r in (raw_repos or [])
        if isinstance(r, dict)
    ]
    return {
        "token": token,
        "repositories": eff_repos if eff_repos else (repositories or "all"),
        "permissions": data.get("permissions") or perms,
        "token_fingerprint": token_fingerprint(token),
        "expires_at": data.get("expires_at"),
        "setup": build_setup_snippet(),
    }


def mint_token(
    cfg: GitHubAppConfig,
    scrubber: SecretScrubber,
    repositories: list[str] | None = None,
    permissions: dict[str, Any] | None = None,
    api_base: str = "https://api.github.com",
) -> dict[str, Any]:
    """Mint a 1-hour GitHub App installation token."""
    scrubber.register_static_secret(cfg.private_key_pem)
    perms, req_body = _build_request_body(permissions, repositories)
    jwt_tok = build_app_jwt(cfg, scrubber=scrubber)
    url = (
        f"{api_base.rstrip('/')}/app/installations/"
        f"{cfg.installation_id}/access_tokens"
    )
    status, raw = http_request(
        "POST",
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {jwt_tok}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        },
        scrubber=scrubber,
        body=json.dumps(req_body).encode("utf-8"),
        error_prefix="GitHub token",
        scheme_error_class="auth_error",
    )
    _check_token_error(status, raw, scrubber)
    return _parse_token_response(raw, perms, repositories, scrubber)
