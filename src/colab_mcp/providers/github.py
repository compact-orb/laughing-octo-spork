"""GitHub App 1-hour installation token minter with strict allowlist."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ..config import BrokerError, GitHubAppConfig
from ..http_transport import (
    connect_with_read_timeout,
    open_connection,
    scrub_transport_error,
)
from ..scrub import SecretScrubber

GITHUB_TOKEN_VM_PATH = "/content/.colab-broker/github-token"
GITHUB_API_VERSION = "2022-11-28"
USER_AGENT = "colab-mcp/0.1.0"
ALLOWED_PERMISSIONS: dict[str, frozenset[str]] = {
    "metadata": frozenset({"read"}),
    "contents": frozenset({"read", "write"}),
    "pull_requests": frozenset({"read", "write"}),
    "workflows": frozenset({"read", "write"}),
}
DEFAULT_PERMISSIONS: dict[str, str] = {
    "contents": "write",
    "pull_requests": "write",
    "workflows": "write",
    "metadata": "read",
}
CONNECT_TIMEOUT_S = 15
READ_TIMEOUT_S = 30


def validate_config(cfg: GitHubAppConfig) -> None:
    if not cfg.app_id.isdigit() or not cfg.installation_id.isdigit():
        raise ValueError("app_id and installation_id must be numeric")
    key = load_pem_private_key(
        cfg.private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("github private key must be RSA")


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


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_app_jwt(cfg: GitHubAppConfig, now_s: int | None = None) -> str:
    now = int(time.time()) if now_s is None else now_s
    header = _b64u(
        json.dumps(
            {"alg": "RS256", "typ": "JWT"}, separators=(",", ":")
        ).encode("utf-8")
    )
    claims = _b64u(
        json.dumps(
            {"iss": cfg.app_id, "iat": now - 60, "exp": now + 540},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{claims}".encode("ascii")
    key = load_pem_private_key(
        cfg.private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise BrokerError("auth_error", "github private key must be RSA")
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64u(sig)}"


def build_setup_snippet(path: str = GITHUB_TOKEN_VM_PATH) -> str:
    return (
        f'export GH_TOKEN="$(cat {path})"\n'
        "git config --global credential.helper "
        f"'!f() {{ echo username=x-access-token; "
        f'echo password="$(cat {path})"; }}; f\''
    )


def mint_token(
    cfg: GitHubAppConfig,
    scrubber: SecretScrubber,
    repositories: list[str] | None = None,
    permissions: dict[str, Any] | None = None,
    api_base: str = "https://api.github.com",
) -> dict[str, Any]:
    """Mint a 1-hour GitHub App installation token."""
    perms = validate_permissions(permissions)
    req_body: dict[str, Any] = {"permissions": perms}
    if repositories is not None:
        if not isinstance(repositories, list) or not all(
            isinstance(r, str) and r.strip() for r in repositories
        ):
            raise BrokerError(
                "policy_rejected", "repositories must be non-empty strings"
            )
        req_body["repositories"] = [r.strip() for r in repositories]

    jwt_tok = build_app_jwt(cfg)
    scrubber.register_secret(jwt_tok)
    url = (
        f"{api_base.rstrip('/')}/app/installations/"
        f"{cfg.installation_id}/access_tokens"
    )
    conn, path = open_connection(
        url, CONNECT_TIMEOUT_S, scheme_error_class="auth_error"
    )
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
        conn.request(
            "POST",
            path,
            body=json.dumps(req_body).encode("utf-8"),
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {jwt_tok}",
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
                "X-GitHub-Api-Version": GITHUB_API_VERSION,
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(exc, scrubber, "GitHub token ") from exc
    finally:
        conn.close()

    if resp.status >= 400:
        msg = scrubber.scrub_text(
            raw.decode("utf-8", errors="replace")[:300]
        )
        if resp.status == 401:
            raise BrokerError(
                "auth_error",
                f"GitHub App auth failed (HTTP 401; check github_app.json "
                f"app_id and github_app.pem): {msg}",
                401,
            )
        if resp.status == 403:
            raise BrokerError(
                "policy_rejected",
                f"GitHub App permission denied (HTTP 403; check installation "
                f"permissions): {msg}",
                403,
            )
        if resp.status == 404:
            raise BrokerError(
                "runtime_not_found",
                f"GitHub installation or repository not found (HTTP 404; "
                f"check installation_id and repositories): {msg}",
                404,
            )
        raise BrokerError(
            "upstream_error",
            f"GitHub token endpoint HTTP {resp.status}: {msg}",
            resp.status,
        )

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerError(
            "upstream_error", f"bad GitHub token JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise BrokerError(
            "upstream_error", "GitHub token response must be a JSON object"
        )
    token = data.get("token")
    if not isinstance(token, str) or not token:
        raise BrokerError("upstream_error", "GitHub response missing token")
    raw_repos = data.get("repositories")
    if raw_repos is not None and not isinstance(raw_repos, list):
        raise BrokerError(
            "upstream_error", "GitHub response has invalid repositories field"
        )
    scrubber.register_secret(token)
    fp = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    eff_repos = [
        r.get("full_name") or r.get("name")
        for r in (raw_repos or [])
        if isinstance(r, dict)
    ]
    return {
        "token": token,
        "repositories": eff_repos if eff_repos else (repositories or "all"),
        "permissions": data.get("permissions") or perms,
        "token_fingerprint": f"sha256:{fp}",
        "expires_at": data.get("expires_at"),
        "setup": build_setup_snippet(),
    }
