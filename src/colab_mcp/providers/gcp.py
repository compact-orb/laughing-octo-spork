"""GCP Sandbox Compute Engine 1-hour OAuth2 token minter."""

from __future__ import annotations

import datetime as dt
import math
import time
import urllib.parse
from typing import Any

from ..config import BrokerError, GcpSaConfig
from ..scrub import SecretScrubber
from ._common import (
    CONNECT_TIMEOUT_S,
    READ_TIMEOUT_S,
    http_request,
    parse_json_object,
    sign_rs256_jwt,
    token_fingerprint,
)

GCP_COMPUTE_SCOPE = "https://www.googleapis.com/auth/compute"
GCP_TOKEN_VM_PATH = "/content/.colab-broker/gcp-token"

__all__ = [
    "CONNECT_TIMEOUT_S",
    "GCP_COMPUTE_SCOPE",
    "GCP_TOKEN_VM_PATH",
    "READ_TIMEOUT_S",
    "build_jwt_assertion",
    "mint_token",
    "token_fingerprint",
]


def build_jwt_assertion(
    cfg: GcpSaConfig,
    now_s: int | None = None,
    scrubber: SecretScrubber | None = None,
) -> str:
    now = int(time.time()) if now_s is None else now_s
    # Backdate iat by 60s for clock skew while keeping exp - iat == 3600.
    claims: dict[str, Any] = {
        "iss": cfg.client_email,
        "scope": GCP_COMPUTE_SCOPE,
        "aud": cfg.token_uri,
        "iat": now - 60,
        "exp": now + 3540,
    }
    return sign_rs256_jwt(
        claims,
        cfg.private_key or cfg.private_key_pem,
        scrubber,
        key_label="gcp",
    )


def _check_token_error(
    status: int, raw: bytes, scrubber: SecretScrubber
) -> None:
    if status < 400:
        return
    msg = scrubber.scrub_text(raw.decode("utf-8", errors="replace"))[:300]
    if status in (400, 401):
        raise BrokerError(
            "auth_error",
            f"GCP token rejected (HTTP {status}; check gcp_sa.json "
            f"key and host clock skew): {msg}",
            status,
        )
    if status == 403:
        raise BrokerError(
            "policy_rejected",
            "GCP token forbidden (HTTP 403; check service account IAM "
            f"roles and API enablement): {msg}",
            status,
        )
    if status == 429:
        raise BrokerError(
            "quota_exceeded",
            f"GCP token rate limited (HTTP 429): {msg}",
            429,
        )
    if status == 504:
        raise BrokerError(
            "upstream_timeout",
            f"GCP token endpoint timed out (HTTP 504): {msg}",
            504,
        )
    raise BrokerError(
        "upstream_error",
        f"GCP token endpoint HTTP {status}: {msg}",
        status,
    )


def _parse_token_response(
    raw: bytes, cfg: GcpSaConfig, scrubber: SecretScrubber
) -> dict[str, Any]:
    data = parse_json_object(raw, "GCP token")
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        raise BrokerError("upstream_error", "GCP response missing access_token")
    scrubber.register_secret(token)
    raw_exp = data.get("expires_in", 3600)
    if (
        isinstance(raw_exp, bool)
        or not isinstance(raw_exp, (int, float))
        or not math.isfinite(raw_exp)
    ):
        raise BrokerError(
            "upstream_error", "GCP response has invalid expires_in"
        )
    expires_in = int(raw_exp)
    if not (1 <= expires_in <= 86400):
        raise BrokerError(
            "upstream_error", "GCP response has invalid expires_in"
        )
    expires_at = (
        dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=expires_in)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "token": token,
        "project_id": cfg.project_id,
        "scope": GCP_COMPUTE_SCOPE,
        "token_fingerprint": token_fingerprint(token),
        "expires_at": expires_at,
        "env": {
            "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": GCP_TOKEN_VM_PATH,
            "CLOUDSDK_CORE_PROJECT": cfg.project_id,
        },
    }


def mint_token(
    cfg: GcpSaConfig,
    scrubber: SecretScrubber,
    token_uri_override: str | None = None,
) -> dict[str, Any]:
    """Mint a fresh 1-hour Compute Engine OAuth2 access token."""
    assertion = build_jwt_assertion(cfg, scrubber=scrubber)
    target_url = token_uri_override or cfg.token_uri
    body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")
    status, raw = http_request(
        "POST",
        target_url,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        scrubber=scrubber,
        body=body,
        error_prefix="GCP token",
        scheme_error_class="auth_error",
    )
    _check_token_error(status, raw, scrubber)
    return _parse_token_response(raw, cfg, scrubber)
