"""GCP Sandbox Compute Engine 1-hour OAuth2 token minter."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.client
import json
import socket
import time
import urllib.parse
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ..config import BrokerError, GcpSaConfig
from ..http_transport import (
    connect_with_read_timeout,
    open_connection,
    scrub_transport_error,
)
from ..scrub import SecretScrubber

GCP_COMPUTE_SCOPE = "https://www.googleapis.com/auth/compute"
GCP_TOKEN_VM_PATH = "/content/.colab-broker/gcp-token"
CONNECT_TIMEOUT_S = 15
READ_TIMEOUT_S = 30


def validate_config(cfg: GcpSaConfig) -> None:
    if not cfg.token_uri.startswith("https://"):
        raise ValueError("gcp token_uri must start with https://")
    key = load_pem_private_key(
        cfg.private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("gcp private key must be RSA")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_jwt_assertion(cfg: GcpSaConfig, now_s: int | None = None) -> str:
    iat = int(time.time()) if now_s is None else now_s
    header = _b64u(
        json.dumps(
            {"alg": "RS256", "typ": "JWT"}, separators=(",", ":")
        ).encode("utf-8")
    )
    claims = _b64u(
        json.dumps(
            {
                "iss": cfg.client_email,
                "scope": GCP_COMPUTE_SCOPE,
                "aud": cfg.token_uri,
                "iat": iat,
                "exp": iat + 3600,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{claims}".encode("ascii")
    key = load_pem_private_key(
        cfg.private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise BrokerError("auth_error", "gcp private key must be RSA")
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64u(sig)}"


def token_fingerprint(token: str) -> str:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    return f"sha256:{digest}"


def mint_token(
    cfg: GcpSaConfig,
    scrubber: SecretScrubber,
    token_uri_override: str | None = None,
) -> dict[str, Any]:
    """Mint a fresh 1-hour Compute Engine OAuth2 access token."""
    assertion = build_jwt_assertion(cfg)
    target_url = token_uri_override or cfg.token_uri
    body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")

    conn, path = open_connection(
        target_url, CONNECT_TIMEOUT_S, scheme_error_class="auth_error"
    )
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
        conn.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        resp = conn.getresponse()
        raw = resp.read()
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(exc, scrubber, "GCP token ") from exc
    finally:
        conn.close()

    if resp.status >= 400:
        msg = scrubber.scrub_text(
            raw.decode("utf-8", errors="replace")[:300]
        )
        if resp.status in (400, 401):
            raise BrokerError(
                "auth_error",
                f"GCP token rejected (HTTP {resp.status}; check gcp_sa.json "
                f"key and host clock skew): {msg}",
                resp.status,
            )
        if resp.status == 403:
            raise BrokerError(
                "policy_rejected",
                f"GCP token forbidden (HTTP 403; check service account IAM "
                f"roles and API enablement): {msg}",
                resp.status,
            )
        raise BrokerError(
            "upstream_error",
            f"GCP token endpoint HTTP {resp.status}: {msg}",
            resp.status,
        )

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerError(
            "upstream_error", f"bad GCP token JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise BrokerError(
            "upstream_error", "GCP token response must be a JSON object"
        )
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        raise BrokerError("upstream_error", "GCP response missing access_token")
    scrubber.register_secret(token)
    raw_exp = data.get("expires_in", 3600)
    if isinstance(raw_exp, bool):
        raise BrokerError(
            "upstream_error", "GCP response has invalid expires_in"
        )
    try:
        expires_in = int(raw_exp)
    except (TypeError, ValueError) as exc:
        raise BrokerError(
            "upstream_error", "GCP response has invalid expires_in"
        ) from exc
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
