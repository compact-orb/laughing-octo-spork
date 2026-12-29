"""Shared RS256 JWT signing, fingerprinting, and scrubbed HTTP helpers."""

from __future__ import annotations

import base64
import functools
import hashlib
import http.client
import json
import socket
from typing import Any, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ..config import BrokerError
from ..http_transport import (
    classify_http_status,
    connect_with_read_timeout,
    map_http_error,
    open_connection,
    read_bounded,
    scrub_error_body,
    scrub_transport_error,
)
from ..scrub import SecretScrubber

CONNECT_TIMEOUT_S = 15
READ_TIMEOUT_S = 30
MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024


def b64url(raw: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 ASCII."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class _NonRsaKeyError(TypeError):
    """Internal sentinel for non-RSA PEM private keys."""


@functools.lru_cache(maxsize=16)
def _load_rsa_private_key_cached(private_key_pem: str) -> rsa.RSAPrivateKey:
    key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise _NonRsaKeyError("private key must be RSA")
    return key


def load_rsa_private_key(
    private_key_pem: str,
    *,
    key_label: str = "provider",
) -> rsa.RSAPrivateKey:
    """Parse and cache an unencrypted RSA private key from PEM text."""
    try:
        return _load_rsa_private_key_cached(private_key_pem)
    except _NonRsaKeyError as exc:
        raise BrokerError(
            "auth_error", f"{key_label} private key must be RSA"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise BrokerError(
            "auth_error", f"{key_label} invalid private key PEM: {exc}"
        ) from exc


def sign_rs256_jwt(
    claims: dict[str, Any],
    private_key: rsa.RSAPrivateKey | str,
    scrubber: SecretScrubber | None = None,
    *,
    key_label: str = "provider",
) -> str:
    """Build and sign an RS256 JWT and register it with scrubber if given."""
    header = b64url(
        json.dumps(
            {"alg": "RS256", "typ": "JWT"}, separators=(",", ":")
        ).encode("utf-8")
    )
    payload = b64url(
        json.dumps(claims, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    key = (
        private_key
        if isinstance(private_key, rsa.RSAPrivateKey)
        else load_rsa_private_key(private_key, key_label=key_label)
    )
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{payload}.{b64url(sig)}"
    if scrubber is not None:
        scrubber.register_secret(token)
    return token


def token_fingerprint(token: str) -> str:
    """Return a non-secret sha256:<12-hex> fingerprint for a token."""
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    return f"sha256:{digest}"


def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    scrubber: SecretScrubber,
    body: bytes | None = None,
    error_prefix: str = "upstream",
    scheme_error_class: str = "upstream_error",
    connect_timeout_s: float = CONNECT_TIMEOUT_S,
    read_timeout_s: float = READ_TIMEOUT_S,
    max_response_bytes: int = MAX_PROVIDER_RESPONSE_BYTES,
) -> tuple[int, bytes]:
    """Send an HTTP/HTTPS request with split timeouts and scrubbed errors."""
    conn, path = open_connection(
        url, connect_timeout_s, scheme_error_class=scheme_error_class
    )
    try:
        connect_with_read_timeout(conn, read_timeout_s)
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, read_bounded(
            resp, max_response_bytes, error_prefix
        )
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(
            exc, scrubber, f"{error_prefix} "
        ) from exc
    finally:
        conn.close()


def parse_json_object(raw: bytes, label: str) -> dict[str, Any]:
    """Decode UTF-8 JSON bytes and require a top-level JSON object."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerError("upstream_error", f"bad {label} JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BrokerError(
            "upstream_error", f"{label} response must be a JSON object"
        )
    return data


def check_http_error(
    status: int,
    raw: bytes,
    scrubber: SecretScrubber,
    *,
    label: str,
    status_prefixes: Mapping[int, str],
    status_overrides: Mapping[int, str] | None = None,
) -> None:
    """Raise a scrubbed BrokerError when a provider HTTP status >= 400."""
    if status < 400:
        return
    msg = scrub_error_body(raw, scrubber)
    prefix = status_prefixes.get(status)
    if prefix is not None:
        detail = f"{prefix}: {msg}"
    elif status == 429:
        detail = f"{label} rate limited (HTTP 429): {msg}"
    elif status == 504:
        detail = f"{label} endpoint timed out (HTTP 504): {msg}"
    else:
        detail = f"{label} endpoint HTTP {status}: {msg}"
    raise map_http_error(status, detail, overrides=status_overrides)


__all__ = [
    "CONNECT_TIMEOUT_S",
    "MAX_PROVIDER_RESPONSE_BYTES",
    "READ_TIMEOUT_S",
    "b64url",
    "check_http_error",
    "classify_http_status",
    "http_request",
    "load_rsa_private_key",
    "map_http_error",
    "parse_json_object",
    "scrub_error_body",
    "sign_rs256_jwt",
    "token_fingerprint",
]
