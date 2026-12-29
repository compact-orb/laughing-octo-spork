"""Shared RS256 JWT signing, fingerprinting, and scrubbed HTTP helpers."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import ssl
import urllib.parse
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ..config import BrokerError
from ..scrub import SecretScrubber

CONNECT_TIMEOUT_S = 15
READ_TIMEOUT_S = 30


def b64url(raw: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 ASCII."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_rs256_jwt(
    claims: dict[str, Any],
    private_key_pem: str,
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
    key = load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise BrokerError("auth_error", f"{key_label} private key must be RSA")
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
) -> tuple[int, bytes]:
    """Send an HTTP/HTTPS request with split timeouts and scrubbed errors."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port or 443, timeout=connect_timeout_s, context=ctx
        )
    elif parsed.scheme == "http":
        conn = http.client.HTTPConnection(
            host, port or 80, timeout=connect_timeout_s
        )
    else:
        raise BrokerError(
            scheme_error_class, f"unsupported scheme: {parsed.scheme}"
        )

    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(read_timeout_s)
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (socket.timeout, TimeoutError) as exc:
        msg = scrubber.scrub_text(str(exc))
        raise BrokerError(
            "upstream_timeout", f"{error_prefix} timeout: {msg}"
        ) from exc
    except (OSError, http.client.HTTPException) as exc:
        msg = scrubber.scrub_text(str(exc))
        raise BrokerError(
            "upstream_error", f"{error_prefix} error: {msg}"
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
