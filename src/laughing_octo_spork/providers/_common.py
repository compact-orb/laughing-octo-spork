"""Shared RS256 JWT signing, fingerprinting, and scrubbed HTTP helpers."""

from __future__ import annotations

import atexit
import base64
import functools
import hashlib
import http.client
import json
import socket
from typing import Any, Mapping

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ..config import BrokerError
from ..http_transport import (
    IDLE_CONNECTION_TTL_S,
    MAX_IDLE_HOSTS,
    MAX_IDLE_PER_HOST,
    STALE_SOCKET_ERRORS,
    HttpConnectionPool,
    classify_http_status,
    close_quietly,
    connect_with_read_timeout,
    is_reusable_response,
    map_http_error,
    open_connection,
    parse_pool_target,
    read_bounded,
    scrub_error_body,
    scrub_transport_error,
)
from ..scrub import SecretScrubber

CONNECT_TIMEOUT_S = 15
READ_TIMEOUT_S = 30
MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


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
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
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


_PROVIDER_POOL = HttpConnectionPool()


def abort_provider_connections() -> None:
    """Abort all active provider HTTP connections to unblock shutdown."""
    _PROVIDER_POOL.abort_active()


def close_provider_pool() -> None:
    """Close idle and abort active sockets in the provider connection pool."""
    _PROVIDER_POOL.close()


atexit.register(close_provider_pool)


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
    """Send an HTTP/HTTPS request with pooling, timeouts, and scrubbing."""
    pool_key, path = parse_pool_target(url)
    abort_gen = _PROVIDER_POOL.abort_generation
    for attempt in range(2):
        conn = (
            _PROVIDER_POOL.acquire(pool_key)
            if (pool_key is not None and attempt == 0)
            else None
        )
        reused = conn is not None
        if conn is None:
            conn, path = open_connection(
                url, connect_timeout_s, scheme_error_class=scheme_error_class
            )
            _PROVIDER_POOL.register_active(conn)
        reusable = False
        wrote_request = False
        resp: http.client.HTTPResponse | None = None
        try:
            if reused:
                if conn.sock is not None:
                    conn.sock.settimeout(read_timeout_s)
            else:
                connect_with_read_timeout(conn, read_timeout_s)
            conn.request(method, path, body=body, headers=headers)
            wrote_request = True
            resp = conn.getresponse()
            data = read_bounded(resp, max_response_bytes, error_prefix)
            reusable = (
                pool_key is not None and is_reusable_response(conn, resp)
            )
            return resp.status, data
        except (*STALE_SOCKET_ERRORS, OSError) as exc:
            # Retry a stale pooled socket once only before the request is
            # written or for idempotent methods (avoiding double submits),
            # never on timeouts, and never after shutdown abort.
            can_retry = (
                reused
                and attempt == 0
                and not _PROVIDER_POOL.was_aborted(abort_gen)
                and not isinstance(exc, (socket.timeout, TimeoutError))
                and (
                    not wrote_request
                    or method.upper() in _IDEMPOTENT_METHODS
                )
            )
            if can_retry:
                continue
            raise scrub_transport_error(
                exc, scrubber, f"{error_prefix} "
            ) from exc
        except http.client.HTTPException as exc:
            raise scrub_transport_error(
                exc, scrubber, f"{error_prefix} "
            ) from exc
        finally:
            if resp is not None:
                try:
                    resp.close()
                except OSError:
                    pass
            can_pool = reusable and not _PROVIDER_POOL.was_aborted(abort_gen)
            if pool_key is not None:
                _PROVIDER_POOL.release(pool_key, conn, can_pool)
            else:
                _PROVIDER_POOL.discard_active(conn)
                close_quietly(conn)
    raise BrokerError("upstream_error", f"{error_prefix} request failed")


def parse_json_object(raw: bytes, label: str) -> dict[str, Any]:
    """Decode UTF-8 JSON bytes and require a top-level JSON object."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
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
    msg = scrub_error_body(raw, scrubber).strip()
    prefix = status_prefixes.get(status)
    if prefix is not None:
        base = prefix
    elif status == 429:
        base = f"{label} rate limited (HTTP 429)"
    elif status == 504:
        base = f"{label} endpoint timed out (HTTP 504)"
    else:
        base = f"{label} endpoint HTTP {status}"
    detail = f"{base}: {msg}" if msg else base
    raise map_http_error(status, detail, overrides=status_overrides)


__all__ = [
    "CONNECT_TIMEOUT_S",
    "IDLE_CONNECTION_TTL_S",
    "MAX_IDLE_HOSTS",
    "MAX_IDLE_PER_HOST",
    "MAX_PROVIDER_RESPONSE_BYTES",
    "READ_TIMEOUT_S",
    "abort_provider_connections",
    "b64url",
    "check_http_error",
    "classify_http_status",
    "close_provider_pool",
    "http_request",
    "load_rsa_private_key",
    "map_http_error",
    "parse_json_object",
    "scrub_error_body",
    "sign_rs256_jwt",
    "token_fingerprint",
]
