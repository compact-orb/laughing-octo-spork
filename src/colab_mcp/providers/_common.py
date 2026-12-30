"""Shared RS256 JWT signing, fingerprinting, and scrubbed HTTP helpers."""

from __future__ import annotations

import atexit
import base64
import collections
import functools
import hashlib
import http.client
import json
import socket
import threading
import time
import urllib.parse
from typing import Any, Callable, Mapping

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
MAX_IDLE_PER_HOST = 4
MAX_IDLE_HOSTS = 16
IDLE_CONNECTION_TTL_S = 60.0

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_STALE_SOCKET_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
)
_HostKey = tuple[str, str, int]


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


def _close_quietly(conn: http.client.HTTPConnection) -> None:
    try:
        conn.close()
    except OSError:
        pass


def _parse_pool_target(url: str) -> tuple[_HostKey | None, str]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if scheme in ("http", "https") and host:
        port = parsed.port or (443 if scheme == "https" else 80)
        return (scheme, host, port), path
    return None, path


class _HostConnectionPool:
    """Thread-safe per-host idle HTTP/1.1 connection pool."""

    def __init__(
        self,
        *,
        max_per_host: int = MAX_IDLE_PER_HOST,
        max_hosts: int = MAX_IDLE_HOSTS,
        idle_ttl_s: float = IDLE_CONNECTION_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_per_host = max_per_host
        self._max_hosts = max_hosts
        self._idle_ttl_s = idle_ttl_s
        self._clock = clock
        self._lock = threading.Lock()
        self._hosts: collections.OrderedDict[
            _HostKey,
            collections.deque[tuple[http.client.HTTPConnection, float]],
        ] = collections.OrderedDict()

    def acquire(self, key: _HostKey) -> http.client.HTTPConnection | None:
        """Pop the newest non-expired idle socket for key (LIFO)."""
        now = self._clock()
        expired: list[http.client.HTTPConnection] = []
        conn: http.client.HTTPConnection | None = None
        with self._lock:
            dq = self._hosts.get(key)
            if dq is not None:
                while dq:
                    cand, idle_since = dq.pop()
                    if now - idle_since >= self._idle_ttl_s:
                        expired.append(cand)
                        continue
                    conn = cand
                    break
                if not dq:
                    del self._hosts[key]
                else:
                    self._hosts.move_to_end(key)
        for old in expired:
            _close_quietly(old)
        return conn

    def release(
        self,
        key: _HostKey,
        conn: http.client.HTTPConnection,
        reusable: bool,
    ) -> None:
        """Return a reusable socket to the pool or close it immediately."""
        if not reusable:
            _close_quietly(conn)
            return
        now = self._clock()
        to_close: list[http.client.HTTPConnection] = []
        with self._lock:
            dq = self._hosts.get(key)
            if dq is None:
                dq = collections.deque()
                self._hosts[key] = dq
            while dq and now - dq[0][1] >= self._idle_ttl_s:
                to_close.append(dq.popleft()[0])
            while len(dq) >= self._max_per_host:
                to_close.append(dq.popleft()[0])
            dq.append((conn, now))
            self._hosts.move_to_end(key)
            while len(self._hosts) > self._max_hosts:
                _, evicted = self._hosts.popitem(last=False)
                to_close.extend(c for c, _ in evicted)
        for old in to_close:
            _close_quietly(old)

    def close(self) -> None:
        """Close and discard all idle pooled connections."""
        with self._lock:
            conns = [
                conn
                for dq in self._hosts.values()
                for conn, _ in dq
            ]
            self._hosts.clear()
        for conn in conns:
            _close_quietly(conn)


_PROVIDER_POOL = _HostConnectionPool()


def close_provider_pool() -> None:
    """Close all idle sockets in the shared provider connection pool."""
    _PROVIDER_POOL.close()


atexit.register(close_provider_pool)


def _is_reusable_provider_resp(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
) -> bool:
    raw_conn_hdr = resp.getheader("Connection")
    conn_hdr = raw_conn_hdr.lower() if isinstance(raw_conn_hdr, str) else ""
    return (
        not bool(resp.will_close)
        and "close" not in conn_hdr
        and conn.sock is not None
    )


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
    pool_key, path = _parse_pool_target(url)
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
                pool_key is not None
                and _is_reusable_provider_resp(conn, resp)
            )
            return resp.status, data
        except (*_STALE_SOCKET_ERRORS, OSError) as exc:
            # Retry a stale pooled socket once only before the request is
            # written or for idempotent methods (avoiding double submits),
            # and never on timeouts (avoiding timeout amplification).
            can_retry = (
                reused
                and attempt == 0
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
            if reusable and pool_key is not None:
                _PROVIDER_POOL.release(pool_key, conn, True)
            else:
                _close_quietly(conn)
    raise BrokerError("upstream_error", f"{error_prefix} request failed")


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
    "IDLE_CONNECTION_TTL_S",
    "MAX_IDLE_HOSTS",
    "MAX_IDLE_PER_HOST",
    "MAX_PROVIDER_RESPONSE_BYTES",
    "READ_TIMEOUT_S",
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
