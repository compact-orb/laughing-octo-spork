"""Thin REST adapter for the Colab Jupyter Contents API."""

from __future__ import annotations

import atexit
import http.client
import json
import socket
import urllib.parse

from .config import BrokerError
from .http_transport import (
    STALE_SOCKET_ERRORS,
    HostKey,
    HttpConnectionPool,
    close_quietly,
    connect_with_read_timeout,
    is_reusable_response,
    map_http_error,
    open_host_connection,
    parse_http_url,
    scrub_transport_error,
)
from .scrub import SecretScrubber

# Jupyter Contents API root is '/' while Colab runtime cwd is '/content', so
# broker writes target content/.laughing-octo-spork/...; PUT creates mode
# 0o644 and cannot set POSIX permissions, keeping SUPPORTS_POSIX_MODE False.
SUPPORTS_POSIX_MODE = False
CONTENT_PREFIX = "content/.laughing-octo-spork"
CONNECT_TIMEOUT_S = 30
READ_TIMEOUT_S = 60
MAX_RESPONSE_DRAIN_BYTES = 65536

_CONTENTS_POOL = HttpConnectionPool()


def abort_contents_connections() -> None:
    """Abort all active Contents API sockets to unblock shutdown."""
    _CONTENTS_POOL.abort_active()


def close_contents_pool() -> None:
    """Close idle and abort active sockets in the Contents API pool."""
    _CONTENTS_POOL.close()


atexit.register(close_contents_pool)


def _encode_target(prefix: str, rel_path: str) -> str:
    cleaned = rel_path.lstrip("/")
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise BrokerError(
            "policy_rejected",
            "Contents API path must be non-empty without control characters",
        )
    parts = cleaned.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise BrokerError(
            "policy_rejected",
            "Contents API path must not contain empty or '.'/'..' segments",
        )
    encoded_path = "/".join(
        urllib.parse.quote(seg, safe="-_.~") for seg in parts
    )
    return f"{prefix}/api/contents/{encoded_path}"


def _release_conn(
    pool_key: HostKey,
    conn: http.client.HTTPConnection,
    reusable: bool,
) -> None:
    _CONTENTS_POOL.release(pool_key, conn, reusable)


def _open_connected(
    scheme: str,
    host: str,
    port: int,
) -> http.client.HTTPConnection:
    conn = open_host_connection(
        scheme,
        host,
        port,
        CONNECT_TIMEOUT_S,
        scheme_label="runtime scheme",
    )
    _CONTENTS_POOL.register_active(conn)
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
    except Exception:
        _CONTENTS_POOL.discard_active(conn)
        close_quietly(conn)
        raise
    return conn


def _acquire_conn(
    scheme: str,
    host: str,
    port: int,
    pool_key: HostKey,
) -> tuple[http.client.HTTPConnection, bool]:
    conn = _CONTENTS_POOL.acquire(pool_key)
    if conn is not None:
        if conn.sock is not None:
            conn.sock.settimeout(READ_TIMEOUT_S)
        return conn, True
    return _open_connected(scheme, host, port), False


def _send_put(
    conn: http.client.HTTPConnection,
    target: str,
    proxy_token: str,
    payload: dict[str, str],
) -> tuple[int, bool]:
    body = json.dumps(payload).encode("utf-8")
    conn.request(
        "PUT",
        target,
        body=body,
        headers={
            "Content-Type": "application/json",
            "X-Colab-Runtime-Proxy-Token": proxy_token,
        },
    )
    resp = conn.getresponse()
    try:
        # Drain up to 64 KiB + 1 byte; bodies over the cap close the socket
        # rather than buffering unbounded bytes to keep keep-alive clean.
        drained = resp.read(MAX_RESPONSE_DRAIN_BYTES + 1)
        reusable = (
            len(drained) <= MAX_RESPONSE_DRAIN_BYTES
            and is_reusable_response(conn, resp)
        )
        return resp.status, reusable
    finally:
        try:
            resp.close()
        except OSError:
            pass


def _reconnect_and_put(
    scheme: str,
    host: str,
    port: int,
    pool_key: HostKey,
    target: str,
    proxy_token: str,
    payload: dict[str, str],
) -> tuple[http.client.HTTPConnection, int, bool]:
    new_conn = _open_connected(scheme, host, port)
    try:
        status, next_reusable = _send_put(
            new_conn, target, proxy_token, payload
        )
    except Exception:
        _release_conn(pool_key, new_conn, False)
        raise
    return new_conn, status, next_reusable


def _put_on_conn(
    conn: http.client.HTTPConnection,
    reusable: bool,
    scheme: str,
    host: str,
    port: int,
    pool_key: HostKey,
    target: str,
    proxy_token: str,
    payload: dict[str, str],
    abort_gen: int,
) -> tuple[http.client.HTTPConnection, int, bool]:
    if not reusable:
        _release_conn(pool_key, conn, False)
        if _CONTENTS_POOL.was_aborted(abort_gen):
            raise ConnectionAbortedError("connection aborted")
        return _reconnect_and_put(
            scheme, host, port, pool_key, target, proxy_token, payload
        )
    try:
        status, next_reusable = _send_put(conn, target, proxy_token, payload)
        return conn, status, next_reusable
    except STALE_SOCKET_ERRORS:
        _release_conn(pool_key, conn, False)
        # Contents PUT is idempotent, so retry once on a stale socket unless
        # shutdown aborted the pool since this call started.
        if _CONTENTS_POOL.was_aborted(abort_gen):
            raise
        return _reconnect_and_put(
            scheme, host, port, pool_key, target, proxy_token, payload
        )
    except Exception:
        _release_conn(pool_key, conn, False)
        raise


def _put_json(
    base_url: str,
    proxy_token: str,
    rel_path: str,
    payload: dict[str, str],
    scrubber: SecretScrubber,
) -> int:
    scrubber.register_secret(proxy_token)
    scheme, host, port, path = parse_http_url(
        base_url, scheme_label="runtime scheme"
    )
    target = _encode_target(path.split("?", 1)[0].rstrip("/"), rel_path)
    pool_key: HostKey = (scheme, host, port)
    abort_gen = _CONTENTS_POOL.abort_generation

    conn: http.client.HTTPConnection | None = None
    reusable = False
    try:
        conn, reused = _acquire_conn(scheme, host, port, pool_key)
        try:
            status, reusable = _send_put(conn, target, proxy_token, payload)
        except STALE_SOCKET_ERRORS:
            # Contents PUT is idempotent; retry once on reused sockets only
            # when no shutdown abort occurred.
            if not reused or _CONTENTS_POOL.was_aborted(abort_gen):
                raise
            old_conn = conn
            conn = None
            _release_conn(pool_key, old_conn, False)
            conn, status, reusable = _reconnect_and_put(
                scheme, host, port, pool_key, target, proxy_token, payload
            )
        return status
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(
            exc, scrubber, "Contents API "
        ) from exc
    finally:
        if conn is not None:
            can_pool = reusable and not _CONTENTS_POOL.was_aborted(abort_gen)
            _release_conn(pool_key, conn, can_pool)


def _check_status(status: int, ok_statuses: tuple[int, ...], op: str) -> None:
    if status in ok_statuses:
        return
    if status == 401:
        msg = (
            f"Contents {op} HTTP 401: runtime proxy token expired; "
            "retry to refresh connectionInfo"
        )
    elif status == 403:
        msg = (
            f"Contents {op} HTTP 403: runtime rejected write; "
            "verify runtime permissions"
        )
    elif status == 404:
        msg = (
            f"Contents {op} HTTP 404: runtime or parent path not found; "
            "verify runtime is active"
        )
    else:
        msg = (
            f"Contents {op} HTTP {status}: "
            "unexpected Jupyter Contents API response"
        )
    raise map_http_error(status, msg)


def ensure_dir(
    base_url: str,
    proxy_token: str,
    rel_path: str,
    scrubber: SecretScrubber,
) -> None:
    """Create a directory via Contents API PUT, tolerating 409 existing."""
    status = _put_json(
        base_url, proxy_token, rel_path, {"type": "directory"}, scrubber
    )
    _check_status(status, (200, 201, 409), "mkdir")


def put_file(
    base_url: str,
    proxy_token: str,
    rel_path: str,
    content: str,
    scrubber: SecretScrubber,
) -> bool:
    """Write a plain-text file via Contents API PUT.

    Returns mode_verified (False while SUPPORTS_POSIX_MODE is False).
    """
    scrubber.register_secret(content)
    status = _put_json(
        base_url,
        proxy_token,
        rel_path,
        {"type": "file", "format": "text", "content": content},
        scrubber,
    )
    _check_status(status, (200, 201), "put")
    return SUPPORTS_POSIX_MODE


def ensure_dir_and_put_file(
    base_url: str,
    proxy_token: str,
    dir_path: str,
    rel_path: str,
    content: str,
    scrubber: SecretScrubber,
) -> bool:
    """Optimistically PUT file, falling back to mkdir+PUT on HTTP 404 or 500.

    Reuses pooled keep-alive connections when possible and returns
    mode_verified (False while SUPPORTS_POSIX_MODE is False).
    """
    scrubber.register_secret(proxy_token)
    scrubber.register_secret(content)
    scheme, host, port, path = parse_http_url(
        base_url, scheme_label="runtime scheme"
    )
    prefix = path.split("?", 1)[0].rstrip("/")
    file_target = _encode_target(prefix, rel_path)
    dir_target = _encode_target(prefix, dir_path)
    file_payload = {"type": "file", "format": "text", "content": content}
    dir_payload = {"type": "directory"}
    pool_key: HostKey = (scheme, host, port)
    abort_gen = _CONTENTS_POOL.abort_generation

    conn: http.client.HTTPConnection | None = None
    reusable = False
    try:
        conn, reused = _acquire_conn(scheme, host, port, pool_key)
        try:
            status, reusable = _send_put(
                conn, file_target, proxy_token, file_payload
            )
        except STALE_SOCKET_ERRORS:
            # Contents PUT is idempotent; retry once on reused sockets only
            # when no shutdown abort occurred.
            if not reused or _CONTENTS_POOL.was_aborted(abort_gen):
                raise
            old_conn = conn
            conn = None
            _release_conn(pool_key, old_conn, False)
            conn, status, reusable = _reconnect_and_put(
                scheme,
                host,
                port,
                pool_key,
                file_target,
                proxy_token,
                file_payload,
            )
        if status in (200, 201):
            return SUPPORTS_POSIX_MODE
        # Jupyter FileContentsManager returns HTTP 500 on missing parent dir.
        if status not in (404, 500):
            _check_status(status, (200, 201), "put")

        # Hand ownership of conn to _put_on_conn so finally never double-
        # releases the old socket if reconnect or PUT raises.
        prev_conn = conn
        conn = None
        prev_reusable = reusable
        reusable = False
        conn, dir_status, reusable = _put_on_conn(
            prev_conn,
            prev_reusable,
            scheme,
            host,
            port,
            pool_key,
            dir_target,
            proxy_token,
            dir_payload,
            abort_gen,
        )
        _check_status(dir_status, (200, 201, 409), "mkdir")

        prev_conn = conn
        conn = None
        prev_reusable = reusable
        reusable = False
        conn, retry_status, reusable = _put_on_conn(
            prev_conn,
            prev_reusable,
            scheme,
            host,
            port,
            pool_key,
            file_target,
            proxy_token,
            file_payload,
            abort_gen,
        )
        _check_status(retry_status, (200, 201), "put")
        return SUPPORTS_POSIX_MODE
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(
            exc, scrubber, "Contents API "
        ) from exc
    finally:
        if conn is not None:
            can_pool = reusable and not _CONTENTS_POOL.was_aborted(abort_gen)
            _release_conn(pool_key, conn, can_pool)
