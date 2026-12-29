"""Thin REST adapter for the Colab Jupyter Contents API."""

from __future__ import annotations

import http.client
import json
import socket
import urllib.parse

from .http_transport import (
    connect_with_read_timeout,
    map_http_error,
    open_host_connection,
    scrub_transport_error,
)
from .scrub import SecretScrubber

# Jupyter Contents API root is '/' while Colab runtime cwd is '/content', so
# broker writes target content/.colab-broker/...; PUT creates files with mode
# 0o644 and cannot set POSIX permissions, keeping SUPPORTS_POSIX_MODE False.
SUPPORTS_POSIX_MODE = False
CONTENT_PREFIX = "content/.colab-broker"
CONNECT_TIMEOUT_S = 30
READ_TIMEOUT_S = 60
MAX_RESPONSE_DRAIN_BYTES = 65536


def _encode_target(prefix: str, rel_path: str) -> str:
    encoded_path = "/".join(
        urllib.parse.quote(seg, safe="-_.~")
        for seg in rel_path.lstrip("/").split("/")
    )
    return f"{prefix}/api/contents/{encoded_path}"


def _open_connected(
    parsed: urllib.parse.ParseResult,
) -> http.client.HTTPConnection:
    conn = open_host_connection(
        parsed.scheme,
        parsed.hostname or "",
        parsed.port,
        CONNECT_TIMEOUT_S,
        scheme_label="runtime scheme",
    )
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
    except Exception:
        conn.close()
        raise
    return conn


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
    drained = resp.read(MAX_RESPONSE_DRAIN_BYTES + 1)
    reusable = (
        not resp.will_close and len(drained) <= MAX_RESPONSE_DRAIN_BYTES
    )
    return resp.status, reusable


def _reconnect_and_put(
    conn: http.client.HTTPConnection,
    parsed: urllib.parse.ParseResult,
    target: str,
    proxy_token: str,
    payload: dict[str, str],
) -> tuple[http.client.HTTPConnection, int, bool]:
    conn.close()
    new_conn = _open_connected(parsed)
    try:
        status, next_reusable = _send_put(
            new_conn, target, proxy_token, payload
        )
    except Exception:
        new_conn.close()
        raise
    return new_conn, status, next_reusable


def _put_on_conn(
    conn: http.client.HTTPConnection,
    reusable: bool,
    parsed: urllib.parse.ParseResult,
    target: str,
    proxy_token: str,
    payload: dict[str, str],
) -> tuple[http.client.HTTPConnection, int, bool]:
    if not reusable:
        return _reconnect_and_put(conn, parsed, target, proxy_token, payload)
    try:
        status, next_reusable = _send_put(conn, target, proxy_token, payload)
        return conn, status, next_reusable
    except (
        http.client.RemoteDisconnected,
        ConnectionResetError,
        BrokenPipeError,
    ):
        return _reconnect_and_put(conn, parsed, target, proxy_token, payload)


def _put_json(
    base_url: str,
    proxy_token: str,
    rel_path: str,
    payload: dict[str, str],
    scrubber: SecretScrubber,
) -> int:
    scrubber.register_secret(proxy_token)
    parsed = urllib.parse.urlparse(base_url)
    target = _encode_target(parsed.path.rstrip("/"), rel_path)

    conn = open_host_connection(
        parsed.scheme,
        parsed.hostname or "",
        parsed.port,
        CONNECT_TIMEOUT_S,
        scheme_label="runtime scheme",
    )
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
        status, _ = _send_put(conn, target, proxy_token, payload)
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
        conn.close()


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
    """Optimistically PUT file, falling back to mkdir+PUT on HTTP 404.

    Reuses a single keep-alive connection when possible and returns
    mode_verified (False while SUPPORTS_POSIX_MODE is False).
    """
    scrubber.register_secret(proxy_token)
    scrubber.register_secret(content)
    parsed = urllib.parse.urlparse(base_url)
    prefix = parsed.path.rstrip("/")
    file_target = _encode_target(prefix, rel_path)
    dir_target = _encode_target(prefix, dir_path)
    file_payload = {"type": "file", "format": "text", "content": content}
    dir_payload = {"type": "directory"}

    conn = open_host_connection(
        parsed.scheme,
        parsed.hostname or "",
        parsed.port,
        CONNECT_TIMEOUT_S,
        scheme_label="runtime scheme",
    )
    try:
        connect_with_read_timeout(conn, READ_TIMEOUT_S)
        status, reusable = _send_put(
            conn, file_target, proxy_token, file_payload
        )
        if status in (200, 201):
            return SUPPORTS_POSIX_MODE
        if status != 404:
            _check_status(status, (200, 201), "put")

        conn, dir_status, reusable = _put_on_conn(
            conn, reusable, parsed, dir_target, proxy_token, dir_payload
        )
        _check_status(dir_status, (200, 201, 409), "mkdir")

        conn, retry_status, _ = _put_on_conn(
            conn, reusable, parsed, file_target, proxy_token, file_payload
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
        conn.close()
