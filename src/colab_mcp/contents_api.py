"""Thin REST adapter for the Colab Jupyter Contents API."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.parse

from .config import BrokerError
from .scrub import SecretScrubber

# Jupyter Contents API root is '/' while Colab runtime cwd is '/content', so
# broker writes target content/.colab-broker/...; PUT creates files with mode
# 0o644 and cannot set POSIX permissions, keeping SUPPORTS_POSIX_MODE False.
SUPPORTS_POSIX_MODE = False
CONTENT_PREFIX = "content/.colab-broker"
CONNECT_TIMEOUT_S = 30
READ_TIMEOUT_S = 60


def _put_json(
    base_url: str,
    proxy_token: str,
    rel_path: str,
    payload: dict[str, str],
    scrubber: SecretScrubber,
) -> int:
    scrubber.register_secret(proxy_token)
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or ""
    port = parsed.port
    prefix = parsed.path.rstrip("/")
    encoded_path = "/".join(
        urllib.parse.quote(seg, safe="-_.~")
        for seg in rel_path.lstrip("/").split("/")
    )
    target = f"{prefix}/api/contents/{encoded_path}"
    body = json.dumps(payload).encode("utf-8")

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port or 443, timeout=CONNECT_TIMEOUT_S, context=ctx
        )
    elif parsed.scheme == "http":
        conn = http.client.HTTPConnection(
            host, port or 80, timeout=CONNECT_TIMEOUT_S
        )
    else:
        raise BrokerError(
            "upstream_error", f"unsupported runtime scheme: {parsed.scheme}"
        )
    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(READ_TIMEOUT_S)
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
        resp.read(1024)
        return resp.status
    except (socket.timeout, TimeoutError) as exc:
        raise BrokerError("upstream_timeout", f"Contents API timeout: {exc}")
    except (OSError, http.client.HTTPException) as exc:
        msg = scrubber.scrub_text(str(exc))
        raise BrokerError("upstream_error", f"Contents API error: {msg}")
    finally:
        conn.close()


def _check_status(status: int, ok_statuses: tuple[int, ...], op: str) -> None:
    if status in ok_statuses:
        return
    if status == 401:
        raise BrokerError("token_expired", f"Contents {op} HTTP 401", 401)
    if status == 403:
        raise BrokerError("policy_rejected", f"Contents {op} HTTP 403", 403)
    if status == 404:
        raise BrokerError("runtime_not_found", f"Contents {op} HTTP 404", 404)
    raise BrokerError("upstream_error", f"Contents {op} HTTP {status}", status)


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
