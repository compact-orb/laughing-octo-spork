"""Shared stdlib HTTP/HTTPS connection, chunked decoding, and error helpers."""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.parse

from .config import BrokerError
from .scrub import SecretScrubber

MAX_CHUNK_LINE_BYTES = 8192
MAX_TRAILER_BYTES = 16384


def map_http_error(status: int, message: str) -> BrokerError:
    """Map upstream HTTP status codes to structured BrokerError classes."""
    if status == 401:
        return BrokerError("token_expired", message, status)
    if status == 403:
        return BrokerError("policy_rejected", message, status)
    if status == 404:
        return BrokerError("runtime_not_found", message, status)
    if status == 429:
        return BrokerError("quota_exceeded", message, status)
    if status == 504:
        return BrokerError("upstream_timeout", message, status)
    return BrokerError("upstream_error", message, status)


def open_host_connection(
    scheme: str,
    host: str,
    port: int | None,
    timeout: float,
    *,
    scheme_error_class: str = "upstream_error",
    scheme_label: str = "scheme",
) -> http.client.HTTPConnection:
    """Create an HTTPConnection or HTTPSConnection with default TLS context."""
    if scheme == "https":
        ctx = ssl.create_default_context()
        return http.client.HTTPSConnection(
            host, port or 443, timeout=timeout, context=ctx
        )
    if scheme == "http":
        return http.client.HTTPConnection(host, port or 80, timeout=timeout)
    raise BrokerError(
        scheme_error_class, f"unsupported {scheme_label}: {scheme}"
    )


def open_connection(
    url: str,
    timeout: float,
    *,
    scheme_error_class: str = "upstream_error",
    scheme_label: str = "scheme",
) -> tuple[http.client.HTTPConnection, str]:
    """Parse URL and open an HTTP/HTTPS connection, returning (conn, path)."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = open_host_connection(
        parsed.scheme,
        host,
        parsed.port,
        timeout,
        scheme_error_class=scheme_error_class,
        scheme_label=scheme_label,
    )
    return conn, path


def connect_with_read_timeout(
    conn: http.client.HTTPConnection, read_timeout: float
) -> None:
    """Connect using the connection timeout, then apply a read timeout."""
    conn.connect()
    if conn.sock is not None:
        conn.sock.settimeout(read_timeout)


def scrub_transport_error(
    exc: Exception,
    scrubber: SecretScrubber,
    prefix: str = "",
) -> BrokerError:
    """Convert timeout or transport exceptions into scrubbed BrokerError."""
    msg = scrubber.scrub_text(str(exc))
    if isinstance(exc, (socket.timeout, TimeoutError)):
        detail = f"{prefix}timeout: {msg}" if prefix else msg
        return BrokerError("upstream_timeout", detail)
    detail = f"{prefix}error: {msg}" if prefix else msg
    return BrokerError("upstream_error", detail)


class ChunkedDecoder:
    """Incremental stdlib HTTP/1.1 Transfer-Encoding: chunked decoder."""

    def __init__(self, max_bytes: int | None = None) -> None:
        self._buf = bytearray()
        self._state = "size"
        self._remaining = 0
        self._trailer_bytes = 0
        self._total_decoded = 0
        self._max_bytes = max_bytes
        self.finished = False

    def feed(self, data: bytes) -> bytes:
        """Feed raw wire bytes and return any newly decoded payload bytes."""
        if self.finished:
            return b""
        if data:
            self._buf.extend(data)
        out = bytearray()
        while not self.finished:
            if self._state == "size":
                if not self._parse_size_line():
                    break
            elif self._state == "data":
                if not self._consume_data(out):
                    break
            elif self._state == "data_crlf":
                if not self._consume_crlf():
                    break
            elif self._state == "trailers":
                if not self._consume_trailers():
                    break
        return bytes(out)

    def finish(self) -> None:
        """Verify stream ended cleanly at the terminating 0-size chunk."""
        if not self.finished:
            raise http.client.IncompleteRead(b"")

    def _parse_size_line(self) -> bool:
        nl = self._buf.find(b"\r\n")
        if nl == -1:
            if len(self._buf) > MAX_CHUNK_LINE_BYTES:
                raise http.client.HTTPException("chunk size line too long")
            return False
        if nl > MAX_CHUNK_LINE_BYTES:
            raise http.client.HTTPException("chunk size line too long")
        raw_line = bytes(self._buf[:nl])
        del self._buf[: nl + 2]
        size_part = raw_line.split(b";", 1)[0].strip()
        if not size_part:
            raise http.client.HTTPException("empty chunk size")
        try:
            size = int(size_part, 16)
        except ValueError as exc:
            raise http.client.HTTPException("invalid chunk size") from exc
        if size < 0:
            raise http.client.HTTPException("negative chunk size")
        if size == 0:
            self._state = "trailers"
        else:
            self._remaining = size
            self._state = "data"
        return True

    def _consume_data(self, out: bytearray) -> bool:
        if not self._buf:
            return False
        take = min(len(self._buf), self._remaining)
        self._total_decoded += take
        if self._max_bytes is not None and (
            self._total_decoded > self._max_bytes
        ):
            raise ValueError("chunked body exceeds maximum size")
        out.extend(self._buf[:take])
        del self._buf[:take]
        self._remaining -= take
        if self._remaining == 0:
            self._state = "data_crlf"
        return True

    def _consume_crlf(self) -> bool:
        if len(self._buf) < 2:
            return False
        if self._buf[:2] != b"\r\n":
            raise http.client.HTTPException("missing CRLF after chunk data")
        del self._buf[:2]
        self._state = "size"
        return True

    def _consume_trailers(self) -> bool:
        while True:
            if self._buf.startswith(b"\r\n"):
                del self._buf[:2]
                self.finished = True
                return True
            nl = self._buf.find(b"\r\n")
            if nl == -1:
                if self._trailer_bytes + len(self._buf) > MAX_TRAILER_BYTES:
                    raise http.client.HTTPException("chunk trailers too large")
                return False
            self._trailer_bytes += nl + 2
            if self._trailer_bytes > MAX_TRAILER_BYTES:
                raise http.client.HTTPException("chunk trailers too large")
            del self._buf[: nl + 2]
