"""Shared stdlib HTTP/HTTPS connection, chunked decoding, and error helpers."""

from __future__ import annotations

import collections
import http.client
import re
import selectors
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Callable, Mapping

from .config import BrokerError
from .scrub import SecretScrubber

MAX_CHUNK_LINE_BYTES = 8192
MAX_TRAILER_BYTES = 16384
MAX_ERROR_BODY_CHARS = 300
MAX_IDLE_PER_HOST = 4
MAX_IDLE_HOSTS = 16
IDLE_CONNECTION_TTL_S = 60.0
_HEX_CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]+")

STALE_SOCKET_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ssl.SSLEOFError,
)
HostKey = tuple[str, str, int]

_DEFAULT_HTTP_ERROR_CLASSES: dict[int, str] = {
    401: "token_expired",
    403: "policy_rejected",
    404: "runtime_not_found",
    429: "quota_exceeded",
    504: "upstream_timeout",
}

_DEFAULT_SSL_CONTEXT: ssl.SSLContext | None = None
_SSL_CONTEXT_LOCK = threading.Lock()


def _default_ssl_context() -> ssl.SSLContext:
    """Return a lazily initialized, immutable process-wide TLS context."""
    global _DEFAULT_SSL_CONTEXT
    ctx = _DEFAULT_SSL_CONTEXT
    if ctx is not None:
        return ctx
    with _SSL_CONTEXT_LOCK:
        if _DEFAULT_SSL_CONTEXT is None:
            _DEFAULT_SSL_CONTEXT = ssl.create_default_context()
        return _DEFAULT_SSL_CONTEXT


def classify_http_status(
    status: int,
    overrides: Mapping[int, str] | None = None,
) -> str:
    """Classify an HTTP status code into a BrokerError error_class."""
    if overrides is not None and status in overrides:
        return overrides[status]
    return _DEFAULT_HTTP_ERROR_CLASSES.get(status, "upstream_error")


def map_http_error(
    status: int,
    message: str,
    *,
    overrides: Mapping[int, str] | None = None,
) -> BrokerError:
    """Map upstream HTTP status codes to structured BrokerError classes."""
    return BrokerError(
        classify_http_status(status, overrides=overrides),
        message,
        status,
    )


def is_safe_header_value(value: str) -> bool:
    """Return True if value contains only printable ASCII (0x20..0x7E)."""
    return all(0x20 <= ord(ch) <= 0x7E for ch in value)


def scrub_error_body(
    raw: bytes | str,
    scrubber: SecretScrubber,
    limit: int = MAX_ERROR_BODY_CHARS,
) -> str:
    """Decode (if bytes), scrub secrets, and truncate an error body."""
    text = (
        raw.decode("utf-8", errors="replace")
        if isinstance(raw, bytes)
        else raw
    )
    return scrubber.scrub_text(text)[:limit]


def open_host_connection(
    scheme: str,
    host: str,
    port: int | None,
    timeout: float,
    *,
    scheme_error_class: str = "upstream_error",
    scheme_label: str = "scheme",
    ssl_context: ssl.SSLContext | None = None,
) -> http.client.HTTPConnection:
    """Create an HTTPConnection or HTTPSConnection with cached TLS context."""
    if scheme == "https":
        ctx = ssl_context if ssl_context is not None else _default_ssl_context()
        return http.client.HTTPSConnection(
            host, port or 443, timeout=timeout, context=ctx
        )
    if scheme == "http":
        return http.client.HTTPConnection(host, port or 80, timeout=timeout)
    raise BrokerError(
        scheme_error_class, f"unsupported {scheme_label}: {scheme}"
    )


def parse_http_url(
    url: str,
    *,
    scheme_error_class: str = "upstream_error",
    scheme_label: str = "scheme",
) -> tuple[str, str, int, str]:
    """Validate an HTTP/HTTPS URL, returning (scheme, host, port, path)."""
    try:
        parsed = urllib.parse.urlparse(url)
        raw_port = parsed.port
    except ValueError as exc:
        raise BrokerError(
            scheme_error_class, f"invalid URL: {exc}"
        ) from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise BrokerError(
            scheme_error_class, f"unsupported {scheme_label}: {parsed.scheme}"
        )
    host = (parsed.hostname or "").lower()
    if not host:
        raise BrokerError(
            scheme_error_class, "invalid URL: missing host"
        )
    port = raw_port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def open_connection(
    url: str,
    timeout: float,
    *,
    scheme_error_class: str = "upstream_error",
    scheme_label: str = "scheme",
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[http.client.HTTPConnection, str]:
    """Parse URL and open an HTTP/HTTPS connection, returning (conn, path)."""
    scheme, host, port, path = parse_http_url(
        url,
        scheme_error_class=scheme_error_class,
        scheme_label=scheme_label,
    )
    conn = open_host_connection(
        scheme,
        host,
        port,
        timeout,
        scheme_error_class=scheme_error_class,
        scheme_label=scheme_label,
        ssl_context=ssl_context,
    )
    return conn, path


def read_bounded(
    resp: http.client.HTTPResponse,
    max_bytes: int,
    label: str = "upstream",
) -> bytes:
    """Read an HTTP response body up to max_bytes, verifying length."""
    length = getattr(resp, "length", None)
    expected_length = (
        length
        if isinstance(length, int) and not isinstance(length, bool)
        else None
    )
    if expected_length is not None and expected_length > max_bytes:
        raise BrokerError(
            "upstream_error",
            f"{label} response exceeds {max_bytes} byte limit",
        )
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise BrokerError(
            "upstream_error",
            f"{label} response exceeds {max_bytes} byte limit",
        )
    if expected_length is not None and len(data) < expected_length:
        raise BrokerError(
            "upstream_error",
            f"{label} response truncated "
            f"(expected {expected_length} bytes, got {len(data)})",
        )
    return data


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


def close_quietly(conn: http.client.HTTPConnection) -> None:
    """Close an HTTPConnection, ignoring any OSError."""
    try:
        conn.close()
    except OSError:
        pass


def abort_http_conn(conn: http.client.HTTPConnection) -> None:
    """Shutdown an active HTTPConnection socket so its worker unblocks.

    Call SHUT_RDWR only (never close) so the owning worker thread remains
    the sole closer of the fd and blocked epoll/select waits wake cleanly.
    """
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def parse_pool_target(url: str) -> tuple[HostKey | None, str]:
    """Parse URL into a normalized (scheme, host, port) pool key and path."""
    try:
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
    except ValueError:
        return None, "/"


def is_reusable_response(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
    resp_hdrs: Mapping[str, str] | None = None,
) -> bool:
    """Return True if an HTTP/1.1 connection can be returned to the pool."""
    if resp_hdrs is not None:
        conn_hdr = resp_hdrs.get("connection", "").lower()
    else:
        raw_conn_hdr = resp.getheader("Connection")
        conn_hdr = (
            raw_conn_hdr.lower() if isinstance(raw_conn_hdr, str) else ""
        )
    return (
        not bool(resp.will_close)
        and "close" not in conn_hdr
        and conn.sock is not None
    )


def _is_http_conn_idle(conn: http.client.HTTPConnection) -> bool:
    """Return False if a real HTTPConnection is mid-request or unread.

    stdlib http.client exposes no public idle/unread-response check, so we
    inspect CPython's private state and response attributes via getattr.
    Missing attributes default to True to preserve compatibility with mock
    connections and alternative Python implementations.
    """
    if not isinstance(conn, http.client.HTTPConnection):
        return True
    state = getattr(conn, "_HTTPConnection__state", None)
    idle_state = getattr(http.client, "_CS_IDLE", None)
    if state is not None and idle_state is not None and state != idle_state:
        return False
    resp = getattr(conn, "_HTTPConnection__response", None)
    if resp is not None and not resp.isclosed():
        return False
    return True


def is_connection_alive(conn: http.client.HTTPConnection) -> bool:
    """Probe whether an idle pooled connection is still open and clean."""
    sock = getattr(conn, "sock", None)
    if sock is None:
        return False
    if not _is_http_conn_idle(conn):
        return False
    # Preserve compatibility with mock sockets in unit tests.
    if not isinstance(sock, socket.socket):
        return True
    try:
        if sock.fileno() < 0:
            return False
    except OSError:
        return False
    # Any buffered TLS bytes or readable OS socket on an idle connection means
    # either a peer FIN or unexpected unread bytes (desynchronized stream).
    pending = getattr(sock, "pending", None)
    if pending is not None:
        try:
            if pending() > 0:
                return False
        except OSError:
            return False
    sel = selectors.DefaultSelector()
    try:
        sel.register(sock, selectors.EVENT_READ)
        return len(sel.select(timeout=0)) == 0
    except (OSError, ValueError):
        return False
    finally:
        sel.close()


class HttpConnectionPool:
    """Thread-safe per-host LIFO HTTP/1.1 pool with active-socket tracking."""

    def __init__(
        self,
        *,
        max_per_host: int = MAX_IDLE_PER_HOST,
        max_hosts: int = MAX_IDLE_HOSTS,
        idle_ttl_s: float = IDLE_CONNECTION_TTL_S,
        clock: Callable[[], float] = time.monotonic,
        reject_after_close: bool = False,
    ) -> None:
        self._max_per_host = max_per_host
        self._max_hosts = max_hosts
        self._idle_ttl_s = idle_ttl_s
        self._clock = clock
        self._reject_after_close = reject_after_close
        self._lock = threading.Lock()
        self._hosts: collections.OrderedDict[
            HostKey,
            collections.deque[tuple[http.client.HTTPConnection, float]],
        ] = collections.OrderedDict()
        self._active_conns: set[http.client.HTTPConnection] = set()
        # _closed permanently rejects checkouts when reject_after_close is set;
        # _abort_gen increments on every abort/close to suppress retries.
        self._closed = False
        self._abort_gen = 0

    def __len__(self) -> int:
        with self._lock:
            return sum(len(dq) for dq in self._hosts.values())

    @property
    def abort_generation(self) -> int:
        """Return the current monotonic abort generation counter."""
        with self._lock:
            return self._abort_gen

    def was_aborted(self, generation: int) -> bool:
        """Return True if abort_active() or close() ran since generation."""
        with self._lock:
            return self._abort_gen != generation or self._closed

    def is_closed(self) -> bool:
        """Return True if a reject-after-close pool has been closed."""
        with self._lock:
            return self._closed

    def register_active(self, conn: http.client.HTTPConnection) -> None:
        """Track a newly opened connection so abort_active() can cancel it."""
        closed = False
        with self._lock:
            if self._closed:
                closed = True
            else:
                self._active_conns.add(conn)
        if closed:
            close_quietly(conn)
            raise BrokerError("server_shutdown", "broker shutting down")

    def discard_active(self, conn: http.client.HTTPConnection) -> None:
        """Remove a connection from active tracking without closing it."""
        with self._lock:
            self._active_conns.discard(conn)

    def acquire(self, key: HostKey) -> http.client.HTTPConnection | None:
        """Pop the newest live, non-expired idle socket for key (LIFO)."""
        now = self._clock()
        discarded: list[http.client.HTTPConnection] = []
        conn: http.client.HTTPConnection | None = None
        with self._lock:
            if self._closed:
                raise BrokerError("server_shutdown", "broker shutting down")
            dq = self._hosts.get(key)
            if dq is not None:
                while dq:
                    cand, idle_since = dq.pop()
                    if (
                        now - idle_since >= self._idle_ttl_s
                        or not is_connection_alive(cand)
                    ):
                        discarded.append(cand)
                        continue
                    self._active_conns.add(cand)
                    conn = cand
                    break
                if not dq:
                    del self._hosts[key]
                else:
                    self._hosts.move_to_end(key)
        # Close discarded sockets outside _lock to avoid stalling callers.
        for old in discarded:
            close_quietly(old)
        return conn

    def release(
        self,
        key: HostKey,
        conn: http.client.HTTPConnection,
        reusable: bool,
    ) -> None:
        """Return a reusable socket to the pool or close it immediately."""
        now = self._clock()
        # Snapshot abort_generation before probing outside _lock, then recheck
        # _abort_gen and conn.sock under _lock so a socket aborted or closed by
        # concurrent abort_active()/close() during the probe cannot re-enter
        # the idle pool.
        pre_gen = self.abort_generation
        can_pool = reusable and is_connection_alive(conn)
        to_close: list[http.client.HTTPConnection] = []
        with self._lock:
            self._active_conns.discard(conn)
            if (
                can_pool
                and not self._closed
                and self._abort_gen == pre_gen
                and getattr(conn, "sock", None) is not None
            ):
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
            else:
                to_close.append(conn)
        # Close evicted or dead sockets outside _lock.
        for old in to_close:
            close_quietly(old)

    def abort_active(self) -> None:
        """Shutdown all currently active connections without closing them."""
        with self._lock:
            self._abort_gen += 1
            # Snapshot without clearing so callers still discard on exit.
            active = list(self._active_conns)
        for conn in active:
            abort_http_conn(conn)

    def close(self) -> None:
        """Close all idle pooled sockets and abort all active sockets."""
        with self._lock:
            self._abort_gen += 1
            if self._reject_after_close:
                self._closed = True
            idle = [
                conn
                for dq in self._hosts.values()
                for conn, _ in dq
            ]
            self._hosts.clear()
            # Snapshot without clearing so callers still discard on exit.
            active = list(self._active_conns)
        # Close/abort outside _lock to avoid blocking concurrent releases.
        for conn in idle:
            close_quietly(conn)
        for conn in active:
            abort_http_conn(conn)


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
        if b"\r" in raw_line or b"\n" in raw_line:
            raise http.client.HTTPException("bare CR/LF in chunk size line")
        if b";" in raw_line:
            size_part = raw_line.split(b";", 1)[0].rstrip(b" \t")
        else:
            size_part = raw_line
        if not size_part:
            raise http.client.HTTPException("empty chunk size")
        # Require strict RFC 9112 hex digits before int(..., 16), which
        # otherwise accepts +, -, 0x prefixes, and underscores.
        if _HEX_CHUNK_SIZE_RE.fullmatch(size_part) is None:
            raise http.client.HTTPException("invalid chunk size")
        size = int(size_part, 16)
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
            trailer_line = self._buf[:nl]
            if b"\r" in trailer_line or b"\n" in trailer_line:
                raise http.client.HTTPException("bare CR/LF in chunk trailer")
            self._trailer_bytes += nl + 2
            if self._trailer_bytes > MAX_TRAILER_BYTES:
                raise http.client.HTTPException("chunk trailers too large")
            del self._buf[: nl + 2]
