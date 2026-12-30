"""Non-blocking selectors-based SSE relay for upstream Colab MCP responses."""

from __future__ import annotations

import http.client
import io
import selectors
import socket
import ssl
import threading
import time
from typing import Any, Callable

from .config import BrokerError
from .http_transport import ChunkedDecoder, is_reusable_response
from .scrub import SecretScrubber
from .sse import SseFrameBuffer, process_sse_frame as _process_sse_frame

__all__ = [
    "SSE_KEEPALIVE_FRAME",
    "SSE_KEEPALIVE_INTERVAL_S",
    "getresponse_with_prefix",
    "relay_sse",
    "wait_for_upstream_response",
]

SSE_KEEPALIVE_INTERVAL_S = 15.0
SSE_KEEPALIVE_FRAME = b": keepalive\n\n"


def _client_disconnected(client_sock: socket.socket) -> bool:
    # Non-destructive MSG_PEEK detects EOF without consuming stream bytes.
    orig = client_sock.gettimeout()
    client_sock.setblocking(False)
    try:
        peek = client_sock.recv(1, socket.MSG_PEEK)
        return peek == b""
    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return False
    except OSError:
        return True
    finally:
        client_sock.settimeout(orig)


def _response_socket(
    conn: http.client.HTTPConnection, resp: http.client.HTTPResponse
) -> socket.socket | None:
    if conn.sock is not None:
        return conn.sock
    # Fall back to resp.fp.raw._sock when HTTPConnection detaches conn.sock.
    raw = getattr(resp.fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    return sock if isinstance(sock, socket.socket) else None


def _tls_has_pending(up_sock: socket.socket | None) -> bool:
    # selectors only sees OS socket readiness and misses bytes buffered in TLS.
    if up_sock is None:
        return False
    pending = getattr(up_sock, "pending", None)
    if pending is None:
        return False
    try:
        return bool(pending() > 0)
    except OSError:
        return False


def _drain_fp_nonblocking(resp: http.client.HTTPResponse) -> bytes:
    """Drain any bytes already buffered in resp.fp without blocking."""
    fp = resp.fp
    if fp is None:
        return b""
    peek = getattr(fp, "peek", None)
    if peek is None:
        return b""
    try:
        buffered = peek(1)
    except (BlockingIOError, ssl.SSLWantReadError, OSError):
        return b""
    if not buffered:
        return b""
    return bytes(fp.read(len(buffered)))


def _read_nonblocking_sock(
    up_sock: socket.socket,
) -> tuple[bytes | None, bool, bool]:
    """Read once from a non-blocking socket.

    Returns (data_or_None_if_would_block, eof, want_write).
    """
    try:
        chunk = up_sock.recv(4096)
    except (BlockingIOError, ssl.SSLWantReadError):
        return None, False, False
    except ssl.SSLWantWriteError:
        return None, False, True
    if not chunk:
        return b"", True, False
    return chunk, False, False


def _restore_socket_timeout(
    up_sock: socket.socket | None,
    orig_timeout: float | None,
    has_settimeout: bool,
) -> None:
    if up_sock is None:
        return
    try:
        if has_settimeout:
            up_sock.settimeout(orig_timeout)
        else:
            up_sock.setblocking(True)
    except OSError:
        pass


class _SseBodyReader:
    """Decodes raw HTTP response body bytes (chunked or length-delimited)."""

    def __init__(self, resp: http.client.HTTPResponse) -> None:
        self._chunked = ChunkedDecoder() if resp.chunked else None
        self._remaining: int | None = (
            None if resp.chunked else resp.length
        )

    @property
    def finished(self) -> bool:
        if self._chunked is not None:
            return self._chunked.finished
        return self._remaining is not None and self._remaining <= 0

    def feed(self, raw: bytes) -> bytes:
        if not raw or self.finished:
            return b""
        if self._chunked is not None:
            return self._chunked.feed(raw)
        if self._remaining is not None:
            raw = raw[: self._remaining]
            self._remaining -= len(raw)
        return raw

    def finish(self) -> None:
        if self._chunked is not None:
            self._chunked.finish()
        elif self._remaining is not None and self._remaining > 0:
            raise http.client.IncompleteRead(b"", expected=self._remaining)


class _SseFrameEmitter:
    """Buffers decoded SSE bytes, redacts secrets, and emits frames.

    Applies SecretScrubber redaction and truncation via _process_sse_frame.
    """

    def __init__(
        self,
        resp_hdrs: dict[str, str],
        is_execute_code: bool,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        on_sse_event: Callable[[bytes], None],
        scrubber: SecretScrubber | None = None,
        redact_payload: Callable[[Any], bool] | None = None,
        already_started: bool = False,
    ) -> None:
        self._resp_hdrs = resp_hdrs
        self._is_execute_code = is_execute_code
        self._on_sse_start = on_sse_start
        self._on_sse_event = on_sse_event
        self._scrubber = scrubber
        self._redact_payload = redact_payload
        self._frame_buf = SseFrameBuffer()
        self._last_msg: dict[str, Any] | None = None
        self._any_truncated = False
        self._started = already_started

    def emit_keepalive(self) -> bool:
        """Emit an SSE comment keepalive frame; True if client dropped."""
        try:
            if not self._started and self._on_sse_start is not None:
                self._on_sse_start(self._resp_hdrs)
                self._started = True
            self._on_sse_event(SSE_KEEPALIVE_FRAME)
        except OSError:
            return True
        return False

    def _emit(self, frame: bytes) -> bool:
        out_frame, msg, did_trunc = _process_sse_frame(
            frame,
            self._is_execute_code,
            self._scrubber,
            redact_payload=self._redact_payload,
        )
        if msg is not None:
            self._last_msg = msg
        if did_trunc:
            self._any_truncated = True
        try:
            # Defer SSE headers until the first frame unless emit_keepalive or
            # _send_pre_header_keepalive already opened them via
            # on_sse_start({}).
            if not self._started and self._on_sse_start is not None:
                self._on_sse_start(self._resp_hdrs)
                self._started = True
            self._on_sse_event(out_frame + b"\n\n")
        except OSError:
            return True
        return False

    def feed(self, decoded: bytes) -> bool:
        for frame in self._frame_buf.feed(decoded):
            if self._emit(frame):
                return True
        return False

    def flush(self) -> bool:
        tail = self._frame_buf.flush()
        return self._emit(tail) if tail is not None else False

    def result(
        self, status: int, dropped: bool
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        return (
            status,
            self._resp_hdrs,
            self._last_msg,
            self._any_truncated,
            dropped,
        )


def _check_sse_limits(
    deadline: float,
    timeout_s: float,
    clock: Callable[[], float],
    shutdown_event: threading.Event | None,
) -> None:
    if shutdown_event is not None and shutdown_event.is_set():
        raise BrokerError("server_shutdown", "broker shutting down")
    if clock() >= deadline:
        raise BrokerError(
            "upstream_timeout",
            f"SSE relay deadline exceeded ({timeout_s:g}s)",
        )


def _wait_sse_ready(
    sel: selectors.BaseSelector,
    client_sock: socket.socket | None,
    deadline: float,
    clock: Callable[[], float],
    shutdown_event: threading.Event | None,
    next_keepalive: float | None = None,
) -> tuple[bool, bool]:
    """Wait for upstream readiness or client disconnect.

    Returns (up_ready, client_disconnected).
    """
    wait_until = (
        deadline if next_keepalive is None else min(deadline, next_keepalive)
    )
    timeout = min(0.2, max(0.0, wait_until - clock()))
    ready = sel.select(timeout=timeout)
    if shutdown_event is not None and shutdown_event.is_set():
        raise BrokerError("server_shutdown", "broker shutting down")
    up_ready = False
    for key, _ in ready:
        if key.data == "client":
            if client_sock is not None:
                if _client_disconnected(client_sock):
                    return False, True
                # Unregister readable non-EOF client_sock to prevent
                # busy-spins on unread pipelined bytes.
                try:
                    sel.unregister(client_sock)
                except (KeyError, ValueError):
                    pass
        elif key.data == "up":
            up_ready = True
    return up_ready, False


def _read_sse_step(
    resp: http.client.HTTPResponse,
    up_sock: socket.socket | None,
    sel: selectors.BaseSelector,
    client_sock: socket.socket | None,
    deadline: float,
    clock: Callable[[], float],
    shutdown_event: threading.Event | None,
    want_write: bool = False,
    next_keepalive: float | None = None,
) -> tuple[bytes | None, bool, bool, bool]:
    """Read next raw SSE bytes.

    Returns (raw_bytes_or_None_to_retry, eof, client_disconnected, want_write).
    """
    if up_sock is None:
        chunk = (
            resp.read1(4096)
            if hasattr(resp, "read1")
            else resp.read(4096)
        )
        return chunk, (not chunk), False, False
    if want_write or not _tls_has_pending(up_sock):
        up_ready, dropped = _wait_sse_ready(
            sel,
            client_sock,
            deadline,
            clock,
            shutdown_event,
            next_keepalive=next_keepalive,
        )
        if dropped:
            return None, False, True, want_write
        if not up_ready:
            return None, False, False, want_write
        if want_write:
            sel.modify(up_sock, selectors.EVENT_READ, "up")
            want_write = False
    raw_chunk, eof, need_write = _read_nonblocking_sock(up_sock)
    if need_write:
        # Temporarily watch EVENT_WRITE during TLS renegotiation.
        sel.modify(up_sock, selectors.EVENT_WRITE, "up")
        return None, False, False, True
    return raw_chunk, eof, False, False


def _setup_sse_relay(
    sel: selectors.BaseSelector,
    resp: http.client.HTTPResponse,
    up_sock: socket.socket | None,
    client_sock: socket.socket | None,
    body_reader: _SseBodyReader,
    emitter: _SseFrameEmitter,
) -> bool:
    """Register sockets and drain buffered bytes; True if dropped."""
    if client_sock is not None and _client_disconnected(client_sock):
        return True
    if up_sock is not None:
        up_sock.setblocking(False)
        sel.register(up_sock, selectors.EVENT_READ, "up")
        # Drain bytes already buffered in resp.fp's BufferedReader before
        # selectors waits on OS socket readiness.
        initial = _drain_fp_nonblocking(resp)
        if initial and emitter.feed(body_reader.feed(initial)):
            return True
    if client_sock is not None:
        sel.register(client_sock, selectors.EVENT_READ, "client")
    return False


def _send_pre_header_keepalive(
    on_sse_start: Callable[[dict[str, str]], None] | None,
    on_sse_event: Callable[[bytes], None],
    started: bool,
) -> tuple[bool, bool]:
    """Emit a pre-header keepalive comment; returns (dropped, started)."""
    try:
        if not started and on_sse_start is not None:
            on_sse_start({})
            started = True
        on_sse_event(SSE_KEEPALIVE_FRAME)
    except OSError:
        return True, started
    return False, started


class _PrefixedRawIO(io.RawIOBase):
    """RawIOBase that yields prefetched TLS bytes before raw socket I/O."""

    def __init__(
        self,
        sock: socket.socket,
        raw: io.RawIOBase,
        prefix: bytes,
    ) -> None:
        # Expose real socket as _sock so _response_socket resolves it when
        # HTTPConnection detaches conn.sock (e.g. Connection: close).
        self._sock = sock
        self._raw = raw
        self._prefix = prefix

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int | None:
        if self._prefix:
            view = memoryview(b).cast("B")
            n = min(len(view), len(self._prefix))
            view[:n] = self._prefix[:n]
            self._prefix = self._prefix[n:]
            return n
        return self._raw.readinto(b)

    def close(self) -> None:
        if not self.closed:
            try:
                self._raw.close()
            finally:
                super().close()


class _PrefixedSocket:
    """Temporary conn.sock wrapper injecting prefetched bytes into makefile."""

    def __init__(self, sock: socket.socket, prefix: bytes) -> None:
        self._sock = sock
        self._prefix = prefix

    def makefile(
        self,
        mode: str = "rb",
        buffering: int | None = None,
    ) -> io.BufferedReader | io.RawIOBase:
        if mode != "rb":
            raise ValueError(f"unsupported mode: {mode!r}")
        raw = self._sock.makefile("rb", buffering=0)
        prefixed = _PrefixedRawIO(self._sock, raw, self._prefix)
        self._prefix = b""
        if buffering == 0:
            return prefixed
        bufsize = (
            io.DEFAULT_BUFFER_SIZE
            if buffering is None or buffering < 0
            else buffering
        )
        return io.BufferedReader(prefixed, buffer_size=bufsize)

    def shutdown(self, how: int) -> None:
        self._sock.shutdown(how)

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def getresponse_with_prefix(
    conn: http.client.HTTPConnection,
    prefix: bytes,
) -> http.client.HTTPResponse:
    """Call conn.getresponse(), prepending any prefetched TLS bytes."""
    if not prefix or conn.sock is None:
        return conn.getresponse()
    real_sock = conn.sock
    wrapper = _PrefixedSocket(real_sock, prefix)
    conn.sock = wrapper
    try:
        return conn.getresponse()
    finally:
        if conn.sock is wrapper:
            conn.sock = real_sock


def _probe_tls_prefetched_byte(
    up_sock: socket.socket,
    sel: selectors.BaseSelector,
    want_write: bool,
) -> tuple[bytes | None, bool]:
    """Decrypt one TLS byte on readiness; returns (data_or_None, want_write)."""
    if want_write:
        sel.modify(up_sock, selectors.EVENT_READ, "up")
    try:
        return up_sock.recv(1), False
    except (BlockingIOError, ssl.SSLWantReadError):
        return None, False
    except ssl.SSLWantWriteError:
        sel.modify(up_sock, selectors.EVENT_WRITE, "up")
        return None, True


def _wait_for_upstream_loop(
    up_sock: socket.socket,
    is_tls: bool,
    sel: selectors.BaseSelector,
    watch_client: socket.socket | None,
    on_sse_start: Callable[[dict[str, str]], None] | None,
    on_sse_event: Callable[[bytes], None],
    started: bool,
    eff_deadline: float,
    timeout_s: float,
    keepalive_interval_s: float,
    clock: Callable[[], float],
    shutdown_event: threading.Event | None,
) -> tuple[bool, bool, bytes]:
    next_keepalive = (
        (clock() + keepalive_interval_s)
        if keepalive_interval_s > 0
        else None
    )
    want_write = False
    while True:
        _check_sse_limits(eff_deadline, timeout_s, clock, shutdown_event)
        if watch_client is not None and _client_disconnected(watch_client):
            return True, started, b""
        if not want_write and _tls_has_pending(up_sock):
            return False, started, b""
        if next_keepalive is not None and clock() >= next_keepalive:
            dropped, started = _send_pre_header_keepalive(
                on_sse_start, on_sse_event, started
            )
            if dropped:
                return True, started, b""
            next_keepalive = clock() + keepalive_interval_s
        up_ready, dropped = _wait_sse_ready(
            sel,
            watch_client,
            eff_deadline,
            clock,
            shutdown_event,
            next_keepalive=next_keepalive,
        )
        if dropped:
            return True, started, b""
        if not up_ready:
            continue
        if not is_tls:
            return False, started, b""
        prefetched, want_write = _probe_tls_prefetched_byte(
            up_sock, sel, want_write
        )
        if prefetched is not None:
            return False, started, prefetched


def wait_for_upstream_response(
    up_sock: socket.socket | None,
    client_sock: socket.socket | None,
    on_sse_event: Callable[[bytes], None],
    *,
    timeout_s: float,
    keepalive_interval_s: float = SSE_KEEPALIVE_INTERVAL_S,
    clock: Callable[[], float] = time.monotonic,
    on_sse_start: Callable[[dict[str, str]], None] | None = None,
    shutdown_event: threading.Event | None = None,
    already_started: bool = False,
    deadline: float | None = None,
) -> tuple[bool, bool, bytes]:
    """Wait for upstream response bytes while emitting SSE keepalives.

    Returns (client_disconnected, sse_started, prefetched). For plain sockets,
    never modifies blocking mode or consumes bytes (prefetched is b""). For
    ssl.SSLSocket, decrypts TLS records on readiness so TLS 1.3 post-handshake
    control records (e.g. NewSessionTicket) do not bypass keepalives.
    """
    started = already_started
    if not isinstance(up_sock, socket.socket) or _tls_has_pending(up_sock):
        return False, started, b""
    is_tls = isinstance(up_sock, ssl.SSLSocket)
    orig_timeout = up_sock.gettimeout() if is_tls else None
    watch_client = (
        client_sock if isinstance(client_sock, socket.socket) else None
    )
    eff_deadline = (clock() + timeout_s) if deadline is None else deadline
    sel = selectors.DefaultSelector()
    try:
        if is_tls:
            up_sock.setblocking(False)
        sel.register(up_sock, selectors.EVENT_READ, "up")
        if watch_client is not None:
            sel.register(watch_client, selectors.EVENT_READ, "client")
        return _wait_for_upstream_loop(
            up_sock,
            is_tls,
            sel,
            watch_client,
            on_sse_start,
            on_sse_event,
            started,
            eff_deadline,
            timeout_s,
            keepalive_interval_s,
            clock,
            shutdown_event,
        )
    finally:
        if is_tls:
            _restore_socket_timeout(up_sock, orig_timeout, True)
        sel.close()


def _pump_sse_loop(
    resp: http.client.HTTPResponse,
    up_sock: socket.socket | None,
    sel: selectors.BaseSelector,
    client_sock: socket.socket | None,
    body_reader: _SseBodyReader,
    emitter: _SseFrameEmitter,
    timeout_s: float,
    clock: Callable[[], float],
    shutdown_event: threading.Event | None,
    keepalive_interval_s: float = SSE_KEEPALIVE_INTERVAL_S,
    deadline: float | None = None,
) -> bool:
    """Stream SSE chunks until completion or EOF; True if dropped."""
    eff_deadline = (clock() + timeout_s) if deadline is None else deadline
    next_keepalive = (
        (clock() + keepalive_interval_s)
        if keepalive_interval_s > 0
        else None
    )
    want_write = False
    while not body_reader.finished:
        _check_sse_limits(eff_deadline, timeout_s, clock, shutdown_event)
        if client_sock is not None and _client_disconnected(client_sock):
            return True
        raw_chunk, eof, dropped, want_write = _read_sse_step(
            resp,
            up_sock,
            sel,
            client_sock,
            eff_deadline,
            clock,
            shutdown_event,
            want_write,
            next_keepalive=next_keepalive,
        )
        if dropped:
            return True
        if raw_chunk is None:
            if next_keepalive is not None and clock() >= next_keepalive:
                if emitter.emit_keepalive():
                    return True
                next_keepalive = clock() + keepalive_interval_s
            continue
        if eof:
            break
        if next_keepalive is not None:
            next_keepalive = clock() + keepalive_interval_s
        # Gate body_reader on up_sock: the resp.read1()/read() fallback path
        # already de-chunks the HTTP response body.
        decoded = (
            body_reader.feed(raw_chunk) if up_sock is not None else raw_chunk
        )
        if emitter.feed(decoded):
            return True
    return False


def relay_sse(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
    resp_hdrs: dict[str, str],
    client_sock: socket.socket | None,
    on_sse_event: Callable[[bytes], None],
    is_execute_code: bool,
    *,
    timeout_s: float,
    keepalive_interval_s: float = SSE_KEEPALIVE_INTERVAL_S,
    already_started: bool = False,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_sse_start: Callable[[dict[str, str]], None] | None = None,
    shutdown_event: threading.Event | None = None,
    scrubber: SecretScrubber | None = None,
    redact_payload: Callable[[Any], bool] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool, bool]:
    """Stream SSE frames from upstream to client with disconnect detection."""
    up_sock = _response_socket(conn, resp)
    orig_timeout = (
        up_sock.gettimeout()
        if (up_sock is not None and hasattr(up_sock, "gettimeout"))
        else None
    )
    has_settimeout = up_sock is not None and hasattr(up_sock, "settimeout")
    emitter = _SseFrameEmitter(
        resp_hdrs,
        is_execute_code,
        on_sse_start,
        on_sse_event,
        scrubber=scrubber,
        redact_payload=redact_payload,
        already_started=already_started,
    )
    body_reader = _SseBodyReader(resp)
    sel = selectors.DefaultSelector()
    try:
        if _setup_sse_relay(
            sel, resp, up_sock, client_sock, body_reader, emitter
        ):
            return (*emitter.result(resp.status, dropped=True), False)
        if _pump_sse_loop(
            resp,
            up_sock,
            sel,
            client_sock,
            body_reader,
            emitter,
            timeout_s,
            clock,
            shutdown_event,
            keepalive_interval_s=keepalive_interval_s,
            deadline=deadline,
        ):
            return (*emitter.result(resp.status, dropped=True), False)
        # Only verify chunk/length completion when reading raw up_sock bytes.
        if up_sock is not None:
            body_reader.finish()
        dropped = emitter.flush()
        stream_reusable = (
            up_sock is not None
            and body_reader.finished
            and not dropped
            and is_reusable_response(conn, resp, resp_hdrs)
        )
        return (
            *emitter.result(resp.status, dropped=dropped),
            stream_reusable,
        )
    finally:
        # Restore blocking/timeout mode before returning so reused pooled
        # sockets are not left non-blocking.
        _restore_socket_timeout(up_sock, orig_timeout, has_settimeout)
        sel.close()
        resp.close()
