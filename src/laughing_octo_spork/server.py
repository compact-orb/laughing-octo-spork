"""HTTP/1.1 Streamable MCP server shell for laughing-octo-spork."""

from __future__ import annotations

import http.client
import http.server
import json
import queue
import signal
import socket
import sys
import threading
import time
import uuid
from typing import Any

from .config import ConfigError, load_config, parse_ascii_uint
from .dispatch import (
    CONTROL_CONCURRENCY,
    EXECUTE_CONCURRENCY,
    PROTOCOL_VERSION,
    RATE_LIMITS,
    RATE_WINDOW_S,
    BrokerApp,
    PreSerializedJson,
    RateLimiter,
    _jsonrpc_error,
    _mcp_tool_error,
    _mcp_tool_ok,
)
from .contents_api import abort_contents_connections, close_contents_pool
from .http_transport import ChunkedDecoder, is_safe_header_value
from .providers._common import (
    abort_provider_connections,
    close_provider_pool,
)
from .tools import (
    CUSTOM_TOOLS,
    CUSTOM_TOOL_MAP,
    FAIL_CLOSED_TOOLS,
    UNBLOCKED_TOOLS,
    ProviderAdapters,
    close_token_inject_executor,
    validate_tool_schema as _validate_tool_schema,
)

__all__ = [
    "BoundedThreadingHTTPServer",
    "BrokerApp",
    "CONTROL_CONCURRENCY",
    "CUSTOM_TOOLS",
    "CUSTOM_TOOL_MAP",
    "EXECUTE_CONCURRENCY",
    "FAIL_CLOSED_TOOLS",
    "MAX_PENDING_REQUESTS",
    "MAX_POST_BODY_BYTES",
    "MAX_WORKERS",
    "McpRequestHandler",
    "PROTOCOL_VERSION",
    "ProviderAdapters",
    "RATE_LIMITS",
    "RATE_WINDOW_S",
    "REQUEST_TIMEOUT_S",
    "RateLimiter",
    "SHUTDOWN_GRACE_S",
    "UNBLOCKED_TOOLS",
    "_jsonrpc_error",
    "_mcp_tool_error",
    "_mcp_tool_ok",
    "_validate_tool_schema",
    "main",
    "resolve_address_family",
]

MAX_WORKERS = 8
MAX_PENDING_REQUESTS = MAX_WORKERS * 2
REQUEST_TIMEOUT_S = 30.0
SHUTDOWN_GRACE_S = 15.0
MAX_POST_BODY_BYTES = 1024 * 1024
_CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


def resolve_address_family(host: str, port: int) -> socket.AddressFamily:
    """Select AF_INET6 for IPv6-only hosts and AF_INET otherwise."""
    if not host:
        return socket.AF_INET
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    families = {info[0] for info in infos}
    if socket.AF_INET in families:
        return socket.AF_INET
    if socket.AF_INET6 in families:
        return socket.AF_INET6
    return socket.AF_INET


class BoundedThreadingHTTPServer(http.server.HTTPServer):
    """HTTPServer dispatching accepted sockets to bounded daemon workers."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        app: BrokerApp,
        max_workers: int = MAX_WORKERS,
        max_pending: int = MAX_PENDING_REQUESTS,
        shutdown_grace_s: float = SHUTDOWN_GRACE_S,
    ) -> None:
        self.app = app
        self.address_family = resolve_address_family(
            server_address[0], server_address[1]
        )
        self._max_workers = max_workers
        self._shutdown_grace_s = shutdown_grace_s
        self._queue: queue.Queue[
            tuple[socket.socket | tuple[bytes, socket.socket], Any] | None
        ] = queue.Queue()
        self._queue_sem = threading.BoundedSemaphore(max_pending)
        self._active_lock = threading.Lock()
        self._active_cond = threading.Condition(self._active_lock)
        self._active_requests: set[
            socket.socket | tuple[bytes, socket.socket]
        ] = set()
        self._closing = False
        self._closed_once = False
        self._drained = True
        super().__init__(server_address, handler_cls)
        self._workers = [
            threading.Thread(
                target=self._worker_loop,
                name=f"laughing-octo-spork-worker-{i}",
                daemon=True,
            )
            for i in range(max_workers)
        ]
        for worker in self._workers:
            worker.start()

    @property
    def drained(self) -> bool:
        """Return True if all in-flight workers exited before server_close."""
        with self._active_lock:
            return self._drained

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        with self._active_lock:
            if self._closing or not self._queue_sem.acquire(blocking=False):
                rejected = True
            else:
                self._queue.put((request, client_address))
                rejected = False
        if rejected:
            self.shutdown_request(request)

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            request, client_address = item
            with self._active_lock:
                if self._closing:
                    self._queue_sem.release()
                    drop = True
                else:
                    self._active_requests.add(request)
                    drop = False
            if drop:
                try:
                    self.shutdown_request(request)
                except OSError:
                    pass
                continue
            try:
                self._handle_task(request, client_address)
            finally:
                with self._active_lock:
                    self._active_requests.discard(request)
                    self._active_cond.notify_all()
                self._queue_sem.release()

    def _handle_task(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            try:
                self.shutdown_request(request)
            except OSError:
                pass

    def _abort_request_socket(
        self, request: socket.socket | tuple[bytes, socket.socket]
    ) -> None:
        sock = request if isinstance(request, socket.socket) else request[1]
        try:
            # Call SHUT_RDWR only (never close) so _handle_task remains the
            # single owner closing the fd and avoids fd-reuse races.
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        _, exc, _ = sys.exc_info()
        if self._closing and isinstance(exc, _CLIENT_DISCONNECT_ERRORS):
            return
        summary = (
            self.app.scrubber.scrub_text(f"{type(exc).__name__}: {exc}")
            if exc is not None
            else "unknown error"
        )
        sys.stderr.write(f"laughing-octo-spork request error: {summary}\n")

    def shutdown(self) -> None:
        with self._active_lock:
            self._closing = True
        self.app.shutdown_event.set()
        super().shutdown()

    def _drain_queue_locked(
        self,
    ) -> list[socket.socket | tuple[bytes, socket.socket]]:
        queued_reqs: list[socket.socket | tuple[bytes, socket.socket]] = []
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item is not None:
                queued_reqs.append(item[0])
                self._queue_sem.release()
        for _ in range(self._max_workers):
            self._queue.put(None)
        return queued_reqs

    def _wait_for_active_requests(
        self, timeout_s: float
    ) -> list[socket.socket | tuple[bytes, socket.socket]]:
        deadline = time.monotonic() + timeout_s
        with self._active_lock:
            while self._active_requests:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._active_cond.wait(timeout=remaining)
            return list(self._active_requests)

    def _join_workers(self, timeout_s: float) -> bool:
        deadline = time.monotonic() + timeout_s
        for worker in self._workers:
            remaining = max(0.0, deadline - time.monotonic())
            worker.join(timeout=remaining)
        return all(not worker.is_alive() for worker in self._workers)

    def server_close(self) -> None:
        queued_reqs: list[socket.socket | tuple[bytes, socket.socket]] = []
        with self._active_lock:
            self._closing = True
            already_closed = self._closed_once
            if not already_closed:
                self._closed_once = True
                queued_reqs = self._drain_queue_locked()
        self.app.shutdown_event.set()
        super().server_close()
        if already_closed:
            return
        for req in queued_reqs:
            try:
                self.shutdown_request(req)
            except OSError:
                pass
        lingering = self._wait_for_active_requests(self._shutdown_grace_s)
        if lingering:
            self.app.upstream.abort_active()
            abort_provider_connections()
            abort_contents_connections()
            for req in lingering:
                self._abort_request_socket(req)
            self._wait_for_active_requests(0.5)
        workers_exited = self._join_workers(0.5)
        with self._active_lock:
            self._drained = (
                len(self._active_requests) == 0 and workers_exited
            )


def _is_single_chunked_te(te_headers: list[str]) -> bool:
    codings = [
        part.strip().lower()
        for hdr in te_headers
        for part in hdr.split(",")
        if part.strip()
    ]
    return codings == ["chunked"]


class McpRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler forcing Connection: close behind loopback proxy."""

    protocol_version = "HTTP/1.1"
    server: BoundedThreadingHTTPServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT_S)
        # Disable HTTP/1.1 keep-alive so idle sockets cannot starve the
        # bounded 8-worker thread pool.
        self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_extra_headers(
        self, extra_headers: dict[str, str] | None
    ) -> None:
        for k, v in (extra_headers or {}).items():
            if is_safe_header_value(k) and is_safe_header_value(v):
                self.send_header(k, v)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if (
            isinstance(payload, PreSerializedJson)
            and payload.json_bytes is not None
        ):
            body = payload.json_bytes
        else:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self._send_extra_headers(extra_headers)
            self.end_headers()
            self.wfile.write(body)
        except _CLIENT_DISCONNECT_ERRORS:
            return

    def _send_empty(
        self, status: int, extra_headers: dict[str, str] | None = None
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self._send_extra_headers(extra_headers)
            self.end_headers()
        except _CLIENT_DISCONNECT_ERRORS:
            return

    def _read_chunked_body(self) -> tuple[bytes | None, int, str | None]:
        decoder = ChunkedDecoder(max_bytes=MAX_POST_BODY_BYTES)
        out = bytearray()
        while not decoder.finished:
            chunk = self.rfile.read1(4096)
            if not chunk:
                return None, 400, "unexpected EOF in chunked request body"
            try:
                decoded = decoder.feed(chunk)
            except ValueError:
                return (
                    None,
                    413,
                    f"request body exceeds {MAX_POST_BODY_BYTES} byte limit",
                )
            except http.client.HTTPException as exc:
                return None, 400, f"malformed chunked request body: {exc}"
            if decoded:
                out.extend(decoded)
        return bytes(out), 200, None

    def _read_post_body(self) -> tuple[bytes | None, int, str | None]:
        te_headers = self.headers.get_all("Transfer-Encoding") or []
        cl_headers = self.headers.get_all("Content-Length") or []
        if te_headers and cl_headers:
            return (
                None,
                400,
                "conflicting Transfer-Encoding and Content-Length headers",
            )
        if te_headers:
            if not _is_single_chunked_te(te_headers):
                return None, 400, "unsupported Transfer-Encoding header"
            return self._read_chunked_body()
        if len(cl_headers) > 1:
            return None, 400, "duplicate Content-Length headers"
        raw_len = cl_headers[0] if cl_headers else None
        length = parse_ascii_uint(raw_len) if raw_len is not None else None
        if length is None:
            return (
                None,
                400,
                "missing or invalid Content-Length header "
                "(or Transfer-Encoding: chunked)",
            )
        if length > MAX_POST_BODY_BYTES:
            return (
                None,
                413,
                f"request body exceeds {MAX_POST_BODY_BYTES} byte limit",
            )
        data = self.rfile.read(length)
        if len(data) != length:
            return None, 400, "unexpected EOF in request body"
        return data, 200, None

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            status, body = self.server.app.healthz()
            self._send_json(status, body)
            return
        if path == "/mcp":
            self._send_empty(405, {"Allow": "POST, DELETE"})
            return
        self._send_empty(404)

    def do_DELETE(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/mcp":
            self._send_empty(204)
            return
        self._send_empty(404)

    def _finish_sse(
        self,
        body_opt: dict[str, Any] | None,
        write_sse: Any,
    ) -> None:
        try:
            if body_opt is not None:
                final_frame = (
                    b"data: "
                    + json.dumps(body_opt, ensure_ascii=False).encode("utf-8")
                    + b"\n\n"
                )
                write_sse(final_frame)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            pass

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/mcp":
            self._send_empty(404)
            return
        raw_body, read_status, read_err = self._read_post_body()
        if raw_body is None:
            self._send_json(
                read_status,
                _jsonrpc_error(None, -32700, read_err or "bad request body"),
            )
            return
        request_id = self.headers.get("X-Request-ID") or str(uuid.uuid4())
        if not is_safe_header_value(request_id):
            self._send_json(
                400,
                _jsonrpc_error(None, -32600, "invalid X-Request-ID header"),
            )
            return
        session_id = self.headers.get("Mcp-Session-Id")
        if session_id is not None and not is_safe_header_value(session_id):
            self._send_json(
                400,
                _jsonrpc_error(None, -32600, "invalid Mcp-Session-Id header"),
            )
            return
        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
        ):
            self._send_json(
                400,
                _jsonrpc_error(
                    None, -32700, "invalid JSON: expected UTF-8 JSON-RPC body"
                ),
            )
            return

        sse_open = False

        def _start_sse(hdrs: dict[str, str]) -> None:
            nonlocal sse_open
            if sse_open:
                return
            sse_open = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            sess = hdrs.get("mcp-session-id")
            if isinstance(sess, str) and is_safe_header_value(sess):
                self.send_header("Mcp-Session-Id", sess)
            self.end_headers()

        def _write_sse(data: bytes) -> None:
            chunk_hdr = f"{len(data):x}\r\n".encode("ascii")
            self.wfile.write(chunk_hdr + data + b"\r\n")
            self.wfile.flush()

        status, body_opt, extra = self.server.app.dispatch_jsonrpc(
            msg=msg,
            request_id=request_id,
            session_id=session_id,
            bytes_in=len(raw_body),
            client_sock=self.connection,
            on_sse_start=_start_sse,
            on_sse_event=_write_sse,
        )
        if sse_open:
            self._finish_sse(body_opt, _write_sse)
            return
        if status == 202:
            self._send_empty(202)
            return
        if body_opt is None:
            return
        self._send_json(status, body_opt, extra or None)


def main() -> int:
    try:
        cfg = load_config()
    except ConfigError as exc:
        sys.stderr.write(f"laughing-octo-spork config error: {exc}\n")
        return 1

    app = BrokerApp(cfg)
    try:
        server = BoundedThreadingHTTPServer(
            (cfg.host, cfg.port), McpRequestHandler, app
        )
    except OSError as exc:
        sys.stderr.write(
            f"laughing-octo-spork bind error ({cfg.host}:{cfg.port}): {exc}\n"
        )
        return 1

    shutdown_started = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal shutdown_started
        if shutdown_started:
            return
        shutdown_started = True
        # Calling server.shutdown() on the main thread deadlocks serve_forever.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        server.serve_forever()
    finally:
        server.server_close()
        app.upstream.close()
        close_provider_pool()
        close_contents_pool()
        close_token_inject_executor()
        # Gate audit teardown on server.drained so lingering daemon workers
        # cannot race with a closed audit file descriptor.
        if server.drained:
            app.audit.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
