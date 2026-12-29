"""HTTP/1.1 Streamable MCP server shell for colab-mcp."""

from __future__ import annotations

import concurrent.futures
import http.client
import http.server
import json
import signal
import socket
import sys
import threading
import uuid
from typing import Any

from .config import ConfigError, load_config
from .dispatch import (
    CONTROL_CONCURRENCY,
    EXECUTE_CONCURRENCY,
    PROTOCOL_VERSION,
    RATE_LIMITS,
    RATE_WINDOW_S,
    BrokerApp,
    RateLimiter,
    _jsonrpc_error,
    _mcp_tool_error,
    _mcp_tool_ok,
)
from .http_transport import ChunkedDecoder
from .tools import (
    CUSTOM_TOOLS,
    CUSTOM_TOOL_MAP,
    FAIL_CLOSED_TOOLS,
    UNBLOCKED_TOOLS,
    ProviderAdapters,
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
    """HTTPServer dispatching accepted sockets to a bounded thread pool."""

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
        self._shutdown_grace_s = shutdown_grace_s
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers
        )
        self._queue_sem = threading.BoundedSemaphore(max_pending)
        self._active_lock = threading.Lock()
        self._active_futures: dict[
            concurrent.futures.Future[None],
            socket.socket | tuple[bytes, socket.socket],
        ] = {}
        self._closing = False
        super().__init__(server_address, handler_cls)

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        if self._closing or not self._queue_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            fut = self._executor.submit(
                self._handle_task, request, client_address
            )
        except RuntimeError:
            self._queue_sem.release()
            self.shutdown_request(request)
            return
        with self._active_lock:
            self._active_futures[fut] = request
        fut.add_done_callback(self._on_future_done)

    def _on_future_done(self, fut: concurrent.futures.Future[None]) -> None:
        with self._active_lock:
            self._active_futures.pop(fut, None)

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
            self.shutdown_request(request)
            self._queue_sem.release()

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        _, exc, _ = sys.exc_info()
        summary = (
            self.app.scrubber.scrub_text(f"{type(exc).__name__}: {exc}")
            if exc is not None
            else "unknown error"
        )
        sys.stderr.write(f"colab-mcp request error: {summary}\n")

    def shutdown(self) -> None:
        self._closing = True
        self.app.shutdown_event.set()
        super().shutdown()

    def server_close(self) -> None:
        self._closing = True
        self.app.shutdown_event.set()
        super().server_close()
        with self._active_lock:
            pending = dict(self._active_futures)
        if pending:
            concurrent.futures.wait(
                pending.keys(), timeout=self._shutdown_grace_s
            )
        self._executor.shutdown(wait=False, cancel_futures=True)
        for fut, req in pending.items():
            if fut.cancelled():
                self.shutdown_request(req)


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

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(
        self, status: int, extra_headers: dict[str, str] | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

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
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            return self._read_chunked_body()
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.isdigit():
            return (
                None,
                400,
                "missing or invalid Content-Length header "
                "(or Transfer-Encoding: chunked)",
            )
        length = int(raw_len)
        if length > MAX_POST_BODY_BYTES:
            return (
                None,
                413,
                f"request body exceeds {MAX_POST_BODY_BYTES} byte limit",
            )
        return self.rfile.read(length), 200, None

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
                err_frame = (
                    b"data: "
                    + json.dumps(body_opt, ensure_ascii=False).encode("utf-8")
                    + b"\n\n"
                )
                write_sse(err_frame)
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
        session_id = self.headers.get("Mcp-Session-Id")
        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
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
            sse_open = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            if "mcp-session-id" in hdrs:
                self.send_header("Mcp-Session-Id", hdrs["mcp-session-id"])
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
        sys.stderr.write(f"colab-mcp config error: {exc}\n")
        return 1

    app = BrokerApp(cfg)
    try:
        server = BoundedThreadingHTTPServer(
            (cfg.host, cfg.port), McpRequestHandler, app
        )
    except OSError as exc:
        sys.stderr.write(
            f"colab-mcp bind error ({cfg.host}:{cfg.port}): {exc}\n"
        )
        return 1

    def _on_signal(_signum: int, _frame: Any) -> None:
        # Calling server.shutdown() on the main thread deadlocks serve_forever.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        server.serve_forever()
    finally:
        server.server_close()
        app.audit.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
