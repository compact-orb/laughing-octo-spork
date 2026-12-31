"""Shared offline test fixtures for laughing-octo-spork."""

from __future__ import annotations

import base64
import functools
import http.server
import json
import socket
import sys
import threading
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

RouteHandler = Callable[
    [http.server.BaseHTTPRequestHandler, bytes], None
]


def make_rsa_keypair_pem() -> tuple[str, str]:
    """Generate an ephemeral 2048-bit RSA keypair as (private_pem, pub_pem)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


@functools.lru_cache(maxsize=1)
def cached_rsa_keypair_pem() -> tuple[str, str]:
    """Return a process-cached 2048-bit RSA keypair for fast offline tests."""
    return make_rsa_keypair_pem()


def unsupported_oid_pkcs8_pem() -> str:
    """Return a PKCS#8 PEM with unsupported algorithm OID 1.2.3.4.5.6.7."""
    der = bytes.fromhex("3010020100300806062a0304050607040100")
    b64 = base64.b64encode(der).decode("ascii")
    return (
        "-----BEGIN PRIVATE KEY-----\n"
        f"{b64}\n"
        "-----END PRIVATE KEY-----\n"
    )


class FakeUpstreamServer:
    """Loopback HTTP server bound to ephemeral port 0 for mocked tests."""

    def __init__(self, *, keep_alive: bool = False) -> None:
        self._keep_alive = keep_alive
        self._routes: dict[tuple[str, str], RouteHandler] = {}
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self._lock = threading.Lock()
        self._active_socks: set[socket.socket] = set()
        self.shutdown_event = threading.Event()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        if isinstance(host, (bytes, bytearray)):
            host_str = host.decode("ascii")
        else:
            host_str = host
        return f"http://{host_str}:{port}"

    def add_route(
        self, method: str, path: str, handler: RouteHandler
    ) -> None:
        self._routes[(method.upper(), path)] = handler

    def add_raw_route(
        self,
        method: str,
        path: str,
        status: int,
        body: bytes,
        content_type: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        keep_alive = self._keep_alive
        hdrs = dict(extra_headers or {})
        has_conn = any(k.lower() == "connection" for k in hdrs)

        def _handler(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            try:
                req.send_response(status)
                if content_type is not None:
                    req.send_header("Content-Type", content_type)
                req.send_header("Content-Length", str(len(body)))
                if not keep_alive and not has_conn:
                    req.send_header("Connection", "close")
                for k, v in hdrs.items():
                    req.send_header(k, v)
                req.end_headers()
                if body:
                    req.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        self.add_route(method, path, _handler)

    def add_json_route(
        self,
        method: str,
        path: str,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.add_raw_route(
            method,
            path,
            status,
            body,
            content_type="application/json",
            extra_headers=extra_headers,
        )

    def __enter__(self) -> "FakeUpstreamServer":
        outer = self
        self.shutdown_event.clear()

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                if not outer._keep_alive:
                    self.close_connection = True
                with outer._lock:
                    outer._active_socks.add(self.connection)

            def finish(self) -> None:
                with outer._lock:
                    outer._active_socks.discard(self.connection)
                try:
                    super().finish()
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _dispatch(self) -> None:
                raw_len = self.headers.get("Content-Length")
                body = (
                    self.rfile.read(int(raw_len))
                    if raw_len and raw_len.isdigit()
                    else b""
                )
                path = self.path.split("?", 1)[0]
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests.append((self.command, self.path, hdrs, body))
                handler = outer._routes.get((self.command, path))
                if handler is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    if not outer._keep_alive:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                handler(self, body)

            do_GET = _dispatch
            do_POST = _dispatch
            do_PUT = _dispatch
            do_DELETE = _dispatch

        class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
            def handle_error(
                self,
                request: socket.socket | tuple[bytes, socket.socket],
                client_address: Any,
            ) -> None:
                _, exc, _ = sys.exc_info()
                if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
                    return
                super().handle_error(request, client_address)

        self._server = _QuietThreadingHTTPServer(
            ("127.0.0.1", 0), _Handler
        )
        self._server.daemon_threads = False
        self._server.block_on_close = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown_event.set()
        with self._lock:
            socks = list(self._active_socks)
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def write_json(path: str, payload: dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)


@functools.lru_cache(maxsize=4)
def _probe_overdeep_depth(rec_limit: int) -> int:
    """Find a JSON array depth that exceeds json.loads recursion limit."""
    del rec_limit

    def _exceeds_loads(depth: int) -> bool:
        try:
            json.loads("[" * depth + "1" + "]" * depth)
        except RecursionError:
            return True
        return False

    lo = 0
    hi = 1
    while hi < 250000 and not _exceeds_loads(hi):
        lo = hi
        hi = min(250000, hi * 2)
    if not _exceeds_loads(hi):
        raise AssertionError("could not trigger json.loads RecursionError")
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _exceeds_loads(mid):
            hi = mid
        else:
            lo = mid
    return hi + 200


def overdeep_json_bytes() -> bytes:
    """Return UTF-8 JSON bytes deep enough to trigger RecursionError."""
    depth = _probe_overdeep_depth(sys.getrecursionlimit())
    return ("[" * depth + "1" + "]" * depth).encode("utf-8")
