"""Shared offline test fixtures for colab-mcp."""

from __future__ import annotations

import functools
import http.server
import json
import socket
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


class FakeUpstreamServer:
    """Loopback HTTP server bound to ephemeral port 0 for mocked tests."""

    def __init__(self) -> None:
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

    def add_json_route(
        self,
        method: str,
        path: str,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")

        def _handler(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            req.send_response(status)
            req.send_header("Content-Type", "application/json")
            req.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                req.send_header(k, v)
            req.end_headers()
            req.wfile.write(body)

        self.add_route(method, path, _handler)

    def __enter__(self) -> "FakeUpstreamServer":
        outer = self
        self.shutdown_event.clear()

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                with outer._lock:
                    outer._active_socks.add(self.connection)

            def finish(self) -> None:
                with outer._lock:
                    outer._active_socks.discard(self.connection)
                super().finish()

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
                    self.end_headers()
                    return
                handler(self, body)

            do_GET = _dispatch
            do_POST = _dispatch
            do_PUT = _dispatch
            do_DELETE = _dispatch

        self._server = http.server.ThreadingHTTPServer(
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
