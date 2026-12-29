"""Thin Streamable HTTP adapter for colaboratory.googleapis.com/mcp."""

from __future__ import annotations

import http.client
import json
import math
import selectors
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable

from .config import BrokerError, ColabAdcConfig
from .http_transport import (
    ChunkedDecoder,
    map_http_error,
    open_connection,
    scrub_transport_error,
)
from .scrub import SecretScrubber
from .sse import (
    OUTPUT_CAP_BYTES,
    SseFrameBuffer,
    parse_sse_events as _parse_sse_events,
    process_sse_frame as _process_sse_frame,
    truncate_execute_code_message,
    truncate_text,
)

__all__ = [
    "COLAB_MCP_URL",
    "OAUTH_TOKEN_URL",
    "OUTPUT_CAP_BYTES",
    "TOKEN_SKEW_S",
    "UPSTREAM_TIMEOUT_S",
    "UpstreamColabClient",
    "map_http_error",
    "truncate_execute_code_message",
    "truncate_text",
]

COLAB_MCP_URL = "https://colaboratory.googleapis.com/mcp"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
UPSTREAM_TIMEOUT_S = 660
TOKEN_SKEW_S = 300.0
MAX_TOKEN_RESPONSE_BYTES = 65536


def _client_disconnected(client_sock: socket.socket) -> bool:
    # Non-destructive MSG_PEEK detects EOF without consuming stream bytes.
    orig = client_sock.gettimeout()
    client_sock.setblocking(False)
    try:
        peek = client_sock.recv(1, socket.MSG_PEEK)
        return peek == b""
    except (BlockingIOError, ssl.SSLWantReadError):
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
) -> tuple[bytes | None, bool]:
    """Read once from a non-blocking socket.

    Returns (data_or_None_if_would_block, eof).
    """
    try:
        chunk = up_sock.recv(4096)
    except (BlockingIOError, ssl.SSLWantReadError):
        return None, False
    if not chunk:
        return b"", True
    return chunk, False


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


class _SseFrameEmitter:
    """Buffers decoded SSE bytes, truncates frames, and invokes callbacks."""

    def __init__(
        self,
        resp_hdrs: dict[str, str],
        is_execute_code: bool,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        on_sse_event: Callable[[bytes], None],
    ) -> None:
        self._resp_hdrs = resp_hdrs
        self._is_execute_code = is_execute_code
        self._on_sse_start = on_sse_start
        self._on_sse_event = on_sse_event
        self._frame_buf = SseFrameBuffer()
        self._last_msg: dict[str, Any] | None = None
        self._any_truncated = False
        self._started = False

    def _emit(self, frame: bytes) -> bool:
        out_frame, msg, did_trunc = _process_sse_frame(
            frame, self._is_execute_code
        )
        if msg is not None:
            self._last_msg = msg
        if did_trunc:
            self._any_truncated = True
        try:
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


@dataclass
class _RefreshFlight:
    """In-flight OAuth2 refresh outcome shared with coalesced waiters."""

    event: threading.Event
    token: str | None = None
    error_class: str | None = None
    error_message: str | None = None
    http_status: int | None = None


class UpstreamColabClient:
    """Thread-safe Streamable HTTP client for Google Colab MCP."""

    def __init__(
        self,
        adc: ColabAdcConfig,
        scrubber: SecretScrubber,
        mcp_url: str = COLAB_MCP_URL,
        token_url: str = OAUTH_TOKEN_URL,
        timeout_s: float = UPSTREAM_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._adc = adc
        self._scrubber = scrubber
        self._mcp_url = mcp_url
        self._token_url = token_url
        self._timeout_s = timeout_s
        self._clock = clock
        self._token_lock = threading.Lock()
        self._refresh_flight: _RefreshFlight | None = None
        self._access_token: str = ""
        self._expires_at: float = 0.0

    def _fetch_access_token(self) -> tuple[str, float]:
        body = urllib.parse.urlencode(
            {
                "client_id": self._adc.client_id,
                "client_secret": self._adc.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": self._adc.refresh_token,
            }
        ).encode("utf-8")
        conn, path = open_connection(
            self._token_url, 30, scheme_error_class="auth_error"
        )
        try:
            conn.request(
                "POST",
                path,
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            raw = resp.read(MAX_TOKEN_RESPONSE_BYTES)
            status = resp.status
        except (
            socket.timeout,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            msg = self._scrubber.scrub_text(str(exc))
            raise BrokerError(
                "auth_error",
                f"ADC refresh failed (re-authenticate colab_adc.json): {msg}",
            ) from exc
        finally:
            conn.close()
        if status != 200:
            err_body = self._scrubber.scrub_text(
                raw.decode("utf-8", errors="replace").strip()[:300]
            )
            detail = (
                f"HTTP {status}: {err_body}" if err_body else f"HTTP {status}"
            )
            raise BrokerError(
                "auth_error",
                "ADC refresh failed (re-authenticate colab_adc.json): "
                f"{detail}",
                status,
            )
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BrokerError(
                "auth_error",
                f"bad ADC token JSON (re-authenticate colab_adc.json): {exc}",
            ) from exc
        if not isinstance(data, dict):
            raise BrokerError(
                "auth_error",
                "ADC token response must be a JSON object "
                "(re-authenticate colab_adc.json)",
            )
        token = data.get("access_token")
        raw_expires = data.get("expires_in", 3600)
        if not isinstance(token, str) or not token:
            raise BrokerError(
                "auth_error",
                "ADC response missing access_token "
                "(re-authenticate colab_adc.json)",
            )
        if (
            isinstance(raw_expires, bool)
            or not isinstance(raw_expires, (int, float))
            or not math.isfinite(raw_expires)
        ):
            raise BrokerError(
                "auth_error",
                "ADC response has invalid expires_in "
                "(re-authenticate colab_adc.json)",
            )
        return token, float(raw_expires)

    def _invalidate_access_token(self, failed_token: str) -> None:
        with self._token_lock:
            if self._access_token == failed_token:
                self._access_token = ""
                self._expires_at = 0.0

    def get_access_token(self) -> str:
        with self._token_lock:
            now = self._clock()
            if (
                self._access_token
                and now < (self._expires_at - TOKEN_SKEW_S)
            ):
                return self._access_token
            if self._refresh_flight is not None:
                flight = self._refresh_flight
                is_leader = False
            else:
                flight = _RefreshFlight(event=threading.Event())
                self._refresh_flight = flight
                is_leader = True
        if not is_leader:
            flight.event.wait()
            if flight.token is not None:
                return flight.token
            raise BrokerError(
                flight.error_class or "auth_error",
                flight.error_message or "ADC refresh failed",
                flight.http_status,
            )
        try:
            token, expires_in = self._fetch_access_token()
            self._scrubber.register_secret(token)
            with self._token_lock:
                self._access_token = token
                self._expires_at = self._clock() + expires_in
            flight.token = token
            return token
        except BrokerError as exc:
            flight.error_class = exc.error_class
            flight.error_message = exc.message
            flight.http_status = exc.http_status
            raise
        except Exception as exc:
            msg = self._scrubber.scrub_text(str(exc))
            flight.error_class = "auth_error"
            flight.error_message = f"ADC refresh failed: {msg}"
            raise
        finally:
            with self._token_lock:
                if self._refresh_flight is flight:
                    self._refresh_flight = None
            flight.event.set()

    def forward_jsonrpc(
        self,
        payload: dict[str, Any],
        request_id: str,
        session_id: str | None = None,
        client_sock: socket.socket | None = None,
        on_sse_event: Callable[[bytes], None] | None = None,
        is_execute_code: bool = False,
        on_sse_start: Callable[[dict[str, str]], None] | None = None,
        shutdown_event: threading.Event | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        """Forward a JSON-RPC request upstream.

        Returns (status, resp_headers, json_body_or_None, truncated,
        client_disconnected).
        """
        body = json.dumps(payload).encode("utf-8")
        for attempt in range(2):
            token = self.get_access_token()
            conn, path = open_connection(self._mcp_url, self._timeout_s)
            hdrs = {
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                # Required by colaboratory.googleapis.com; omitting causes
                # HTTP 403 on create_runtime.
                "X-Goog-User-Project": self._adc.quota_project_id,
                "X-Request-ID": request_id,
            }
            if session_id:
                hdrs["Mcp-Session-Id"] = session_id
            try:
                conn.request("POST", path, body=body, headers=hdrs)
                resp = conn.getresponse()
                resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
                ctype = resp_hdrs.get("content-type", "").lower()

                if resp.status == 401:
                    self._invalidate_access_token(token)
                    if attempt == 0:
                        resp.read(2048)
                        resp.close()
                        continue

                if resp.status >= 400:
                    err_raw = resp.read(2048).decode(
                        "utf-8", errors="replace"
                    )
                    msg = self._scrubber.scrub_text(
                        err_raw.strip() or f"HTTP {resp.status}"
                    )
                    raise map_http_error(resp.status, msg)

                if "text/event-stream" in ctype and on_sse_event is not None:
                    return self._relay_sse(
                        conn,
                        resp,
                        resp_hdrs,
                        client_sock,
                        on_sse_event,
                        is_execute_code,
                        on_sse_start,
                        shutdown_event,
                    )

                raw = resp.read()
                if "text/event-stream" in ctype:
                    events = _parse_sse_events(raw)
                    parsed_obj: Any = events[-1] if events else {}
                else:
                    text = raw.decode("utf-8", errors="replace").strip()
                    try:
                        parsed_obj = json.loads(text) if text else {}
                    except json.JSONDecodeError as exc:
                        raise BrokerError(
                            "upstream_error",
                            f"invalid Colab MCP JSON response: {exc}",
                        ) from exc
                truncated = False
                if is_execute_code and isinstance(parsed_obj, dict):
                    parsed_obj, truncated = truncate_execute_code_message(
                        parsed_obj
                    )
                return resp.status, resp_hdrs, parsed_obj, truncated, False
            except (
                socket.timeout,
                TimeoutError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                raise scrub_transport_error(
                    exc, self._scrubber, "Colab MCP "
                ) from exc
            finally:
                conn.close()
        raise BrokerError("token_expired", "HTTP 401", 401)

    def _wait_sse_ready(
        self,
        sel: selectors.BaseSelector,
        client_sock: socket.socket | None,
        deadline: float,
        shutdown_event: threading.Event | None,
    ) -> tuple[bool, bool]:
        """Wait for upstream readability or client disconnect.

        Returns (up_ready, client_disconnected).
        """
        timeout = min(0.2, max(0.0, deadline - self._clock()))
        ready = sel.select(timeout=timeout)
        if shutdown_event is not None and shutdown_event.is_set():
            raise BrokerError("server_shutdown", "broker shutting down")
        up_ready = False
        for key, _ in ready:
            if key.data == "client":
                if (
                    client_sock is not None
                    and _client_disconnected(client_sock)
                ):
                    return False, True
            elif key.data == "up":
                up_ready = True
        return up_ready, False

    def _read_sse_step(
        self,
        resp: http.client.HTTPResponse,
        up_sock: socket.socket | None,
        sel: selectors.BaseSelector,
        client_sock: socket.socket | None,
        deadline: float,
        shutdown_event: threading.Event | None,
    ) -> tuple[bytes | None, bool, bool]:
        """Read next raw SSE bytes.

        Returns (raw_bytes_or_None_to_retry, eof, client_disconnected).
        """
        if up_sock is None:
            chunk = (
                resp.read1(4096)
                if hasattr(resp, "read1")
                else resp.read(4096)
            )
            return chunk, (not chunk), False
        if not _tls_has_pending(up_sock):
            up_ready, dropped = self._wait_sse_ready(
                sel, client_sock, deadline, shutdown_event
            )
            if dropped:
                return None, False, True
            if not up_ready:
                return None, False, False
        raw_chunk, eof = _read_nonblocking_sock(up_sock)
        return raw_chunk, eof, False

    def _relay_sse(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        resp_hdrs: dict[str, str],
        client_sock: socket.socket | None,
        on_sse_event: Callable[[bytes], None],
        is_execute_code: bool,
        on_sse_start: Callable[[dict[str, str]], None] | None = None,
        shutdown_event: threading.Event | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        up_sock = _response_socket(conn, resp)
        emitter = _SseFrameEmitter(
            resp_hdrs, is_execute_code, on_sse_start, on_sse_event
        )
        body_reader = _SseBodyReader(resp)
        sel = selectors.DefaultSelector()
        try:
            if (
                client_sock is not None
                and _client_disconnected(client_sock)
            ):
                return emitter.result(resp.status, dropped=True)
            if up_sock is not None:
                up_sock.setblocking(False)
                sel.register(up_sock, selectors.EVENT_READ, "up")
                initial = _drain_fp_nonblocking(resp)
                if initial and emitter.feed(body_reader.feed(initial)):
                    return emitter.result(resp.status, dropped=True)
            if client_sock is not None:
                sel.register(client_sock, selectors.EVENT_READ, "client")

            deadline = self._clock() + self._timeout_s
            while not body_reader.finished:
                self._check_sse_limits(deadline, shutdown_event)
                if (
                    client_sock is not None
                    and _client_disconnected(client_sock)
                ):
                    return emitter.result(resp.status, dropped=True)
                raw_chunk, eof, dropped = self._read_sse_step(
                    resp, up_sock, sel, client_sock, deadline, shutdown_event
                )
                if dropped:
                    return emitter.result(resp.status, dropped=True)
                if raw_chunk is None:
                    continue
                if eof:
                    break
                decoded = (
                    body_reader.feed(raw_chunk)
                    if up_sock is not None
                    else raw_chunk
                )
                if emitter.feed(decoded):
                    return emitter.result(resp.status, dropped=True)

            if up_sock is not None:
                body_reader.finish()
            if emitter.flush():
                return emitter.result(resp.status, dropped=True)
            return emitter.result(resp.status, dropped=False)
        finally:
            sel.close()
            resp.close()

    def _check_sse_limits(
        self, deadline: float, shutdown_event: threading.Event | None
    ) -> None:
        if shutdown_event is not None and shutdown_event.is_set():
            raise BrokerError("server_shutdown", "broker shutting down")
        if self._clock() >= deadline:
            raise BrokerError(
                "upstream_timeout",
                f"SSE relay deadline exceeded ({self._timeout_s:g}s)",
            )

    def get_runtime_connection_info(
        self, runtime_id: str, request_id: str
    ) -> tuple[str, str]:
        """Fetch connectionInfo (url, token) and register token in scrubber."""
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_runtime",
                "arguments": {"name": runtime_id},
            },
        }
        _, _, body, _, _ = self.forward_jsonrpc(payload, request_id)
        if not isinstance(body, dict):
            raise BrokerError(
                "upstream_error",
                f"invalid get_runtime response for runtime '{runtime_id}'",
            )
        res = body.get("result")
        if not isinstance(res, dict) or res.get("isError"):
            msg = self._scrubber.scrub_text(json.dumps(res)[:300])
            raise BrokerError(
                "runtime_not_found",
                f"get_runtime failed for '{runtime_id}': {msg}",
            )
        info: dict[str, Any] | None = None
        sc = res.get("structuredContent")
        if isinstance(sc, dict):
            info = sc
        else:
            for item in res.get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    try:
                        parsed = json.loads(str(item.get("text", "")))
                        if isinstance(parsed, dict):
                            info = parsed
                            break
                    except json.JSONDecodeError:
                        continue
        conn_info = (info or {}).get("connectionInfo")
        if not isinstance(conn_info, dict):
            raise BrokerError(
                "upstream_error",
                f"missing connectionInfo for runtime '{runtime_id}'",
            )
        url = conn_info.get("url")
        token = conn_info.get("token")
        if not (
            isinstance(url, str) and url and isinstance(token, str) and token
        ):
            raise BrokerError(
                "upstream_error",
                f"incomplete connectionInfo for runtime '{runtime_id}'",
            )
        self._scrubber.register_secret(token)
        return url, token
