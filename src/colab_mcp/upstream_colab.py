"""Thin Streamable HTTP adapter for colaboratory.googleapis.com/mcp."""

from __future__ import annotations

import collections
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
from typing import Any, Callable, NoReturn

from .config import BrokerError, ColabAdcConfig
from .http_transport import (
    ChunkedDecoder,
    map_http_error,
    open_connection,
    read_bounded,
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
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_IDLE_CONNECTIONS = 4
IDLE_CONNECTION_TTL_S = 60.0

_STALE_SOCKET_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
)
_IDEMPOTENT_METHODS = frozenset({"initialize", "ping", "tools/list"})
_IDEMPOTENT_TOOLS = frozenset(
    {"get_runtime", "list_runtimes", "get_session", "list_sessions"}
)


def _is_idempotent_payload(payload: dict[str, Any]) -> bool:
    method = payload.get("method")
    if method in _IDEMPOTENT_METHODS:
        return True
    if method == "tools/call":
        params = payload.get("params")
        if isinstance(params, dict):
            return params.get("name") in _IDEMPOTENT_TOOLS
    return False


def _url_path(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return path


def _abort_http_conn(conn: http.client.HTTPConnection) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        conn.close()
    except OSError:
        pass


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
    ) -> None:
        self._resp_hdrs = resp_hdrs
        self._is_execute_code = is_execute_code
        self._on_sse_start = on_sse_start
        self._on_sse_event = on_sse_event
        self._scrubber = scrubber
        self._frame_buf = SseFrameBuffer()
        self._last_msg: dict[str, Any] | None = None
        self._any_truncated = False
        self._started = False

    def _emit(self, frame: bytes) -> bool:
        out_frame, msg, did_trunc = _process_sse_frame(
            frame, self._is_execute_code, self._scrubber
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


def _is_reusable_response(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
    resp_hdrs: dict[str, str],
) -> bool:
    conn_hdr = resp_hdrs.get("connection", "").lower()
    return (
        not resp.will_close
        and "close" not in conn_hdr
        and conn.sock is not None
    )


# Retry a stale pooled socket at most once and only before writing or for
# idempotent payloads so non-idempotent requests cannot double-submit.
def _can_retry_stale(
    reused: bool,
    stale_retried: bool,
    wrote_request: bool,
    payload: dict[str, Any],
) -> bool:
    return (
        reused
        and not stale_retried
        and (not wrote_request or _is_idempotent_payload(payload))
    )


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


def _parse_adc_token_response(raw: bytes) -> tuple[str, float]:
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
    if not isinstance(token, str) or not token:
        raise BrokerError(
            "auth_error",
            "ADC response missing access_token "
            "(re-authenticate colab_adc.json)",
        )
    raw_expires = data.get("expires_in", 3600)
    if (
        isinstance(raw_expires, bool)
        or not isinstance(raw_expires, (int, float))
        or not math.isfinite(raw_expires)
        or not (1 <= raw_expires <= 86400)
    ):
        raise BrokerError(
            "auth_error",
            "ADC response has invalid expires_in "
            "(re-authenticate colab_adc.json)",
        )
    return token, float(raw_expires)


def _await_refresh_flight(flight: _RefreshFlight) -> str:
    flight.event.wait()
    if flight.token is not None:
        return flight.token
    raise BrokerError(
        flight.error_class or "auth_error",
        flight.error_message or "ADC refresh failed",
        flight.http_status,
    )


def _extract_runtime_info(res: dict[str, Any]) -> dict[str, Any] | None:
    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        return sc
    for item in res.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                parsed = json.loads(str(item.get("text", "")))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


def _parse_connection_info(
    info: dict[str, Any] | None, runtime_id: str
) -> tuple[str, str]:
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
    return url, token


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
        self._pool_lock = threading.Lock()
        self._pool: collections.deque[
            tuple[http.client.HTTPConnection, float]
        ] = collections.deque()
        self._active_conns: set[http.client.HTTPConnection] = set()
        self._closed = False

    def _register_active_conn(
        self, conn: http.client.HTTPConnection
    ) -> None:
        closed = False
        with self._pool_lock:
            if self._closed:
                closed = True
            else:
                self._active_conns.add(conn)
        if closed:
            _abort_http_conn(conn)
            raise BrokerError("server_shutdown", "broker shutting down")

    def _pop_pooled_conn(
        self, now: float
    ) -> tuple[
        http.client.HTTPConnection | None, list[http.client.HTTPConnection]
    ]:
        expired: list[http.client.HTTPConnection] = []
        with self._pool_lock:
            if self._closed:
                raise BrokerError("server_shutdown", "broker shutting down")
            while self._pool:
                cand, idle_since = self._pool.pop()
                if now - idle_since >= IDLE_CONNECTION_TTL_S:
                    expired.append(cand)
                    continue
                self._active_conns.add(cand)
                return cand, expired
        return None, expired

    def _acquire_conn(
        self,
    ) -> tuple[http.client.HTTPConnection, str, bool]:
        reused_conn, expired = self._pop_pooled_conn(self._clock())
        for old in expired:
            try:
                old.close()
            except OSError:
                pass
        if reused_conn is not None:
            return reused_conn, _url_path(self._mcp_url), True
        conn, path = open_connection(self._mcp_url, self._timeout_s)
        self._register_active_conn(conn)
        return conn, path, False

    def _release_conn(
        self, conn: http.client.HTTPConnection, reusable: bool
    ) -> None:
        to_close: list[http.client.HTTPConnection] = []
        now = self._clock()
        with self._pool_lock:
            self._active_conns.discard(conn)
            if reusable and not self._closed:
                while (
                    self._pool
                    and now - self._pool[0][1] >= IDLE_CONNECTION_TTL_S
                ):
                    to_close.append(self._pool.popleft()[0])
                while len(self._pool) >= MAX_IDLE_CONNECTIONS:
                    to_close.append(self._pool.popleft()[0])
                self._pool.append((conn, now))
            else:
                to_close.append(conn)
        for old in to_close:
            try:
                old.close()
            except OSError:
                pass

    def abort_active(self) -> None:
        """Shutdown and close all currently active upstream connections."""
        with self._pool_lock:
            active = list(self._active_conns)
        for conn in active:
            _abort_http_conn(conn)

    def close(self) -> None:
        """Close all idle pooled sockets and abort active upstream sockets."""
        with self._pool_lock:
            self._closed = True
            idle = [conn for conn, _ in self._pool]
            self._pool.clear()
            active = list(self._active_conns)
        for conn in idle:
            try:
                conn.close()
            except OSError:
                pass
        for conn in active:
            _abort_http_conn(conn)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _open_tracked_token_conn(
        self,
    ) -> tuple[http.client.HTTPConnection, str]:
        with self._pool_lock:
            if self._closed:
                raise BrokerError("server_shutdown", "broker shutting down")
        conn, path = open_connection(
            self._token_url, 30, scheme_error_class="auth_error"
        )
        self._register_active_conn(conn)
        return conn, path

    def _discard_and_close_conn(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse | None = None,
    ) -> None:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        with self._pool_lock:
            self._active_conns.discard(conn)
        try:
            conn.close()
        except OSError:
            pass

    def _raise_adc_http_error(self, status: int, raw: bytes) -> NoReturn:
        err_body = self._scrubber.scrub_text(
            raw.decode("utf-8", errors="replace").strip()[:300]
        )
        detail = (
            f"HTTP {status}: {err_body}" if err_body else f"HTTP {status}"
        )
        raise BrokerError(
            "auth_error",
            f"ADC refresh failed (re-authenticate colab_adc.json): {detail}",
            status,
        )

    def _fetch_access_token(self) -> tuple[str, float]:
        body = urllib.parse.urlencode(
            {
                "client_id": self._adc.client_id,
                "client_secret": self._adc.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": self._adc.refresh_token,
            }
        ).encode("utf-8")
        conn, path = self._open_tracked_token_conn()
        resp: http.client.HTTPResponse | None = None
        try:
            conn.request(
                "POST",
                path,
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            raw = read_bounded(resp, MAX_TOKEN_RESPONSE_BYTES, "ADC token")
            status = resp.status
        except BrokerError as exc:
            raise BrokerError(
                "auth_error", exc.message, exc.http_status
            ) from exc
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
            self._discard_and_close_conn(conn, resp)
        if status != 200:
            self._raise_adc_http_error(status, raw)
        return _parse_adc_token_response(raw)

    def _invalidate_access_token(self, failed_token: str) -> None:
        with self._token_lock:
            if self._access_token == failed_token:
                self._access_token = ""
                self._expires_at = 0.0

    def _begin_token_fetch(
        self,
    ) -> tuple[str | None, _RefreshFlight | None, bool]:
        with self._pool_lock:
            if self._closed:
                raise BrokerError("server_shutdown", "broker shutting down")
        with self._token_lock:
            now = self._clock()
            if (
                self._access_token
                and now < (self._expires_at - TOKEN_SKEW_S)
            ):
                return self._access_token, None, False
            if self._refresh_flight is not None:
                return None, self._refresh_flight, False
            flight = _RefreshFlight(event=threading.Event())
            self._refresh_flight = flight
            return None, flight, True

    def get_access_token(self) -> str:
        cached, flight, is_leader = self._begin_token_fetch()
        if cached is not None:
            return cached
        assert flight is not None
        if not is_leader:
            return _await_refresh_flight(flight)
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

    def _build_jsonrpc_headers(
        self, token: str, request_id: str, session_id: str | None
    ) -> dict[str, str]:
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
        return hdrs

    def _raise_upstream_http_error(
        self, resp: http.client.HTTPResponse
    ) -> NoReturn:
        err_raw = resp.read(2048).decode("utf-8", errors="replace")
        detail = err_raw.strip()
        if not detail:
            detail = (
                "HTTP 401 (check colab_adc.json)"
                if resp.status == 401
                else f"HTTP {resp.status}"
            )
        msg = self._scrubber.scrub_text(detail)
        raise map_http_error(resp.status, msg)

    def _decode_buffered_response(
        self,
        resp: http.client.HTTPResponse,
        ctype: str,
        is_execute_code: bool,
        scrub_response: bool,
    ) -> tuple[Any, bool]:
        raw = read_bounded(resp, MAX_RESPONSE_BYTES, "Colab MCP")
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
        if scrub_response:
            parsed_obj = self._scrubber.scrub_obj(parsed_obj)
        truncated = False
        if is_execute_code and isinstance(parsed_obj, dict):
            parsed_obj, truncated = truncate_execute_code_message(parsed_obj)
        return parsed_obj, truncated

    def _handle_jsonrpc_response(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        token: str,
        auth_retried: bool,
        client_sock: socket.socket | None,
        on_sse_event: Callable[[bytes], None] | None,
        is_execute_code: bool,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        shutdown_event: threading.Event | None,
        scrub_response: bool,
    ) -> tuple[
        tuple[int, dict[str, str], dict[str, Any] | None, bool, bool] | None,
        bool,
        bool,
    ]:
        """Process HTTP response; returns (result_or_None, reusable, retry)."""
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        ctype = resp_hdrs.get("content-type", "").lower()

        if resp.status == 401:
            self._invalidate_access_token(token)
            if not auth_retried:
                resp.read(2048)
                resp.close()
                return None, False, True

        if resp.status >= 400:
            self._raise_upstream_http_error(resp)

        if "text/event-stream" in ctype and on_sse_event is not None:
            st, hdrs, msg, trunc, dropped, stream_reusable = self._relay_sse(
                conn,
                resp,
                resp_hdrs,
                client_sock,
                on_sse_event,
                is_execute_code,
                on_sse_start,
                shutdown_event,
                self._scrubber if scrub_response else None,
            )
            return (st, hdrs, msg, trunc, dropped), stream_reusable, False

        parsed_obj, truncated = self._decode_buffered_response(
            resp, ctype, is_execute_code, scrub_response
        )
        reusable = _is_reusable_response(conn, resp, resp_hdrs)
        return (
            (resp.status, resp_hdrs, parsed_obj, truncated, False),
            reusable,
            False,
        )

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
        scrub_response: bool = True,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        """Forward a JSON-RPC request upstream.

        Returns (status, resp_headers, json_body_or_None, truncated,
        client_disconnected).
        """
        body = json.dumps(payload).encode("utf-8")
        auth_retried = False
        stale_retried = False
        while True:
            token = self.get_access_token()
            conn, path, reused = self._acquire_conn()
            hdrs = self._build_jsonrpc_headers(token, request_id, session_id)
            reusable = False
            wrote_request = False
            resp: http.client.HTTPResponse | None = None
            try:
                conn.request("POST", path, body=body, headers=hdrs)
                wrote_request = True
                resp = conn.getresponse()
                result, reusable, retry_auth = self._handle_jsonrpc_response(
                    conn,
                    resp,
                    token,
                    auth_retried,
                    client_sock,
                    on_sse_event,
                    is_execute_code,
                    on_sse_start,
                    shutdown_event,
                    scrub_response,
                )
                if retry_auth:
                    auth_retried = True
                    resp = None
                    continue
                assert result is not None
                return result
            except _STALE_SOCKET_ERRORS as exc:
                if _can_retry_stale(
                    reused, stale_retried, wrote_request, payload
                ):
                    stale_retried = True
                    continue
                raise scrub_transport_error(
                    exc, self._scrubber, "Colab MCP "
                ) from exc
            except ValueError as exc:
                msg = self._scrubber.scrub_text(str(exc))
                raise BrokerError(
                    "upstream_error", f"Colab MCP SSE error: {msg}"
                ) from exc
            # Never retry timeouts to avoid timeout amplification and
            # double-submitting requests already in flight.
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
                if resp is not None and not reusable:
                    try:
                        resp.close()
                    except OSError:
                        pass
                self._release_conn(conn, reusable)

    def _wait_sse_ready(
        self,
        sel: selectors.BaseSelector,
        client_sock: socket.socket | None,
        deadline: float,
        shutdown_event: threading.Event | None,
    ) -> tuple[bool, bool]:
        """Wait for upstream readiness or client disconnect.

        Returns (up_ready, client_disconnected).
        """
        timeout = min(0.2, max(0.0, deadline - self._clock()))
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
        self,
        resp: http.client.HTTPResponse,
        up_sock: socket.socket | None,
        sel: selectors.BaseSelector,
        client_sock: socket.socket | None,
        deadline: float,
        shutdown_event: threading.Event | None,
        want_write: bool = False,
    ) -> tuple[bytes | None, bool, bool, bool]:
        """Read next raw SSE bytes.

        Returns (raw_bytes_or_None_to_retry, eof, client_disconnected,
        want_write).
        """
        if up_sock is None:
            chunk = (
                resp.read1(4096)
                if hasattr(resp, "read1")
                else resp.read(4096)
            )
            return chunk, (not chunk), False, False
        if want_write or not _tls_has_pending(up_sock):
            up_ready, dropped = self._wait_sse_ready(
                sel, client_sock, deadline, shutdown_event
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
        self,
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
            initial = _drain_fp_nonblocking(resp)
            if initial and emitter.feed(body_reader.feed(initial)):
                return True
        if client_sock is not None:
            sel.register(client_sock, selectors.EVENT_READ, "client")
        return False

    def _pump_sse_loop(
        self,
        resp: http.client.HTTPResponse,
        up_sock: socket.socket | None,
        sel: selectors.BaseSelector,
        client_sock: socket.socket | None,
        body_reader: _SseBodyReader,
        emitter: _SseFrameEmitter,
        shutdown_event: threading.Event | None,
    ) -> bool:
        """Stream SSE chunks until completion or EOF; True if dropped."""
        deadline = self._clock() + self._timeout_s
        want_write = False
        while not body_reader.finished:
            self._check_sse_limits(deadline, shutdown_event)
            if client_sock is not None and _client_disconnected(client_sock):
                return True
            raw_chunk, eof, dropped, want_write = self._read_sse_step(
                resp,
                up_sock,
                sel,
                client_sock,
                deadline,
                shutdown_event,
                want_write,
            )
            if dropped:
                return True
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
                return True
        return False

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
        scrubber: SecretScrubber | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool, bool]:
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
        )
        body_reader = _SseBodyReader(resp)
        sel = selectors.DefaultSelector()
        try:
            if self._setup_sse_relay(
                sel, resp, up_sock, client_sock, body_reader, emitter
            ):
                return (*emitter.result(resp.status, dropped=True), False)
            if self._pump_sse_loop(
                resp,
                up_sock,
                sel,
                client_sock,
                body_reader,
                emitter,
                shutdown_event,
            ):
                return (*emitter.result(resp.status, dropped=True), False)
            if up_sock is not None:
                body_reader.finish()
            dropped = emitter.flush()
            stream_reusable = (
                up_sock is not None
                and body_reader.finished
                and not dropped
                and _is_reusable_response(conn, resp, resp_hdrs)
            )
            return (*emitter.result(resp.status, dropped=dropped),
                    stream_reusable)
        finally:
            _restore_socket_timeout(up_sock, orig_timeout, has_settimeout)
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
        # Bypass response scrubbing to extract raw connectionInfo.token for
        # register_secret(); error paths scrub explicitly below.
        _, _, body, _, _ = self.forward_jsonrpc(
            payload, request_id, scrub_response=False
        )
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
        info = _extract_runtime_info(res)
        url, token = _parse_connection_info(info, runtime_id)
        self._scrubber.register_secret(token)
        return url, token
