"""Thin Streamable HTTP adapter for colaboratory.googleapis.com/mcp."""

from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import threading
import time
from typing import Any, Callable, NoReturn

from .adc_auth import (
    MAX_TOKEN_RESPONSE_BYTES,
    OAUTH_TOKEN_URL,
    TOKEN_SKEW_S,
    AdcTokenCache,
)
from .config import BrokerError, ColabAdcConfig
from .http_transport import (
    IDLE_CONNECTION_TTL_S,
    MAX_IDLE_PER_HOST,
    STALE_SOCKET_ERRORS,
    HttpConnectionPool,
    close_quietly,
    connect_with_read_timeout,
    is_reusable_response,
    map_http_error,
    open_connection,
    parse_http_url,
    parse_pool_target,
    read_bounded,
    scrub_transport_error,
)
from .scrub import SecretScrubber
from .sse import (
    OUTPUT_CAP_BYTES,
    parse_sse_events as _parse_sse_events,
    truncate_execute_code_message,
    truncate_text,
)
from .sse_relay import (
    SSE_KEEPALIVE_INTERVAL_S,
    getresponse_with_prefix,
    relay_sse,
    wait_for_upstream_response,
)

__all__ = [
    "COLAB_MCP_URL",
    "MAX_TOKEN_RESPONSE_BYTES",
    "OAUTH_TOKEN_URL",
    "OUTPUT_CAP_BYTES",
    "TOKEN_SKEW_S",
    "UPSTREAM_CONNECT_TIMEOUT_S",
    "UPSTREAM_TIMEOUT_S",
    "UpstreamColabClient",
    "map_http_error",
    "truncate_execute_code_message",
    "truncate_text",
]

COLAB_MCP_URL = "https://colaboratory.googleapis.com/mcp"
UPSTREAM_CONNECT_TIMEOUT_S = 30
UPSTREAM_TIMEOUT_S = 660
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ERROR_READ_BYTES = 65536
MAX_ERROR_DETAIL_CHARS = 2048
MAX_IDLE_CONNECTIONS = MAX_IDLE_PER_HOST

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
            except (json.JSONDecodeError, ValueError, RecursionError):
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


def _json_key_pattern(key: str) -> str:
    """Return regex matching ASCII JSON key with optional \\uXXXX escapes."""
    parts: list[str] = []
    for ch in key:
        hex_code = f"{ord(ch):04x}"
        hex_pat = "".join(
            f"[{h}{h.upper()}]" if h.isalpha() else h for h in hex_code
        )
        parts.append(f"(?:{re.escape(ch)}|\\\\u{hex_pat})")
    return "".join(parts)


_CONN_INFO_KEY_PAT = _json_key_pattern("connectionInfo")
_TEXT_KEY_PAT = _json_key_pattern("text")
_EMBEDDED_TARGET_RE = re.compile(
    rf'"(?:(?P<conn>{_CONN_INFO_KEY_PAT})"[ \t\r\n]*:[ \t\r\n]*\{{'
    rf'|(?P<text>{_TEXT_KEY_PAT})"[ \t\r\n]*:[ \t\r\n]*")'
)
_JSON_STRING_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"')
_JSON_SPAN_TOKEN_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]]')
_JSON_NUM_TOKEN_RE = re.compile(
    r'"[^"\\]*(?:\\.[^"\\]*)*"'
    r'|(?P<num>-?[0-9]+)(?P<flt>(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)'
)


def _scan_brace_span(
    val: str, start: int, cache: dict[int, tuple[int, int] | None]
) -> tuple[int, int] | None:
    """Return (end_pos, span_depth) of the balanced JSON object at start."""
    if start in cache:
        return cache[start]
    stack: list[tuple[int, int]] = []
    max_depths: list[int] = []
    cur_depth = 0
    for match in _JSON_SPAN_TOKEN_RE.finditer(val, start):
        tok = match.group(0)
        if tok == "{":
            cur_depth += 1
            stack.append((match.start(), cur_depth))
            max_depths.append(cur_depth)
        elif tok == "[":
            cur_depth += 1
            if max_depths and cur_depth > max_depths[-1]:
                max_depths[-1] = cur_depth
        elif tok == "]":
            if stack and cur_depth > stack[-1][1]:
                cur_depth -= 1
        elif tok == "}" and stack:
            open_pos, start_depth = stack.pop()
            sub_max = max_depths.pop()
            span_depth = sub_max - start_depth + 1
            end_pos = match.end()
            cache[open_pos] = (end_pos, span_depth)
            # Reset active depth to start_depth - 1 so unmatched '[' tokens
            # inside one object do not inflate sibling object depths.
            cur_depth = start_depth - 1
            if max_depths:
                if sub_max > max_depths[-1]:
                    max_depths[-1] = sub_max
            else:
                return end_pos, span_depth
    for open_pos, _ in stack:
        cache[open_pos] = None
    return cache.get(start)


_JSON_DECODER = json.JSONDecoder()
_JSON_PROBE_START_CHARS = 256
_JSON_PROBE_MARGIN_CHARS = 16
_STDLIB_JSON_LOADS = json.loads
_STDLIB_JSON_DUMPS = json.dumps
_JSON_RECURSION_CACHE_MAX = 16
_JSON_RECURSION_DEPTH_CACHE: dict[int, int] = {}
_JSON_RECURSION_DEPTH_LOCK = threading.Lock()


def _loads_json_object_span(val: str, vstart: int, vend: int) -> Any:
    """Decode val[vstart:vend], probing short prefixes to fail fast."""
    span_len = vend - vstart
    if span_len > _JSON_PROBE_START_CHARS:
        chunk = _JSON_PROBE_START_CHARS
        while chunk < span_len:
            try:
                _JSON_DECODER.raw_decode(val[vstart:vstart + chunk])
            except json.JSONDecodeError as exc:
                if (
                    exc.pos < chunk - _JSON_PROBE_MARGIN_CHARS
                    and not exc.msg.startswith("Unterminated string")
                ):
                    raise
            except ValueError:
                if val[vstart + chunk - 1] not in "0123456789.eE+-":
                    raise
            else:
                break
            chunk *= 2
    return json.loads(val[vstart:vend])


def _find_oversized_int_pos(
    val: str, vstart: int, vend: int
) -> int | None:
    """Return offset of first oversized JSON int in val[vstart:vend]."""
    limit = sys.get_int_max_str_digits()
    if limit <= 0:
        return None
    for match in _JSON_NUM_TOKEN_RE.finditer(val, vstart, vend):
        num_start = match.start("num")
        if num_start < 0 or match.end("flt") > match.start("flt"):
            continue
        digits = match.end("num") - num_start
        if val[num_start] == "-":
            digits -= 1
        if digits > limit:
            return num_start
    return None


def _json_loads_exceeds_recursion(depth: int) -> bool:
    if depth <= 0:
        return False
    pad = depth - 1
    try:
        parsed = json.loads('{"a":' * pad + "{}" + "}" * pad)
        json.dumps(parsed, ensure_ascii=False)
    except RecursionError:
        return True
    return False


def _probe_json_recursion_depth(max_depth: int) -> int:
    """Find smallest depth <= max_depth that triggers RecursionError."""
    use_cache = (
        json.loads is _STDLIB_JSON_LOADS
        and json.dumps is _STDLIB_JSON_DUMPS
    )
    rec_limit = sys.getrecursionlimit() if use_cache else 0
    if use_cache:
        with _JSON_RECURSION_DEPTH_LOCK:
            cached = _JSON_RECURSION_DEPTH_CACHE.get(rec_limit)
        if cached is not None:
            return min(cached, max_depth)
    lo = 0
    hi = 1
    while hi < max_depth and not _json_loads_exceeds_recursion(hi):
        lo = hi
        hi = min(max_depth, hi * 2)
    if hi == max_depth and not _json_loads_exceeds_recursion(hi):
        return max_depth
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _json_loads_exceeds_recursion(mid):
            hi = mid
        else:
            lo = mid
    if use_cache:
        with _JSON_RECURSION_DEPTH_LOCK:
            if len(_JSON_RECURSION_DEPTH_CACHE) >= _JSON_RECURSION_CACHE_MAX:
                _JSON_RECURSION_DEPTH_CACHE.clear()
            _JSON_RECURSION_DEPTH_CACHE[rec_limit] = hi
    return hi


def _redact_embedded_text(
    val: str, vstart: int, scrubber: SecretScrubber
) -> tuple[str | None, int]:
    """Decode and redact a double-encoded JSON text literal at vstart."""
    str_match = _JSON_STRING_RE.match(val, vstart)
    if str_match is None:
        return None, vstart + 1
    vend = str_match.end()
    raw_str = val[vstart:vend]
    # Keep "\\u" out of the fast-path skip so \uXXXX-escaped keys still decode.
    if "connectionInfo" not in raw_str and "\\u" not in raw_str:
        # Retain the closing quote (vend - 1) so an immediately following
        # "connectionInfo" key is still visible after an unmatched quote.
        return None, max(vstart + 1, vend - 1)
    try:
        decoded = json.loads(raw_str)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None, vstart + 1
    if isinstance(decoded, str):
        redacted = _redact_json_text(decoded, scrubber)
        if redacted is not None:
            return json.dumps(redacted, ensure_ascii=False), vend
    # Retain the closing quote for the same unmatched-quote recovery reason.
    return None, max(vstart + 1, vend - 1)


def _redact_embedded_json(val: str, scrubber: SecretScrubber) -> str | None:
    out_parts: list[str] = []
    emit_pos = 0
    scan_pos = 0
    changed = False
    n = len(val)
    # Cache (end_pos, span_depth) per '{' and track the furthest syntax error
    # offset (fail_pos) plus active recursion ceiling to prevent quadratic
    # json.loads retries on nested invalid or over-deep JSON.
    span_cache: dict[int, tuple[int, int] | None] = {}
    fail_pos = -1
    recursion_fail_depth: int | None = None
    while scan_pos < n:
        match = _EMBEDDED_TARGET_RE.search(val, scan_pos)
        if match is None:
            break
        vstart = match.end() - 1
        if match.group("text") is not None:
            replacement, next_pos = _redact_embedded_text(
                val, vstart, scrubber
            )
            if replacement is not None:
                out_parts.append(val[emit_pos:vstart])
                out_parts.append(replacement)
                emit_pos = next_pos
                changed = True
            scan_pos = next_pos
            continue
        span = _scan_brace_span(val, vstart, span_cache)
        # Skip unclosed spans, spans straddling a prior syntax error (fail_pos),
        # and spans at or above the probed json.loads recursion ceiling.
        if (
            span is None
            or (vstart < fail_pos < span[0])
            or (
                recursion_fail_depth is not None
                and span[1] >= recursion_fail_depth
            )
        ):
            scan_pos = vstart + 1
            continue
        vend, depth = span
        try:
            conn_info = _loads_json_object_span(val, vstart, vend)
            if isinstance(conn_info, dict) and _redact_connection_tokens(
                {"connectionInfo": conn_info}, scrubber
            ):
                dumped: str | None = json.dumps(conn_info, ensure_ascii=False)
            else:
                dumped = None
        except json.JSONDecodeError as exc:
            # Record failure offset so enclosing wrappers skip re-parsing it.
            fail_pos = max(fail_pos, vstart + exc.pos)
            scan_pos = vstart + 1
            continue
        except ValueError:
            int_pos = _find_oversized_int_pos(val, vstart, vend)
            if int_pos is not None:
                fail_pos = max(fail_pos, int_pos)
            scan_pos = vstart + 1
            continue
        except RecursionError:
            if recursion_fail_depth is None:
                recursion_fail_depth = _probe_json_recursion_depth(depth)
            else:
                recursion_fail_depth = min(recursion_fail_depth, depth)
            scan_pos = vstart + 1
            continue
        if dumped is not None:
            out_parts.append(val[emit_pos:vstart])
            out_parts.append(dumped)
            emit_pos = vend
            changed = True
        scan_pos = vend
    if not changed:
        return None
    out_parts.append(val[emit_pos:])
    return "".join(out_parts)


def _redact_json_text(val: str, scrubber: SecretScrubber) -> str | None:
    """Parse JSON-encoded or prose-wrapped JSON text to redact tokens."""
    # Check "\\u" as well so \uXXXX-escaped "connectionInfo" keys are parsed.
    if "connectionInfo" not in val and "\\u" not in val:
        return None
    if val.lstrip().startswith(("{", "[")):
        try:
            nested = json.loads(val)
        except (json.JSONDecodeError, ValueError, RecursionError):
            pass
        else:
            if _redact_connection_tokens(nested, scrubber):
                try:
                    return json.dumps(nested, ensure_ascii=False)
                except RecursionError:
                    pass
            else:
                return None
    return _redact_embedded_json(val, scrubber)


def _redact_connection_tokens(obj: Any, scrubber: SecretScrubber) -> bool:
    """Register and structurally redact connectionInfo.token values.

    Only called when scrub_response=True so internal callers such as
    get_runtime_connection_info() (scrub_response=False) can still read the
    raw proxy token before registering it.
    """
    changed = False
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, list):
            stack.extend(cur)
            continue
        if not isinstance(cur, dict):
            continue
        conn_info = cur.get("connectionInfo")
        if isinstance(conn_info, dict):
            tok = conn_info.get("token")
            if isinstance(tok, str) and tok and tok != "[REDACTED]":
                scrubber.register_secret(tok)
                conn_info["token"] = "[REDACTED]"
                changed = True
        for key, val in cur.items():
            # Colab MCP embeds JSON-stringified runtime payloads in
            # content[].text; parse and redact them before returning
            # scrubbed 2xx responses.
            if key == "text" and isinstance(val, str):
                redacted = _redact_json_text(val, scrubber)
                if redacted is not None:
                    cur["text"] = redacted
                    changed = True
            elif isinstance(val, (dict, list)):
                stack.append(val)
    return changed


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
        connect_timeout_s: float = UPSTREAM_CONNECT_TIMEOUT_S,
        sse_keepalive_s: float = SSE_KEEPALIVE_INTERVAL_S,
    ) -> None:
        self._adc = adc
        self._scrubber = scrubber
        self._mcp_url = mcp_url
        self._token_url = token_url
        self._timeout_s = timeout_s
        self._connect_timeout_s = min(connect_timeout_s, timeout_s)
        self._sse_keepalive_s = sse_keepalive_s
        self._clock = clock
        self._pool_key, self._mcp_path = parse_pool_target(mcp_url)
        self._pool = HttpConnectionPool(
            max_per_host=MAX_IDLE_CONNECTIONS,
            max_hosts=1,
            idle_ttl_s=IDLE_CONNECTION_TTL_S,
            clock=clock,
            reject_after_close=True,
        )
        self._auth = AdcTokenCache(
            adc,
            scrubber,
            token_url=token_url,
            clock=clock,
            is_closed=self._pool.is_closed,
            register_active_conn=self._pool.register_active,
            discard_conn=self._pool.discard_active,
        )

    def _acquire_conn(
        self,
    ) -> tuple[http.client.HTTPConnection, str, bool]:
        if self._pool_key is not None:
            reused_conn = self._pool.acquire(self._pool_key)
            if reused_conn is not None:
                return reused_conn, self._mcp_path, True
        elif self._pool.is_closed():
            raise BrokerError("server_shutdown", "broker shutting down")
        conn, path = open_connection(self._mcp_url, self._connect_timeout_s)
        self._pool.register_active(conn)
        return conn, path, False

    def _release_conn(
        self, conn: http.client.HTTPConnection, reusable: bool
    ) -> None:
        if self._pool_key is not None:
            self._pool.release(self._pool_key, conn, reusable)
        else:
            self._pool.discard_active(conn)
            close_quietly(conn)

    def abort_active(self) -> None:
        """Shutdown and close all currently active upstream connections."""
        self._pool.abort_active()

    def close(self) -> None:
        """Close all idle pooled sockets and abort active upstream sockets."""
        self._pool.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _invalidate_access_token(self, failed_token: str) -> None:
        self._auth.invalidate_access_token(failed_token)

    def get_access_token(self) -> str:
        """Return a valid OAuth2 access token, refreshing when needed."""
        return self._auth.get_access_token()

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
        # Read up to 64 KiB before scrubbing so full PEM blocks or long
        # tokens are redacted cleanly before slicing the error detail.
        err_raw = resp.read(MAX_ERROR_READ_BYTES).decode(
            "utf-8", errors="replace"
        )
        detail = err_raw.strip()
        if not detail:
            detail = (
                "HTTP 401 (check colab_adc.json)"
                if resp.status == 401
                else f"HTTP {resp.status}"
            )
        msg = self._scrubber.scrub_text(detail)[:MAX_ERROR_DETAIL_CHARS]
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
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise BrokerError(
                    "upstream_error",
                    f"invalid Colab MCP JSON response: {exc}",
                ) from exc
        # Gate structural redaction and scrubbing on scrub_response=True so
        # get_runtime_connection_info() can pass scrub_response=False to read
        # and register the raw proxy token.
        if scrub_response:
            _redact_connection_tokens(parsed_obj, self._scrubber)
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
        *,
        sse_started: bool = False,
        deadline: float | None = None,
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
            redact_cb = (
                (lambda obj: _redact_connection_tokens(obj, self._scrubber))
                if scrub_response
                else None
            )
            st, hdrs, msg, trunc, dropped, stream_reusable = relay_sse(
                conn,
                resp,
                resp_hdrs,
                client_sock,
                on_sse_event,
                is_execute_code,
                timeout_s=self._timeout_s,
                keepalive_interval_s=self._sse_keepalive_s,
                already_started=sse_started,
                deadline=deadline,
                clock=self._clock,
                on_sse_start=on_sse_start,
                shutdown_event=shutdown_event,
                scrubber=self._scrubber if scrub_response else None,
                redact_payload=redact_cb,
            )
            return (st, hdrs, msg, trunc, dropped), stream_reusable, False

        parsed_obj, truncated = self._decode_buffered_response(
            resp, ctype, is_execute_code, scrub_response
        )
        reusable = is_reusable_response(conn, resp, resp_hdrs)
        return (
            (resp.status, resp_hdrs, parsed_obj, truncated, False),
            reusable,
            False,
        )

    def _wait_before_response(
        self,
        conn: http.client.HTTPConnection,
        client_sock: socket.socket | None,
        on_sse_event: Callable[[bytes], None] | None,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        shutdown_event: threading.Event | None,
        deadline: float,
        sse_started: bool,
    ) -> tuple[bool, bool, bytes]:
        if on_sse_event is None:
            return False, sse_started, b""
        dropped, sse_started, prefetched = wait_for_upstream_response(
            conn.sock,
            client_sock,
            on_sse_event,
            timeout_s=self._timeout_s,
            keepalive_interval_s=self._sse_keepalive_s,
            clock=self._clock,
            on_sse_start=on_sse_start,
            shutdown_event=shutdown_event,
            already_started=sse_started,
            deadline=deadline,
        )
        if not dropped and conn.sock is not None:
            conn.sock.settimeout(max(0.1, deadline - self._clock()))
        return dropped, sse_started, prefetched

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
        sse_started = False
        overall_deadline = self._clock() + self._timeout_s
        abort_gen = self._pool.abort_generation
        while True:
            token = self.get_access_token()
            conn, path, reused = self._acquire_conn()
            hdrs = self._build_jsonrpc_headers(token, request_id, session_id)
            reusable = False
            wrote_request = False
            resp: http.client.HTTPResponse | None = None
            try:
                if reused:
                    if conn.sock is not None:
                        conn.sock.settimeout(self._timeout_s)
                else:
                    connect_with_read_timeout(conn, self._timeout_s)
                conn.request("POST", path, body=body, headers=hdrs)
                wrote_request = True
                dropped, sse_started, prefetched = self._wait_before_response(
                    conn,
                    client_sock,
                    on_sse_event,
                    on_sse_start,
                    shutdown_event,
                    overall_deadline,
                    sse_started,
                )
                if dropped:
                    return 0, {}, None, False, True
                resp = getresponse_with_prefix(conn, prefetched)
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
                    sse_started=sse_started,
                    deadline=overall_deadline,
                )
                if retry_auth:
                    auth_retried = True
                    resp = None
                    continue
                assert result is not None
                return result
            except STALE_SOCKET_ERRORS as exc:
                if not self._pool.was_aborted(
                    abort_gen
                ) and _can_retry_stale(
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
                can_pool = reusable and not self._pool.was_aborted(abort_gen)
                self._release_conn(conn, can_pool)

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
            msg = self._scrubber.scrub_text(json.dumps(res))[:300]
            raise BrokerError(
                "runtime_not_found",
                f"get_runtime failed for '{runtime_id}': {msg}",
            )
        info = _extract_runtime_info(res)
        url, token = _parse_connection_info(info, runtime_id)
        self._scrubber.register_secret(token)
        try:
            parse_http_url(url, scheme_label="runtime scheme")
        except BrokerError as exc:
            raise BrokerError(
                exc.error_class,
                self._scrubber.scrub_text(exc.message),
                exc.http_status,
            ) from exc
        return url, token
