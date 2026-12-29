"""Thin Streamable HTTP adapter for colaboratory.googleapis.com/mcp."""

from __future__ import annotations

import http.client
import json
import selectors
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .config import BrokerError, ColabAdcConfig
from .scrub import SecretScrubber

COLAB_MCP_URL = "https://colaboratory.googleapis.com/mcp"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
OUTPUT_CAP_BYTES = 65536
UPSTREAM_TIMEOUT_S = 660
TOKEN_SKEW_S = 300.0
_EXECUTE_TEXT_FIELDS = ("stdout", "stderr", "result")


def _truncate_utf8_bytes(raw: bytes, length: int) -> str:
    return raw[:length].decode("utf-8", errors="replace")


def truncate_text(text: str, cap: int = OUTPUT_CAP_BYTES) -> tuple[str, bool]:
    """Truncate UTF-8 text to head + marker + tail within cap bytes."""
    raw = text.encode("utf-8")
    if len(raw) <= cap:
        return text, False
    omitted = len(raw) - cap
    marker = f"\n...[truncated {omitted} bytes]...\n"
    marker_b = marker.encode("utf-8")
    if len(marker_b) >= cap:
        return marker[:cap], True
    remain = cap - len(marker_b)
    head_len = remain // 2
    tail_len = remain - head_len
    head = raw[:head_len].decode("utf-8", errors="replace")
    tail = raw[-tail_len:].decode("utf-8", errors="replace") if tail_len else ""
    # Recompute exact omitted byte count for head/tail boundary accuracy.
    actual_omitted = max(0, len(raw) - head_len - tail_len)
    marker = f"\n...[truncated {actual_omitted} bytes]...\n"
    result = head + marker + tail
    while len(result.encode("utf-8")) > cap and tail_len > 0:
        tail_len = max(0, tail_len - 16)
        tail = (
            raw[-tail_len:].decode("utf-8", errors="replace")
            if tail_len
            else ""
        )
        result = head + marker + tail
    return result, True


def truncate_execute_code_message(
    msg: dict[str, Any], cap: int = OUTPUT_CAP_BYTES
) -> tuple[dict[str, Any], bool]:
    """Truncate execute_code stdout/stderr/result in structured & text views."""
    res = msg.get("result")
    if not isinstance(res, dict):
        return msg, False
    changed = False
    out = dict(msg)
    out_res = dict(res)

    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        new_sc = dict(sc)
        for field in _EXECUTE_TEXT_FIELDS:
            val = sc.get(field)
            if isinstance(val, str):
                trunc, did = truncate_text(val, cap)
                if did:
                    new_sc[field] = trunc
                    changed = True
        if changed:
            out_res["structuredContent"] = new_sc

    content = res.get("content")
    if isinstance(content, list):
        new_content: list[Any] = []
        for item in content:
            if not (isinstance(item, dict) and item.get("type") == "text"):
                new_content.append(item)
                continue
            txt = item.get("text")
            if not isinstance(txt, str):
                new_content.append(item)
                continue
            new_item = dict(item)
            try:
                parsed = json.loads(txt)
            except json.JSONDecodeError:
                trunc, did = truncate_text(txt, cap)
                if did:
                    new_item["text"] = trunc
                    changed = True
                new_content.append(new_item)
                continue
            if isinstance(parsed, dict):
                item_changed = False
                for field in _EXECUTE_TEXT_FIELDS:
                    val = parsed.get(field)
                    if isinstance(val, str):
                        trunc, did = truncate_text(val, cap)
                        if did:
                            parsed[field] = trunc
                            item_changed = True
                            changed = True
                if item_changed:
                    new_item["text"] = json.dumps(parsed, ensure_ascii=False)
            new_content.append(new_item)
        out_res["content"] = new_content

    if changed:
        out["result"] = out_res
        return out, True
    return msg, False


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


def _open_conn(
    url: str, timeout: float
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        return (
            http.client.HTTPSConnection(
                host, port or 443, timeout=timeout, context=ctx
            ),
            path,
        )
    if parsed.scheme == "http":
        return (
            http.client.HTTPConnection(host, port or 80, timeout=timeout),
            path,
        )
    raise BrokerError("upstream_error", f"unsupported scheme: {parsed.scheme}")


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


def _fp_has_buffered(
    resp: http.client.HTTPResponse, up_sock: socket.socket | None
) -> bool:
    # selectors only sees OS socket readiness and misses bytes already
    # buffered in TLS (pending) or http.client's reader (fp.peek).
    if up_sock is None:
        return False
    pending = getattr(up_sock, "pending", None)
    if pending is not None:
        try:
            if pending() > 0:
                return True
        except OSError:
            return False
    fp = resp.fp
    peek = getattr(fp, "peek", None)
    if peek is None:
        return False
    orig = up_sock.gettimeout()
    up_sock.setblocking(False)
    try:
        return bool(peek(1))
    except (BlockingIOError, ssl.SSLWantReadError, OSError):
        return False
    finally:
        up_sock.settimeout(orig)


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
        self._refresh_event: threading.Event | None = None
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
        req = urllib.request.Request(
            self._token_url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (
            urllib.error.HTTPError, urllib.error.URLError, OSError
        ) as exc:
            msg = self._scrubber.scrub_text(str(exc))
            raise BrokerError("auth_error", f"ADC refresh failed: {msg}")
        except json.JSONDecodeError as exc:
            raise BrokerError("auth_error", f"bad token JSON: {exc}")
        if not isinstance(data, dict):
            raise BrokerError("auth_error", "ADC response must be JSON object")
        token = data.get("access_token")
        raw_expires = data.get("expires_in", 3600)
        if not isinstance(token, str) or not token:
            raise BrokerError("auth_error", "ADC response missing token")
        if isinstance(raw_expires, bool):
            raise BrokerError("auth_error", "invalid ADC expires_in")
        try:
            expires_in = float(raw_expires)
        except (TypeError, ValueError) as exc:
            raise BrokerError("auth_error", "invalid ADC expires_in") from exc
        return token, expires_in

    def _invalidate_access_token(self, failed_token: str) -> None:
        with self._token_lock:
            if self._access_token == failed_token:
                self._access_token = ""
                self._expires_at = 0.0

    def get_access_token(self) -> str:
        while True:
            with self._token_lock:
                now = self._clock()
                if (
                    self._access_token
                    and now < (self._expires_at - TOKEN_SKEW_S)
                ):
                    return self._access_token
                if self._refresh_event is not None:
                    wait_event = self._refresh_event
                    is_leader = False
                else:
                    wait_event = threading.Event()
                    self._refresh_event = wait_event
                    is_leader = True
            if not is_leader:
                wait_event.wait()
                continue
            try:
                token, expires_in = self._fetch_access_token()
                self._scrubber.register_secret(token)
                with self._token_lock:
                    self._access_token = token
                    self._expires_at = self._clock() + expires_in
                return token
            finally:
                with self._token_lock:
                    if self._refresh_event is wait_event:
                        self._refresh_event = None
                wait_event.set()

    def forward_jsonrpc(
        self,
        payload: dict[str, Any],
        request_id: str,
        session_id: str | None = None,
        client_sock: socket.socket | None = None,
        on_sse_event: Callable[[bytes], None] | None = None,
        is_execute_code: bool = False,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        """Forward a JSON-RPC request upstream.

        Returns (status, resp_headers, json_body_or_None, truncated,
        client_disconnected).
        """
        body = json.dumps(payload).encode("utf-8")
        for attempt in range(2):
            token = self.get_access_token()
            conn, path = _open_conn(self._mcp_url, self._timeout_s)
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
                        conn, resp, resp_hdrs, client_sock, on_sse_event,
                        is_execute_code,
                    )

                raw = resp.read()
                if "text/event-stream" in ctype:
                    events = _parse_sse_events(raw)
                    parsed_obj = events[-1] if events else {}
                else:
                    text = raw.decode("utf-8", errors="replace").strip()
                    parsed_obj = json.loads(text) if text else {}
                truncated = False
                if is_execute_code and isinstance(parsed_obj, dict):
                    parsed_obj, truncated = truncate_execute_code_message(
                        parsed_obj
                    )
                return resp.status, resp_hdrs, parsed_obj, truncated, False
            except (socket.timeout, TimeoutError) as exc:
                raise BrokerError("upstream_timeout", str(exc)) from exc
            except (OSError, http.client.HTTPException) as exc:
                msg = self._scrubber.scrub_text(str(exc))
                raise BrokerError("upstream_error", msg) from exc
            finally:
                conn.close()
        raise BrokerError("token_expired", "HTTP 401", 401)

    def _relay_sse(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        resp_hdrs: dict[str, str],
        client_sock: socket.socket | None,
        on_sse_event: Callable[[bytes], None],
        is_execute_code: bool,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, bool, bool]:
        up_sock = _response_socket(conn, resp)
        if up_sock is not None:
            up_sock.settimeout(self._timeout_s)
        buf = b""
        last_msg: dict[str, Any] | None = None
        any_truncated = False
        sel = selectors.DefaultSelector()
        try:
            if up_sock is not None:
                sel.register(up_sock, selectors.EVENT_READ, "up")
            if client_sock is not None:
                sel.register(client_sock, selectors.EVENT_READ, "client")

            deadline = self._clock() + self._timeout_s
            while True:
                if self._clock() >= deadline:
                    raise BrokerError(
                        "upstream_timeout", "SSE relay deadline exceeded"
                    )
                if (
                    client_sock is not None
                    and _client_disconnected(client_sock)
                ):
                    return (
                        resp.status, resp_hdrs, last_msg, any_truncated, True
                    )
                need_select = not _fp_has_buffered(resp, up_sock)
                if need_select and sel.get_map():
                    ready = sel.select(timeout=1.0)
                    up_ready = False
                    for key, _ in ready:
                        if key.data == "client":
                            if (
                                client_sock is not None
                                and _client_disconnected(client_sock)
                            ):
                                return (
                                    resp.status,
                                    resp_hdrs,
                                    last_msg,
                                    any_truncated,
                                    True,
                                )
                        elif key.data == "up":
                            up_ready = True
                    if not up_ready:
                        continue
                chunk = (
                    resp.read1(4096)
                    if hasattr(resp, "read1")
                    else resp.read(4096)
                )
                if not chunk:
                    break
                buf += chunk.replace(b"\r\n", b"\n")
                while b"\n\n" in buf:
                    frame, buf = buf.split(b"\n\n", 1)
                    out_frame, msg, did_trunc = _process_sse_frame(
                        frame, is_execute_code
                    )
                    if msg is not None:
                        last_msg = msg
                    if did_trunc:
                        any_truncated = True
                    try:
                        on_sse_event(out_frame + b"\n\n")
                    except OSError:
                        return (
                            resp.status,
                            resp_hdrs,
                            last_msg,
                            any_truncated,
                            True,
                        )
            if buf.strip():
                out_frame, msg, did_trunc = _process_sse_frame(
                    buf, is_execute_code
                )
                if msg is not None:
                    last_msg = msg
                if did_trunc:
                    any_truncated = True
                try:
                    on_sse_event(out_frame + b"\n\n")
                except OSError:
                    return (
                        resp.status, resp_hdrs, last_msg, any_truncated, True
                    )
            return resp.status, resp_hdrs, last_msg, any_truncated, False
        finally:
            sel.close()
            resp.close()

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
            raise BrokerError("upstream_error", "invalid get_runtime response")
        res = body.get("result")
        if not isinstance(res, dict) or res.get("isError"):
            msg = self._scrubber.scrub_text(json.dumps(res)[:300])
            raise BrokerError("runtime_not_found", msg)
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
            raise BrokerError("upstream_error", "missing connectionInfo")
        url = conn_info.get("url")
        token = conn_info.get("token")
        if not (
            isinstance(url, str) and url and isinstance(token, str) and token
        ):
            raise BrokerError("upstream_error", "incomplete connectionInfo")
        self._scrubber.register_secret(token)
        return url, token


def _parse_sse_events(raw: bytes) -> list[dict[str, Any]]:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for line in text.split("\n") + [""]:
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif line == "" and data_lines:
            joined = "\n".join(data_lines).strip()
            data_lines = []
            if joined:
                try:
                    parsed = json.loads(joined)
                    if isinstance(parsed, dict):
                        events.append(parsed)
                except json.JSONDecodeError:
                    continue
    return events


def _process_sse_frame(
    frame: bytes, is_execute_code: bool
) -> tuple[bytes, dict[str, Any] | None, bool]:
    text = frame.decode("utf-8", errors="replace")
    lines = text.split("\n")
    other_lines: list[str] = []
    data_lines: list[str] = []
    for line in lines:
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        else:
            other_lines.append(line)
    if not data_lines:
        return frame, None, False
    payload_str = "\n".join(data_lines).strip()
    try:
        parsed = json.loads(payload_str)
    except json.JSONDecodeError:
        return frame, None, False
    if not isinstance(parsed, dict):
        return frame, None, False
    did_trunc = False
    if is_execute_code and "result" in parsed:
        parsed, did_trunc = truncate_execute_code_message(parsed)
        if did_trunc:
            rebuilt = other_lines + [
                f"data: {json.dumps(parsed, ensure_ascii=False)}"
            ]
            return "\n".join(rebuilt).encode("utf-8"), parsed, True
    return frame, parsed, False
