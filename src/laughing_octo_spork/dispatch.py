"""Transport-independent JSON-RPC 2.0 dispatch and two-phase audit logic."""

from __future__ import annotations

import collections
import json
import math
import socket
import sys
import threading
import time
from typing import Any, Callable

from . import __version__
from .audit import AuditLogger, AuditWriteError
from .config import AppConfig, BrokerError
from .http_transport import is_safe_header_value
from .scrub import SecretScrubber
from .sse_relay import SSE_KEEPALIVE_FRAME
from .tools import (
    CUSTOM_TOOLS,
    CUSTOM_TOOL_SPEC_MAP,
    FAIL_CLOSED_TOOLS,
    UNBLOCKED_TOOLS,
    ProviderAdapters,
    ToolContext,
    rate_bucket_for,
    validate_tool_schema,
)
from .upstream_colab import UpstreamColabClient

PROTOCOL_VERSION = "2025-03-26"
EXECUTE_CONCURRENCY = 2
CONTROL_CONCURRENCY = 4
RATE_WINDOW_S = 60.0
RATE_LIMITS: dict[str, int] = {
    "runtime_create": 4,
    "token_inject": 10,
    "s3_presign": 30,
    "s3_list": 60,
}
SUPPORTED_METHODS = ("initialize", "ping", "tools/list", "tools/call")


class RateLimiter:
    """In-memory sliding 60-second window rate limiter."""

    def __init__(
        self,
        limits: dict[str, int] | None = None,
        window_s: float = RATE_WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limits = dict(RATE_LIMITS if limits is None else limits)
        self._window_s = window_s
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[str, collections.deque[float]] = {
            k: collections.deque() for k in self._limits
        }

    @property
    def window_s(self) -> float:
        return self._window_s

    def limit_for(self, bucket: str) -> int | None:
        return self._limits.get(bucket)

    def allow(self, bucket: str) -> bool:
        limit = self._limits.get(bucket)
        if limit is None:
            return True
        now = self._clock()
        cutoff = now - self._window_s
        with self._lock:
            dq = self._hits[bucket]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True


def _jsonrpc_error(
    rpc_id: Any, code: int, message: str
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": code, "message": message},
    }


class PreSerializedJson(dict[str, Any]):
    """Dict response carrying pre-serialized UTF-8 JSON bytes."""

    def __init__(
        self,
        mapping: dict[str, Any],
        json_bytes: bytes | None = None,
    ) -> None:
        super().__init__(mapping)
        self.json_bytes = json_bytes


def _mcp_tool_ok(
    payload: dict[str, Any],
    serialized_text: str | None = None,
) -> dict[str, Any]:
    text = (
        serialized_text
        if serialized_text is not None
        else json.dumps(payload, ensure_ascii=False)
    )
    return {
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": payload,
    }


def _mcp_tool_error(
    err: BrokerError,
    scrubber: SecretScrubber,
    audit_degraded: bool = False,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "error_class": err.error_class,
        "http_status": err.http_status,
        "message": scrubber.scrub_text(err.message),
    }
    if audit_degraded:
        body["audit_degraded"] = True
    return {
        "isError": True,
        "content": [{"type": "text", "text": json.dumps(body)}],
        "structuredContent": body,
    }


def _extract_ids(args: dict[str, Any]) -> tuple[str | None, str | None]:
    rt_id = args.get("runtime_id") or args.get("runtime")
    rt_str = str(rt_id) if isinstance(rt_id, str) else None
    ex_id = args.get("executionId")
    ex_str = str(ex_id) if isinstance(ex_id, str) else None
    return rt_str, ex_str


class BrokerApp:
    """Shared state, JSON-RPC dispatch, and tools for laughing-octo-spork."""

    def __init__(
        self,
        config: AppConfig,
        scrubber: SecretScrubber | None = None,
        audit: AuditLogger | None = None,
        upstream: UpstreamColabClient | None = None,
        rate_limiter: RateLimiter | None = None,
        gcp_token_uri_override: str | None = None,
        github_api_base: str = "https://api.github.com",
        s3_endpoint_override: str | None = None,
        providers: ProviderAdapters | None = None,
    ) -> None:
        self.config = config
        self.scrubber = scrubber or SecretScrubber()
        self._register_static_secrets(config)
        self.audit = audit or AuditLogger(config.state_dir, self.scrubber)
        self.upstream = upstream or UpstreamColabClient(
            config.colab_adc, self.scrubber
        )
        self.rate_limiter = rate_limiter or RateLimiter()
        self.providers = providers or ProviderAdapters()
        self.execute_sem = threading.BoundedSemaphore(EXECUTE_CONCURRENCY)
        self.control_sem = threading.BoundedSemaphore(CONTROL_CONCURRENCY)
        self.shutdown_event = threading.Event()
        self.started_at = time.monotonic()
        self.gcp_token_uri_override = gcp_token_uri_override
        self.github_api_base = github_api_base
        self.s3_endpoint_override = s3_endpoint_override

    def _register_static_secrets(self, config: AppConfig) -> None:
        self.scrubber.register_static_secret(config.colab_adc.client_secret)
        self.scrubber.register_static_secret(config.colab_adc.refresh_token)
        if config.s3 is not None:
            self.scrubber.register_static_secret(
                config.s3.secret_access_key
            )
        if config.gcp_sa is not None:
            self.scrubber.register_static_secret(config.gcp_sa.private_key_pem)
        if config.github_app is not None:
            self.scrubber.register_static_secret(
                config.github_app.private_key_pem
            )

    def healthz(self) -> tuple[int, dict[str, Any]]:
        audit_degraded = self.audit.degraded
        audit_ok = self.audit.is_writable()
        colab_status = "configured" if self.config.colab_adc else "error"
        providers = {
            "colab": colab_status,
            "gcp": "configured" if self.config.gcp_sa else "unconfigured",
            "github": (
                "configured" if self.config.github_app else "unconfigured"
            ),
            "s3": "configured" if self.config.s3 else "unconfigured",
        }
        ok = (
            (colab_status == "configured")
            and audit_ok
            and not audit_degraded
        )
        body = {
            "ok": ok,
            "providers": providers,
            "audit_log_writable": audit_ok,
            "audit_degraded": audit_degraded,
            "uptime_s": int(time.monotonic() - self.started_at),
        }
        return (200 if ok else 503), body

    def _tool_context(self) -> ToolContext:
        return ToolContext(
            config=self.config,
            scrubber=self.scrubber,
            audit=self.audit,
            upstream=self.upstream,
            providers=self.providers,
            gcp_token_uri_override=self.gcp_token_uri_override,
            github_api_base=self.github_api_base,
            s3_endpoint_override=self.s3_endpoint_override,
        )

    def _audit_record(
        self,
        request_id: str,
        tool: str,
        phase: str,
        status: str,
        duration_ms: int | None = None,
        runtime_id: str | None = None,
        execution_id: str | None = None,
        error_class: str | None = None,
        upstream_status: int | None = None,
        bytes_in: int = 0,
        bytes_out: int = 0,
        truncated: bool = False,
        summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "request_id": request_id,
            "tool": tool,
            "phase": phase,
            "duration_ms": duration_ms,
            "runtime_id": runtime_id,
            "execution_id": execution_id,
            "status": status,
            "error_class": error_class,
            "upstream_status": upstream_status,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "truncated": truncated,
            "summary": summary or {},
        }

    def _write_preflight(self, record: dict[str, Any], tool: str) -> None:
        try:
            self.audit.write_event(record)
        except AuditWriteError as exc:
            sys.stderr.write(
                f"laughing-octo-spork audit preflight error ({tool}): {exc}\n"
            )
            if tool in FAIL_CLOSED_TOOLS:
                raise BrokerError(
                    "audit_write_failed",
                    f"pre-flight audit write failed for '{tool}'; "
                    "check host audit log permissions and disk space",
                ) from exc

    def _write_completed(self, record: dict[str, Any], tool: str) -> bool:
        try:
            self.audit.write_event(record)
            return False
        except AuditWriteError as exc:
            sys.stderr.write(
                f"laughing-octo-spork audit complete error ({tool}): {exc}\n"
            )
            return True

    def _acquire_lane(self, tool: str) -> threading.BoundedSemaphore | None:
        if tool in UNBLOCKED_TOOLS:
            return None
        is_exec = tool == "execute_code"
        sem = self.execute_sem if is_exec else self.control_sem
        cap = EXECUTE_CONCURRENCY if is_exec else CONTROL_CONCURRENCY
        if not sem.acquire(blocking=False):
            raise BrokerError(
                "quota_exceeded",
                f"concurrency lane full for '{tool}' (limit {cap}); "
                "retry shortly",
            )
        return sem

    def _check_preconditions(
        self, tool: str, args: dict[str, Any]
    ) -> threading.BoundedSemaphore | None:
        if (
            tool == "execute_code"
            and args.get("session") is not None
            and args.get("runtime") is not None
        ):
            raise BrokerError(
                "policy_rejected",
                "execute_code requires at most one of 'session' or "
                "'runtime', not both",
            )
        spec = CUSTOM_TOOL_SPEC_MAP.get(tool)
        if spec is not None and spec.precheck is not None:
            spec.precheck(self.config, args)
        # Acquire the concurrency lane before checking the rate limiter (and
        # release it if rate-limited) so lane-full rejections do not consume
        # rate-limit quota.
        sem = self._acquire_lane(tool)
        bucket = rate_bucket_for(tool)
        if bucket and not self.rate_limiter.allow(bucket):
            if sem is not None:
                sem.release()
            lim = self.rate_limiter.limit_for(bucket)
            win = int(self.rate_limiter.window_s)
            raise BrokerError(
                "quota_exceeded",
                f"rate limit exceeded for '{bucket}' "
                f"({lim} requests per {win}s); retry later",
            )
        return sem

    def _initial_summary(
        self, tool: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        spec = CUSTOM_TOOL_SPEC_MAP.get(tool)
        if spec is not None and spec.initial_summary is not None:
            return spec.initial_summary(args)
        return {}

    def dispatch_jsonrpc(
        self,
        msg: Any,
        request_id: str,
        session_id: str | None = None,
        bytes_in: int = 0,
        client_sock: socket.socket | None = None,
        on_sse_start: Callable[[dict[str, str]], None] | None = None,
        on_sse_event: Callable[[bytes], None] | None = None,
    ) -> tuple[int, dict[str, Any] | None, dict[str, str]]:
        """Route a decoded JSON-RPC 2.0 message.

        Returns (http_status, json_body_or_None, extra_response_headers).
        """
        early, rpc_id, method, params = _parse_jsonrpc_envelope(msg)
        if early is not None:
            return early

        if method == "initialize":
            return (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "serverInfo": {
                            "name": "laughing-octo-spork",
                            "version": __version__,
                        },
                        "capabilities": {"tools": {}},
                    },
                },
                {},
            )
        if method == "ping":
            return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {}}, {}
        if method == "tools/list":
            body, up_hdrs = self.handle_tools_list(
                rpc_id, request_id, session_id
            )
            return 200, body, _session_header(up_hdrs)
        if method == "tools/call":
            return self._dispatch_tool_call(
                rpc_id=rpc_id,
                params=params,
                request_id=request_id,
                session_id=session_id,
                bytes_in=bytes_in,
                client_sock=client_sock,
                on_sse_start=on_sse_start,
                on_sse_event=on_sse_event,
            )
        supported = ", ".join(SUPPORTED_METHODS)
        return (
            200,
            _jsonrpc_error(
                rpc_id,
                -32601,
                f"unknown method '{method}'; supported methods: {supported}",
            ),
            {},
        )

    def _dispatch_tool_call(
        self,
        rpc_id: Any,
        params: Any,
        request_id: str,
        session_id: str | None,
        bytes_in: int,
        client_sock: socket.socket | None,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        on_sse_event: Callable[[bytes], None] | None,
    ) -> tuple[int, dict[str, Any] | None, dict[str, str]]:
        if not isinstance(params, dict):
            return (
                200,
                _jsonrpc_error(
                    rpc_id,
                    -32602,
                    "params must be a JSON object with 'name' and 'arguments'",
                ),
                {},
            )
        tname = params.get("name")
        targs = params.get("arguments", {})
        if not isinstance(tname, str) or not tname:
            return (
                200,
                _jsonrpc_error(
                    rpc_id,
                    -32602,
                    "missing required string field 'params.name'",
                ),
                {},
            )
        if tname in CUSTOM_TOOL_SPEC_MAP:
            err_msg = validate_tool_schema(tname, targs)
            if err_msg is not None:
                return 200, _jsonrpc_error(rpc_id, -32602, err_msg), {}
        elif not isinstance(targs, dict):
            return (
                200,
                _jsonrpc_error(
                    rpc_id,
                    -32602,
                    "params.arguments must be a JSON object",
                ),
                {},
            )
        body_opt, up_hdrs = self.handle_tool_call(
            rpc_id=rpc_id,
            tool=tname,
            args=targs,
            request_id=request_id,
            session_id=session_id,
            bytes_in=bytes_in,
            client_sock=client_sock,
            on_sse_start=on_sse_start,
            on_sse_event=on_sse_event,
        )
        return 200, body_opt, _session_header(up_hdrs)

    def handle_tools_list(
        self, rpc_id: Any, request_id: str, session_id: str | None
    ) -> tuple[dict[str, Any], dict[str, str]]:
        sem = self.control_sem
        if not sem.acquire(blocking=False):
            return (
                _jsonrpc_error(
                    rpc_id,
                    -32603,
                    f"control lane full (limit {CONTROL_CONCURRENCY}); "
                    "retry shortly",
                ),
                {},
            )
        try:
            _, resp_hdrs, body, _, _ = self.upstream.forward_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "method": "tools/list",
                    "params": {},
                },
                request_id=request_id,
                session_id=session_id,
            )
        except BrokerError as exc:
            return (
                _jsonrpc_error(
                    rpc_id, -32603, self.scrubber.scrub_text(exc.message)
                ),
                {},
            )
        except Exception as exc:
            msg = self.scrubber.scrub_text(str(exc))
            return (
                _jsonrpc_error(rpc_id, -32603, f"internal error: {msg}"),
                {},
            )
        finally:
            sem.release()
        if isinstance(body, dict) and body.get("error") is not None:
            raw_err = body["error"]
            if isinstance(raw_err, dict):
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": self.scrubber.scrub_obj(raw_err),
                    },
                    resp_hdrs,
                )
            return (
                _jsonrpc_error(
                    rpc_id,
                    -32603,
                    self.scrubber.scrub_text(str(raw_err)),
                ),
                resp_hdrs,
            )
        upstream_tools: list[Any] = []
        if isinstance(body, dict):
            res = body.get("result")
            if isinstance(res, dict) and isinstance(res.get("tools"), list):
                upstream_tools = list(res["tools"])
        return (
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"tools": upstream_tools + CUSTOM_TOOLS},
            },
            resp_hdrs,
        )

    def _execute_custom(
        self,
        rpc_id: Any,
        tool: str,
        args: dict[str, Any],
        request_id: str,
        t0: float,
        rt_str: str | None,
        ex_str: str | None,
        bytes_in: int,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        spec = CUSTOM_TOOL_SPEC_MAP[tool]
        payload, audit_summary = spec.handler(
            self._tool_context(), args, request_id
        )
        dur_ms = int((time.monotonic() - t0) * 1000)
        payload_text = json.dumps(payload, ensure_ascii=False)
        bytes_out = len(payload_text.encode("utf-8"))
        degraded = self._write_completed(
            self._audit_record(
                request_id=request_id,
                tool=tool,
                phase="completed",
                status="ok",
                duration_ms=dur_ms,
                runtime_id=rt_str,
                execution_id=ex_str,
                bytes_in=bytes_in,
                bytes_out=bytes_out,
                summary=audit_summary,
            ),
            tool,
        )
        serialized_text: str | None = payload_text
        if degraded and isinstance(payload, dict):
            payload = dict(payload)
            payload["audit_degraded"] = True
            serialized_text = None
        return (
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": _mcp_tool_ok(
                    payload, serialized_text=serialized_text
                ),
            },
            {},
        )

    def _execute_upstream(
        self,
        rpc_id: Any,
        tool: str,
        args: dict[str, Any],
        request_id: str,
        session_id: str | None,
        t0: float,
        rt_str: str | None,
        ex_str: str | None,
        bytes_in: int,
        client_sock: socket.socket | None,
        on_sse_start: Callable[[dict[str, str]], None] | None,
        on_sse_event: Callable[[bytes], None] | None,
    ) -> tuple[dict[str, Any] | None, dict[str, str]]:
        req_payload = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        }
        sse_started = False
        sse_relayed = False

        def _start_sse(hdrs: dict[str, str]) -> None:
            nonlocal sse_started
            if not sse_started and on_sse_start is not None:
                on_sse_start(hdrs)
                sse_started = True

        def _emit_sse(data: bytes) -> None:
            nonlocal sse_relayed
            # Exclude keepalives from sse_relayed so a delayed non-SSE JSON
            # response body still returns below if upstream never streams SSE.
            if data != SSE_KEEPALIVE_FRAME:
                sse_relayed = True
            assert on_sse_event is not None
            on_sse_event(data)

        use_sse = on_sse_event is not None and tool == "execute_code"
        up_status, resp_hdrs, body, trunc, dropped = (
            self.upstream.forward_jsonrpc(
                req_payload,
                request_id=request_id,
                session_id=session_id,
                client_sock=client_sock if use_sse else None,
                on_sse_event=_emit_sse if use_sse else None,
                is_execute_code=(tool == "execute_code"),
                on_sse_start=_start_sse if use_sse else None,
                shutdown_event=self.shutdown_event,
            )
        )
        dur_ms = int((time.monotonic() - t0) * 1000)
        raw_bytes: bytes | None = None
        if isinstance(body, dict):
            raw_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            out_bytes = len(raw_bytes)
        elif body is not None:
            out_bytes = len(
                json.dumps(body, ensure_ascii=False).encode("utf-8")
            )
        else:
            out_bytes = 0
        is_up_err = _is_upstream_error_body(body)
        degraded = self._write_completed(
            self._audit_record(
                request_id=request_id,
                tool=tool,
                phase="completed",
                status="error" if is_up_err else "ok",
                duration_ms=dur_ms,
                runtime_id=rt_str,
                execution_id=ex_str,
                error_class="upstream_error" if is_up_err else None,
                upstream_status=up_status,
                bytes_in=bytes_in,
                bytes_out=out_bytes,
                truncated=trunc,
                summary={"client_disconnected": dropped} if dropped else {},
            ),
            tool,
        )
        if sse_relayed or dropped:
            return None, resp_hdrs
        resp_obj: dict[str, Any] = (
            body
            if isinstance(body, dict)
            else {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
        )
        if degraded:
            _mark_audit_degraded(resp_obj)
            return resp_obj, resp_hdrs
        if raw_bytes is not None:
            return PreSerializedJson(resp_obj, json_bytes=raw_bytes), resp_hdrs
        return resp_obj, resp_hdrs

    def _finish_error(
        self,
        rpc_id: Any,
        tool: str,
        err: BrokerError,
        preflight_written: bool,
        request_id: str,
        t0: float,
        rt_str: str | None,
        ex_str: str | None,
        bytes_in: int,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        dur_ms = int((time.monotonic() - t0) * 1000)
        degraded = False
        if preflight_written and err.error_class != "audit_write_failed":
            degraded = self._write_completed(
                self._audit_record(
                    request_id=request_id,
                    tool=tool,
                    phase="completed",
                    status="error",
                    duration_ms=dur_ms,
                    runtime_id=rt_str,
                    execution_id=ex_str,
                    error_class=err.error_class,
                    upstream_status=err.http_status,
                    bytes_in=bytes_in,
                    summary=err.audit_summary or {},
                ),
                tool,
            )
        return (
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": _mcp_tool_error(err, self.scrubber, degraded),
            },
            {},
        )

    def handle_tool_call(
        self,
        rpc_id: Any,
        tool: str,
        args: dict[str, Any],
        request_id: str,
        session_id: str | None,
        bytes_in: int,
        client_sock: socket.socket | None = None,
        on_sse_start: Callable[[dict[str, str]], None] | None = None,
        on_sse_event: Callable[[bytes], None] | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, str]]:
        """Dispatch tools/call with validation, lanes, and 2-phase audit."""
        t0 = time.monotonic()
        rt_str, ex_str = _extract_ids(args)
        sem: threading.BoundedSemaphore | None = None
        preflight_written = False
        try:
            sem = self._check_preconditions(tool, args)
            preflight_rec = self._audit_record(
                request_id=request_id,
                tool=tool,
                phase="started",
                status="pending",
                runtime_id=rt_str,
                execution_id=ex_str,
                bytes_in=bytes_in,
                summary=self._initial_summary(tool, args),
            )
            self._write_preflight(preflight_rec, tool)
            preflight_written = True

            if tool in CUSTOM_TOOL_SPEC_MAP:
                return self._execute_custom(
                    rpc_id, tool, args, request_id, t0, rt_str, ex_str, bytes_in
                )
            return self._execute_upstream(
                rpc_id,
                tool,
                args,
                request_id,
                session_id,
                t0,
                rt_str,
                ex_str,
                bytes_in,
                client_sock,
                on_sse_start,
                on_sse_event,
            )
        except BrokerError as exc:
            return self._finish_error(
                rpc_id,
                tool,
                exc,
                preflight_written,
                request_id,
                t0,
                rt_str,
                ex_str,
                bytes_in,
            )
        except Exception as exc:
            msg = self.scrubber.scrub_text(str(exc))
            err = BrokerError("internal_error", f"internal error: {msg}")
            return self._finish_error(
                rpc_id,
                tool,
                err,
                preflight_written,
                request_id,
                t0,
                rt_str,
                ex_str,
                bytes_in,
            )
        finally:
            if sem is not None:
                sem.release()


def _mark_audit_degraded(resp_obj: dict[str, Any]) -> None:
    res_part = resp_obj.get("result")
    if isinstance(res_part, dict):
        res_part["audit_degraded"] = True
        return
    err_part = resp_obj.get("error")
    if isinstance(err_part, dict):
        err_data = err_part.get("data")
        if isinstance(err_data, dict):
            err_data["audit_degraded"] = True
        elif err_data is None:
            err_part["data"] = {"audit_degraded": True}


def _is_upstream_error_body(body: Any) -> bool:
    if not isinstance(body, dict):
        return False
    if body.get("error") is not None:
        return True
    res = body.get("result")
    return isinstance(res, dict) and bool(res.get("isError"))


def _is_valid_jsonrpc_id(val: Any) -> bool:
    if val is None or isinstance(val, str):
        return True
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _parse_jsonrpc_envelope(
    msg: Any,
) -> tuple[
    tuple[int, dict[str, Any] | None, dict[str, str]] | None,
    Any,
    str,
    Any,
]:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return (
            (
                400,
                _jsonrpc_error(
                    None,
                    -32600,
                    "invalid JSON-RPC request: expected JSON object with "
                    "jsonrpc='2.0'",
                ),
                {},
            ),
            None,
            "",
            None,
        )
    has_id = "id" in msg
    rpc_id = msg.get("id")
    if has_id and not _is_valid_jsonrpc_id(rpc_id):
        return (
            (
                400,
                _jsonrpc_error(
                    None,
                    -32600,
                    "invalid JSON-RPC request: 'id' must be string, "
                    "number, or null",
                ),
                {},
            ),
            None,
            "",
            None,
        )
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return (
            (
                400,
                _jsonrpc_error(
                    rpc_id if has_id else None,
                    -32600,
                    "invalid JSON-RPC request: missing string 'method'",
                ),
                {},
            ),
            None,
            "",
            None,
        )
    if not has_id or method.startswith("notifications/"):
        return (202, None, {}), None, "", None
    params = msg.get("params")
    if params is None:
        params = {}
    elif method != "tools/call" and not isinstance(params, dict):
        return (
            (
                200,
                _jsonrpc_error(
                    rpc_id, -32602, "params must be a JSON object"
                ),
                {},
            ),
            None,
            "",
            None,
        )
    return None, rpc_id, method, params


def _session_header(up_hdrs: dict[str, str]) -> dict[str, str]:
    val = up_hdrs.get("mcp-session-id")
    if isinstance(val, str) and is_safe_header_value(val):
        return {"Mcp-Session-Id": val}
    return {}
