"""HTTP/1.1 Streamable MCP server and dispatcher for colab-mcp."""

from __future__ import annotations

import collections
import concurrent.futures
import http.server
import json
import signal
import socket
import sys
import threading
import time
import uuid
from typing import Any, Callable

from . import __version__, contents_api
from .audit import AuditLogger, AuditWriteError, InvalidCursorError
from .config import AppConfig, BrokerError, ConfigError, load_config
from .providers import bunny_s3, gcp, github
from .scrub import SecretScrubber
from .upstream_colab import UpstreamColabClient

PROTOCOL_VERSION = "2025-03-26"
MAX_WORKERS = 8
EXECUTE_CONCURRENCY = 2
CONTROL_CONCURRENCY = 4
REQUEST_TIMEOUT_S = 30.0
RATE_WINDOW_S = 60.0
RATE_LIMITS: dict[str, int] = {
    "runtime_create": 4,
    "token_inject": 10,
    "s3_presign": 30,
}
# Mutating and token-minting tools abort on pre-flight audit write failure;
# teardown and audit reads stay unblocked so operators can recover or inspect.
FAIL_CLOSED_TOOLS = frozenset(
    {
        "create_runtime",
        "create_session",
        "execute_code",
        "inject_gcp_token",
        "inject_github_token",
        "s3_presign",
    }
)
UNBLOCKED_TOOLS = frozenset({"read_audit_log", "delete_runtime"})

CUSTOM_TOOLS: list[dict[str, Any]] = [
    {
        "name": "inject_gcp_token",
        "description": (
            "Mint a 1-hour Compute Engine OAuth2 token for the sandbox GCP "
            "project and write it to /content/.colab-broker/gcp-token."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"runtime_id": {"type": "string"}},
            "required": ["runtime_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "inject_github_token",
        "description": (
            "Mint a 1-hour GitHub App installation token and write it to "
            "/content/.colab-broker/github-token."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "runtime_id": {"type": "string"},
                "repositories": {"type": "array", "items": {"type": "string"}},
                "permissions": {"type": "object"},
            },
            "required": ["runtime_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "s3_list",
        "description": "List objects in the Bunny Storage S3 sandbox zone.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "continuation_token": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "s3_presign",
        "description": (
            "Mint a short-lived AWS SigV4 presigned GET or PUT URL for the "
            "Bunny Storage S3 sandbox zone."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string"},
                "method": {"type": "string", "enum": ["GET", "PUT"]},
                "expires_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3600,
                },
            },
            "required": ["key", "method"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_audit_log",
        "description": (
            "Read-only paginated scan of the secret-scrubbed JSONL audit log."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {"type": "string"},
                "until": {"type": "string"},
                "tool": {"type": "string"},
                "request_id": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                "cursor": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
]
CUSTOM_TOOL_MAP = {t["name"]: t for t in CUSTOM_TOOLS}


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


def _rate_bucket(tool_name: str) -> str | None:
    if tool_name == "create_runtime":
        return "runtime_create"
    if tool_name in ("inject_gcp_token", "inject_github_token"):
        return "token_inject"
    if tool_name == "s3_presign":
        return "s3_presign"
    return None


def _validate_tool_schema(
    tool_name: str, args: Any
) -> str | None:
    """Return error message if custom tool args fail schema checks."""
    if not isinstance(args, dict):
        return "tool arguments must be an object"
    spec = CUSTOM_TOOL_MAP.get(tool_name)
    if spec is None:
        return None
    schema = spec["inputSchema"]
    props: dict[str, Any] = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in args:
            return f"missing required argument: {req}"
    if schema.get("additionalProperties") is False:
        extra = set(args) - set(props)
        if extra:
            return f"unexpected argument(s): {', '.join(sorted(extra))}"
    for key, val in args.items():
        pspec = props[key]
        ptype = pspec.get("type")
        if ptype == "string" and not isinstance(val, str):
            return f"'{key}' must be a string"
        if ptype == "integer" and (
            isinstance(val, bool) or not isinstance(val, int)
        ):
            return f"'{key}' must be an integer"
        if ptype == "object" and not isinstance(val, dict):
            return f"'{key}' must be an object"
        if ptype == "array" and (
            not isinstance(val, list)
            or not all(isinstance(x, str) for x in val)
        ):
            return f"'{key}' must be an array of strings"
        enum_vals = pspec.get("enum")
        if enum_vals is not None and val not in enum_vals:
            return f"'{key}' must be one of {enum_vals}"
    return None


def _jsonrpc_error(
    rpc_id: Any, code: int, message: str
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": code, "message": message},
    }


def _mcp_tool_ok(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False),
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


class BrokerApp:
    """Shared state and tool execution logic for colab-mcp."""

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
    ) -> None:
        self.config = config
        self.scrubber = scrubber or SecretScrubber()
        self.audit = audit or AuditLogger(config.state_dir, self.scrubber)
        self.upstream = upstream or UpstreamColabClient(
            config.colab_adc, self.scrubber
        )
        self.rate_limiter = rate_limiter or RateLimiter()
        self.execute_sem = threading.BoundedSemaphore(EXECUTE_CONCURRENCY)
        self.control_sem = threading.BoundedSemaphore(CONTROL_CONCURRENCY)
        self.started_at = time.monotonic()
        self.gcp_token_uri_override = gcp_token_uri_override
        self.github_api_base = github_api_base
        self.s3_endpoint_override = s3_endpoint_override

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
            "bunny_s3": (
                "configured" if self.config.bunny_s3 else "unconfigured"
            ),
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
                f"colab-mcp audit preflight error ({tool}): {exc}\n"
            )
            if tool in FAIL_CLOSED_TOOLS:
                raise BrokerError(
                    "audit_write_failed", "pre-flight audit write failed"
                ) from exc

    def _write_completed(self, record: dict[str, Any], tool: str) -> bool:
        try:
            self.audit.write_event(record)
            return False
        except AuditWriteError as exc:
            sys.stderr.write(
                f"colab-mcp audit complete error ({tool}): {exc}\n"
            )
            return True

    def _precheck_custom(self, tool: str, args: dict[str, Any]) -> None:
        if tool == "inject_gcp_token" and self.config.gcp_sa is None:
            raise BrokerError(
                "auth_error", "provider gcp is unconfigured on host"
            )
        if tool == "inject_github_token":
            if self.config.github_app is None:
                raise BrokerError(
                    "auth_error", "provider github is unconfigured on host"
                )
            github.validate_permissions(args.get("permissions"))
        if tool in ("s3_list", "s3_presign"):
            if self.config.bunny_s3 is None:
                raise BrokerError(
                    "auth_error", "provider bunny_s3 is unconfigured on host"
                )
        if tool == "s3_presign":
            bunny_s3.validate_key(str(args.get("key", "")))
            exp = args.get("expires_seconds", 900)
            if not (1 <= exp <= bunny_s3.MAX_PRESIGN_EXPIRES):
                raise BrokerError(
                    "policy_rejected",
                    f"expires_seconds must be "
                    f"1..{bunny_s3.MAX_PRESIGN_EXPIRES}",
                )
        if tool == "s3_list":
            lim = args.get("limit", 50)
            if not (1 <= lim <= bunny_s3.MAX_LIST_LIMIT):
                raise BrokerError(
                    "policy_rejected",
                    f"limit must be 1..{bunny_s3.MAX_LIST_LIMIT}",
                )

    def _acquire_lane(self, tool: str) -> threading.BoundedSemaphore | None:
        if tool in UNBLOCKED_TOOLS:
            return None
        sem = self.execute_sem if tool == "execute_code" else self.control_sem
        if not sem.acquire(blocking=False):
            raise BrokerError(
                "quota_exceeded", f"concurrency lane full for {tool}"
            )
        return sem

    def _run_custom_tool(
        self, tool: str, args: dict[str, Any], request_id: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Execute a custom tool and return (payload, audit_summary)."""
        if tool == "inject_gcp_token":
            assert self.config.gcp_sa is not None
            rt_id = str(args["runtime_id"])
            minted = gcp.mint_token(
                self.config.gcp_sa,
                self.scrubber,
                token_uri_override=self.gcp_token_uri_override,
            )
            rt_url, rt_tok = self.upstream.get_runtime_connection_info(
                rt_id, request_id
            )
            contents_api.ensure_dir(
                rt_url, rt_tok, contents_api.CONTENT_PREFIX, self.scrubber
            )
            rel_path = f"{contents_api.CONTENT_PREFIX}/gcp-token"
            mode_ok = contents_api.put_file(
                rt_url, rt_tok, rel_path, minted["token"], self.scrubber
            )
            out = {
                "path": gcp.GCP_TOKEN_VM_PATH,
                "project_id": minted["project_id"],
                "scope": minted["scope"],
                "token_fingerprint": minted["token_fingerprint"],
                "expires_at": minted["expires_at"],
                "mode_verified": mode_ok,
                "env": minted["env"],
            }
            summary = {
                "project_id": minted["project_id"],
                "scope": minted["scope"],
                "token_fingerprint": minted["token_fingerprint"],
                "expires_at": minted["expires_at"],
            }
            return out, summary

        if tool == "inject_github_token":
            assert self.config.github_app is not None
            rt_id = str(args["runtime_id"])
            minted = github.mint_token(
                self.config.github_app,
                self.scrubber,
                repositories=args.get("repositories"),
                permissions=args.get("permissions"),
                api_base=self.github_api_base,
            )
            rt_url, rt_tok = self.upstream.get_runtime_connection_info(
                rt_id, request_id
            )
            contents_api.ensure_dir(
                rt_url, rt_tok, contents_api.CONTENT_PREFIX, self.scrubber
            )
            rel_path = f"{contents_api.CONTENT_PREFIX}/github-token"
            mode_ok = contents_api.put_file(
                rt_url, rt_tok, rel_path, minted["token"], self.scrubber
            )
            out = {
                "path": github.GITHUB_TOKEN_VM_PATH,
                "repositories": minted["repositories"],
                "permissions": minted["permissions"],
                "token_fingerprint": minted["token_fingerprint"],
                "expires_at": minted["expires_at"],
                "mode_verified": mode_ok,
                "setup": minted["setup"],
            }
            summary = {
                "repositories": minted["repositories"],
                "permissions": minted["permissions"],
                "token_fingerprint": minted["token_fingerprint"],
                "expires_at": minted["expires_at"],
            }
            return out, summary

        if tool == "s3_list":
            assert self.config.bunny_s3 is not None
            res = bunny_s3.list_objects(
                self.config.bunny_s3,
                self.scrubber,
                prefix=str(args.get("prefix", "")),
                limit=int(args.get("limit", 50)),
                continuation_token=args.get("continuation_token"),
                endpoint_override=self.s3_endpoint_override,
            )
            return res, {
                "prefix": str(args.get("prefix", "")),
                "count": len(res["objects"]),
            }

        if tool == "s3_presign":
            assert self.config.bunny_s3 is not None
            res = bunny_s3.presign(
                self.config.bunny_s3,
                self.scrubber,
                key=str(args["key"]),
                method=str(args["method"]),
                expires_seconds=int(args.get("expires_seconds", 900)),
            )
            return res, {
                "key": res["key"],
                "method": res["method"],
                "expires_at": res["expires_at"],
            }

        if tool == "read_audit_log":
            try:
                res = self.audit.query(
                    since=args.get("since"),
                    until=args.get("until"),
                    tool=args.get("tool"),
                    request_id=args.get("request_id"),
                    limit=int(args.get("limit", 50)),
                    cursor=args.get("cursor"),
                )
            except InvalidCursorError as exc:
                raise BrokerError("policy_rejected", str(exc)) from exc
            return res, {
                "returned": len(res["entries"]),
                "audit_degraded": res["audit_degraded"],
            }

        raise BrokerError("policy_rejected", f"unknown tool: {tool}")

    def handle_tools_list(
        self, rpc_id: Any, request_id: str, session_id: str | None
    ) -> tuple[dict[str, Any], dict[str, str]]:
        sem = self.control_sem
        if not sem.acquire(blocking=False):
            err = BrokerError("quota_exceeded", "control lane full")
            return (
                {"jsonrpc": "2.0", "id": rpc_id,
                 "result": _mcp_tool_error(err, self.scrubber)},
                {},
            )
        try:
            _, resp_hdrs, body, _, _ = self.upstream.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/list",
                 "params": {}},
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
        finally:
            sem.release()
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
        rt_id = args.get("runtime_id") or args.get("runtime")
        rt_str = str(rt_id) if isinstance(rt_id, str) else None
        ex_id = args.get("executionId")
        ex_str = str(ex_id) if isinstance(ex_id, str) else None

        sem: threading.BoundedSemaphore | None = None
        audit_summary: dict[str, Any] = {}
        try:
            if tool in CUSTOM_TOOL_MAP:
                self._precheck_custom(tool, args)
            bucket = _rate_bucket(tool)
            if bucket and not self.rate_limiter.allow(bucket):
                raise BrokerError(
                    "quota_exceeded", f"rate limit exceeded for {bucket}"
                )
            sem = self._acquire_lane(tool)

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

            if tool in CUSTOM_TOOL_MAP:
                payload, audit_summary = self._run_custom_tool(
                    tool, args, request_id
                )
                dur_ms = int((time.monotonic() - t0) * 1000)
                bytes_out = len(json.dumps(payload).encode("utf-8"))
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
                if degraded and isinstance(payload, dict):
                    payload = dict(payload)
                    payload["audit_degraded"] = True
                return (
                    {"jsonrpc": "2.0", "id": rpc_id,
                     "result": _mcp_tool_ok(payload)},
                    {},
                )

            # Upstream Colab MCP tool call.
            req_payload = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }
            sse_started = False

            def _emit_sse(event_bytes: bytes) -> None:
                nonlocal sse_started
                if not sse_started and on_sse_start is not None:
                    on_sse_start({})
                    sse_started = True
                if on_sse_event is not None:
                    on_sse_event(event_bytes)

            use_sse = on_sse_event is not None and tool == "execute_code"
            up_status, resp_hdrs, body, trunc, dropped = (
                self.upstream.forward_jsonrpc(
                    req_payload,
                    request_id=request_id,
                    session_id=session_id,
                    client_sock=client_sock if use_sse else None,
                    on_sse_event=_emit_sse if use_sse else None,
                    is_execute_code=(tool == "execute_code"),
                )
            )
            dur_ms = int((time.monotonic() - t0) * 1000)
            out_bytes = (
                len(json.dumps(body).encode("utf-8"))
                if body is not None
                else 0
            )
            degraded = self._write_completed(
                self._audit_record(
                    request_id=request_id,
                    tool=tool,
                    phase="completed",
                    status="ok",
                    duration_ms=dur_ms,
                    runtime_id=rt_str,
                    execution_id=ex_str,
                    upstream_status=up_status,
                    bytes_in=bytes_in,
                    bytes_out=out_bytes,
                    truncated=trunc,
                    summary={"client_disconnected": dropped} if dropped else {},
                ),
                tool,
            )
            if sse_started:
                return None, resp_hdrs
            resp_obj = body if isinstance(body, dict) else {
                "jsonrpc": "2.0", "id": rpc_id, "result": {}
            }
            if degraded:
                res_part = resp_obj.get("result")
                if isinstance(res_part, dict):
                    res_part["audit_degraded"] = True
            return resp_obj, resp_hdrs
        except BrokerError as exc:
            dur_ms = int((time.monotonic() - t0) * 1000)
            degraded = False
            if exc.error_class != "audit_write_failed":
                degraded = self._write_completed(
                    self._audit_record(
                        request_id=request_id,
                        tool=tool,
                        phase="completed",
                        status="error",
                        duration_ms=dur_ms,
                        runtime_id=rt_str,
                        execution_id=ex_str,
                        error_class=exc.error_class,
                        upstream_status=exc.http_status,
                        bytes_in=bytes_in,
                        summary=audit_summary,
                    ),
                    tool,
                )
            return (
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": _mcp_tool_error(exc, self.scrubber, degraded),
                },
                {},
            )
        finally:
            if sem is not None:
                sem.release()

    def _initial_summary(
        self, tool: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        if tool == "inject_github_token":
            return {
                "repositories": args.get("repositories") or "all",
                "permissions": (
                    args.get("permissions") or github.DEFAULT_PERMISSIONS
                ),
            }
        if tool == "s3_presign":
            return {"key": args.get("key"), "method": args.get("method")}
        if tool == "s3_list":
            return {"prefix": args.get("prefix", "")}
        return {}


class BoundedThreadingHTTPServer(http.server.HTTPServer):
    """HTTPServer dispatching accepted sockets to a bounded thread pool."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        app: BrokerApp,
        max_workers: int = MAX_WORKERS,
    ) -> None:
        self.app = app
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers
        )
        super().__init__(server_address, handler_cls)

    def process_request(
        self, request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        self._executor.submit(self._handle_task, request, client_address)

    def _handle_task(
        self, request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def server_close(self) -> None:
        super().server_close()
        self._executor.shutdown(wait=True, cancel_futures=False)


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
        # Suppress default per-request stderr logging.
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

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/mcp":
            self._send_empty(404)
            return
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.isdigit():
            self._send_json(
                400, _jsonrpc_error(None, -32700, "missing Content-Length")
            )
            return
        length = int(raw_len)
        raw_body = self.rfile.read(length)
        request_id = self.headers.get("X-Request-ID") or str(uuid.uuid4())
        session_id = self.headers.get("Mcp-Session-Id")
        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                400, _jsonrpc_error(None, -32700, "invalid JSON")
            )
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self._send_json(
                400, _jsonrpc_error(None, -32600, "invalid JSON-RPC request")
            )
            return

        rpc_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        app = self.server.app

        if method == "initialize":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "serverInfo": {
                            "name": "colab-mcp",
                            "version": __version__,
                        },
                        "capabilities": {"tools": {}},
                    },
                },
            )
            return
        if method == "notifications/initialized":
            self._send_empty(202)
            return
        if method == "ping":
            self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {}})
            return
        if method == "tools/list":
            body, up_hdrs = app.handle_tools_list(
                rpc_id, request_id, session_id
            )
            extra = (
                {"Mcp-Session-Id": up_hdrs["mcp-session-id"]}
                if "mcp-session-id" in up_hdrs
                else None
            )
            self._send_json(200, body, extra)
            return
        if method == "tools/call":
            if not isinstance(params, dict):
                self._send_json(
                    200,
                    _jsonrpc_error(rpc_id, -32602, "params must be an object"),
                )
                return
            tname = params.get("name")
            targs = params.get("arguments", {})
            if not isinstance(tname, str) or not tname:
                self._send_json(
                    200,
                    _jsonrpc_error(rpc_id, -32602, "missing tool name"),
                )
                return
            # Validate schemas only for broker-defined custom tools; upstream
            # Colab tools pass through so upstream schema changes do not break.
            if tname in CUSTOM_TOOL_MAP:
                err_msg = _validate_tool_schema(tname, targs)
                if err_msg is not None:
                    self._send_json(
                        200, _jsonrpc_error(rpc_id, -32602, err_msg)
                    )
                    return
            elif not isinstance(targs, dict):
                self._send_json(
                    200,
                    _jsonrpc_error(rpc_id, -32602, "arguments must be object"),
                )
                return

            sse_open = False

            def _start_sse(_: dict[str, str]) -> None:
                nonlocal sse_open
                sse_open = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()

            def _write_sse(data: bytes) -> None:
                chunk_hdr = f"{len(data):x}\r\n".encode("ascii")
                self.wfile.write(chunk_hdr + data + b"\r\n")
                self.wfile.flush()

            body_opt, up_hdrs = app.handle_tool_call(
                rpc_id=rpc_id,
                tool=tname,
                args=targs,
                request_id=request_id,
                session_id=session_id,
                bytes_in=length,
                client_sock=self.connection,
                on_sse_start=_start_sse,
                on_sse_event=_write_sse,
            )
            if sse_open:
                try:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    pass
                return
            extra = (
                {"Mcp-Session-Id": up_hdrs["mcp-session-id"]}
                if "mcp-session-id" in up_hdrs
                else None
            )
            self._send_json(200, body_opt or {}, extra)
            return

        self._send_json(
            200, _jsonrpc_error(rpc_id, -32601, f"unknown method: {method}")
        )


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
        sys.stderr.write(f"colab-mcp bind error: {exc}\n")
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
