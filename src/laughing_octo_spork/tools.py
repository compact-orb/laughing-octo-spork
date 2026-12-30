"""Declarative custom MCP tool registry, schema validation, and handlers."""

from __future__ import annotations

import atexit
import concurrent.futures
import threading
from dataclasses import dataclass
from typing import Any, Callable

from . import contents_api
from .audit import AuditLogger, InvalidCursorError
from .config import AppConfig, BrokerError
from .providers import bunny_s3, gcp, github
from .scrub import SecretScrubber
from .upstream_colab import UpstreamColabClient


@dataclass(frozen=True)
class ProviderAdapters:
    """Typed provider callables for production defaults and direct testing."""

    mint_gcp_token: Callable[..., dict[str, Any]] = gcp.mint_token
    mint_github_token: Callable[..., dict[str, Any]] = github.mint_token
    s3_list_objects: Callable[..., dict[str, Any]] = bunny_s3.list_objects
    s3_presign: Callable[..., dict[str, Any]] = bunny_s3.presign
    contents_ensure_dir_and_put_file: Callable[..., bool] = (
        contents_api.ensure_dir_and_put_file
    )


@dataclass(frozen=True)
class ToolContext:
    """Dependencies passed to custom tool execution handlers."""

    config: AppConfig
    scrubber: SecretScrubber
    audit: AuditLogger
    upstream: UpstreamColabClient
    providers: ProviderAdapters
    gcp_token_uri_override: str | None = None
    github_api_base: str = "https://api.github.com"
    s3_endpoint_override: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    """Single source of truth for a custom broker MCP tool."""

    name: str
    description: str
    input_schema: dict[str, Any]
    fail_closed: bool
    unblocked: bool
    rate_bucket: str | None
    precheck: Callable[[AppConfig, dict[str, Any]], None] | None
    initial_summary: Callable[[dict[str, Any]], dict[str, Any]] | None
    handler: Callable[
        [ToolContext, dict[str, Any], str],
        tuple[dict[str, Any], dict[str, Any]],
    ]

    def to_mcp_tool(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


def _write_runtime_token(
    ctx: ToolContext,
    rt_url: str,
    rt_tok: str,
    minted: dict[str, Any],
    token_filename: str,
) -> bool:
    """Write a minted token into /content/.laughing-octo-spork/<name>."""
    rel_path = f"{contents_api.CONTENT_PREFIX}/{token_filename}"
    try:
        return ctx.providers.contents_ensure_dir_and_put_file(
            rt_url,
            rt_tok,
            contents_api.CONTENT_PREFIX,
            rel_path,
            minted["token"],
            ctx.scrubber,
        )
    except BrokerError as err:
        err.audit_summary = {
            "token_fingerprint": minted["token_fingerprint"],
            "expires_at": minted["expires_at"],
        }
        raise


def _precheck_gcp(cfg: AppConfig, _args: dict[str, Any]) -> None:
    if cfg.gcp_sa is None:
        raise BrokerError(
            "auth_error",
            "provider gcp is unconfigured on host: add gcp_sa.json to "
            "LAUGHING_OCTO_SPORK_CREDENTIALS_DIR and restart "
            "laughing-octo-spork",
        )


def _precheck_github(cfg: AppConfig, args: dict[str, Any]) -> None:
    if cfg.github_app is None:
        raise BrokerError(
            "auth_error",
            "provider github is unconfigured on host: add github_app.json "
            "and github_app.pem to LAUGHING_OCTO_SPORK_CREDENTIALS_DIR and "
            "restart laughing-octo-spork",
        )
    github.validate_permissions(args.get("permissions"))
    github.validate_repositories(args.get("repositories"))


def _precheck_s3_list(cfg: AppConfig, _args: dict[str, Any]) -> None:
    if cfg.bunny_s3 is None:
        raise BrokerError(
            "auth_error",
            "provider bunny_s3 is unconfigured on host: add bunny_s3.json to "
            "LAUGHING_OCTO_SPORK_CREDENTIALS_DIR and restart "
            "laughing-octo-spork",
        )


def _precheck_s3_presign(cfg: AppConfig, args: dict[str, Any]) -> None:
    _precheck_s3_list(cfg, args)
    bunny_s3.validate_key(str(args.get("key", "")))


# Match CONTROL_CONCURRENCY = 4 to keep worker threads bounded.
_TOKEN_INJECT_MAX_WORKERS = 4
_TOKEN_INJECT_LOCK = threading.Lock()
_TOKEN_INJECT_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None


def _get_token_inject_executor() -> concurrent.futures.ThreadPoolExecutor:
    global _TOKEN_INJECT_EXECUTOR
    with _TOKEN_INJECT_LOCK:
        if _TOKEN_INJECT_EXECUTOR is None:
            _TOKEN_INJECT_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
                max_workers=_TOKEN_INJECT_MAX_WORKERS,
                thread_name_prefix="token-inject",
            )
        return _TOKEN_INJECT_EXECUTOR


def close_token_inject_executor(wait: bool = False) -> None:
    """Shut down the shared token-injection executor."""
    global _TOKEN_INJECT_EXECUTOR
    with _TOKEN_INJECT_LOCK:
        executor = _TOKEN_INJECT_EXECUTOR
        _TOKEN_INJECT_EXECUTOR = None
    if executor is not None:
        # Default wait=False avoids hanging process exit on stalled HTTP I/O.
        executor.shutdown(wait=wait, cancel_futures=True)


atexit.register(close_token_inject_executor)


def _attach_mint_audit_summary(
    exc: BaseException, minted: dict[str, Any] | None
) -> None:
    """Preserve token_fingerprint and expires_at on rt_exc on partial failure.

    When runtime lookup fails after concurrent token minting succeeds, attach
    non-secret mint metadata so the completed error audit record still tracks
    the minted token.
    """
    if not isinstance(exc, BrokerError) or not isinstance(minted, dict):
        return
    summary: dict[str, Any] = {}
    for key in ("token_fingerprint", "expires_at"):
        if key in minted:
            summary[key] = minted[key]
    if summary:
        exc.audit_summary = summary


def _fetch_runtime_and_mint_token(
    ctx: ToolContext,
    runtime_id: str,
    request_id: str,
    mint_fn: Callable[[], dict[str, Any]],
) -> tuple[str, str, dict[str, Any]]:
    """Run runtime lookup and token minting concurrently with safe cleanup."""
    executor = _get_token_inject_executor()
    mint_future = executor.submit(mint_fn)

    rt_result: tuple[str, str] | None = None
    rt_exc: BaseException | None = None
    try:
        rt_result = ctx.upstream.get_runtime_connection_info(
            runtime_id, request_id
        )
    except BaseException as exc:
        rt_exc = exc

    minted: dict[str, Any] | None = None
    mint_exc: BaseException | None = None
    try:
        minted = mint_future.result()
    except BaseException as exc:
        mint_exc = exc

    # Register any returned secrets even when the sibling call failed so
    # error output and audit logs can never leak them.
    if rt_result is not None and rt_result[1]:
        ctx.scrubber.register_secret(rt_result[1])
    if isinstance(minted, dict):
        raw_tok = minted.get("token")
        if isinstance(raw_tok, str) and raw_tok:
            ctx.scrubber.register_secret(raw_tok)

    if rt_exc is not None:
        _attach_mint_audit_summary(rt_exc, minted)
        raise rt_exc
    if mint_exc is not None:
        raise mint_exc
    assert rt_result is not None and minted is not None
    return rt_result[0], rt_result[1], minted


def _run_inject_gcp_token(
    ctx: ToolContext, args: dict[str, Any], request_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    gcp_sa = ctx.config.gcp_sa
    assert gcp_sa is not None
    rt_id = str(args["runtime_id"])
    rt_url, rt_tok, minted = _fetch_runtime_and_mint_token(
        ctx,
        rt_id,
        request_id,
        lambda: ctx.providers.mint_gcp_token(
            gcp_sa,
            ctx.scrubber,
            token_uri_override=ctx.gcp_token_uri_override,
        ),
    )
    mode_ok = _write_runtime_token(ctx, rt_url, rt_tok, minted, "gcp-token")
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


def _run_inject_github_token(
    ctx: ToolContext, args: dict[str, Any], request_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    github_app = ctx.config.github_app
    assert github_app is not None
    rt_id = str(args["runtime_id"])
    rt_url, rt_tok, minted = _fetch_runtime_and_mint_token(
        ctx,
        rt_id,
        request_id,
        lambda: ctx.providers.mint_github_token(
            github_app,
            ctx.scrubber,
            repositories=args.get("repositories"),
            permissions=args.get("permissions"),
            api_base=ctx.github_api_base,
        ),
    )
    mode_ok = _write_runtime_token(
        ctx, rt_url, rt_tok, minted, "github-token"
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


def _run_s3_list(
    ctx: ToolContext, args: dict[str, Any], _request_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    assert ctx.config.bunny_s3 is not None
    prefix = str(args.get("prefix", ""))
    res = ctx.providers.s3_list_objects(
        ctx.config.bunny_s3,
        ctx.scrubber,
        prefix=prefix,
        limit=int(args.get("limit", 50)),
        continuation_token=args.get("continuation_token"),
        endpoint_override=ctx.s3_endpoint_override,
    )
    return res, {"prefix": prefix, "count": len(res["objects"])}


def _run_s3_presign(
    ctx: ToolContext, args: dict[str, Any], _request_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    assert ctx.config.bunny_s3 is not None
    res = ctx.providers.s3_presign(
        ctx.config.bunny_s3,
        ctx.scrubber,
        key=str(args["key"]),
        method=str(args["method"]),
        expires_seconds=int(args.get("expires_seconds", 900)),
    )
    return res, {
        "key": res["key"],
        "method": res["method"],
        "expires_at": res["expires_at"],
    }


def _run_read_audit_log(
    ctx: ToolContext, args: dict[str, Any], _request_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        res = ctx.audit.query(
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


def _summary_github(args: dict[str, Any]) -> dict[str, Any]:
    return {
        "repositories": args.get("repositories") or "all",
        "permissions": args.get("permissions") or github.DEFAULT_PERMISSIONS,
    }


def _summary_s3_presign(args: dict[str, Any]) -> dict[str, Any]:
    return {"key": args.get("key"), "method": args.get("method")}


def _summary_s3_list(args: dict[str, Any]) -> dict[str, Any]:
    return {"prefix": args.get("prefix", "")}


CUSTOM_TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="inject_gcp_token",
        description=(
            "Mint a 1-hour Compute Engine OAuth2 token for the sandbox GCP "
            "project and write it to "
            "/content/.laughing-octo-spork/gcp-token. Raw tokens are never "
            "returned to callers. Contents API writes files with mode 0o644; "
            "callers may pre-create /content/.laughing-octo-spork with mode "
            "0700 beforehand."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "runtime_id": {
                    "type": "string",
                    "description": (
                        "Target Colab runtime resource name in runtimes/{id} "
                        "format from list_runtimes, get_runtime, or "
                        "create_runtime."
                    ),
                }
            },
            "required": ["runtime_id"],
            "additionalProperties": False,
        },
        fail_closed=True,
        unblocked=False,
        rate_bucket="token_inject",
        precheck=_precheck_gcp,
        initial_summary=None,
        handler=_run_inject_gcp_token,
    ),
    ToolSpec(
        name="inject_github_token",
        description=(
            "Mint a 1-hour GitHub App installation token and write it to "
            "/content/.laughing-octo-spork/github-token. Raw tokens are never "
            "returned to callers. Contents API writes files with mode 0o644; "
            "callers may pre-create /content/.laughing-octo-spork with mode "
            "0700 beforehand."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "runtime_id": {
                    "type": "string",
                    "description": (
                        "Target Colab runtime resource name in runtimes/{id} "
                        "format from list_runtimes, get_runtime, or "
                        "create_runtime."
                    ),
                },
                "repositories": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional bare repository names (without an owner/ "
                        "prefix) to scope the installation token; omit to "
                        "include all installed repositories."
                    ),
                },
                "permissions": {
                    "type": "object",
                    "description": (
                        "Optional permission map limited to allowlisted keys: "
                        "metadata (read), contents (read/write), "
                        "pull_requests (read/write), workflows (read/write)."
                    ),
                    "default": dict(github.DEFAULT_PERMISSIONS),
                },
            },
            "required": ["runtime_id"],
            "additionalProperties": False,
        },
        fail_closed=True,
        unblocked=False,
        rate_bucket="token_inject",
        precheck=_precheck_github,
        initial_summary=_summary_github,
        handler=_run_inject_github_token,
    ),
    ToolSpec(
        name="s3_list",
        description="List objects in the Bunny Storage S3 sandbox zone.",
        input_schema={
            "type": "object",
            "properties": {
                "prefix": {
                    "type": "string",
                    "description": (
                        "Optional key prefix filter for listed S3 objects."
                    ),
                    "default": "",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": (
                        "Maximum number of objects to return (1..100)."
                    ),
                    "default": 50,
                },
                "continuation_token": {
                    "type": "string",
                    "description": (
                        "Pagination token from a previous s3_list "
                        "next_continuation_token response."
                    ),
                },
            },
            "additionalProperties": False,
        },
        fail_closed=False,
        unblocked=False,
        rate_bucket="s3_list",
        precheck=_precheck_s3_list,
        initial_summary=_summary_s3_list,
        handler=_run_s3_list,
    ),
    ToolSpec(
        name="s3_presign",
        description=(
            "Mint a short-lived AWS SigV4 presigned GET or PUT URL for the "
            "Bunny Storage S3 sandbox zone."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "description": (
                        "Object key (non-empty, no leading '/', no '..' "
                        "segments, and no control characters)."
                    ),
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "PUT"],
                    "description": (
                        "HTTP method for the presigned URL (GET or PUT)."
                    ),
                },
                "expires_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3600,
                    "description": (
                        "Presigned URL lifetime in seconds (1..3600)."
                    ),
                    "default": 900,
                },
            },
            "required": ["key", "method"],
            "additionalProperties": False,
        },
        fail_closed=True,
        unblocked=False,
        rate_bucket="s3_presign",
        precheck=_precheck_s3_presign,
        initial_summary=_summary_s3_presign,
        handler=_run_s3_presign,
    ),
    ToolSpec(
        name="read_audit_log",
        description=(
            "Read-only paginated scan of the secret-scrubbed JSONL audit log."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "since": {
                    "type": "string",
                    "description": (
                        "Inclusive lower-bound timezone-aware RFC 3339 "
                        "timestamp (e.g. 2026-12-29T00:00:00Z)."
                    ),
                },
                "until": {
                    "type": "string",
                    "description": (
                        "Inclusive upper-bound timezone-aware RFC 3339 "
                        "timestamp (e.g. 2026-12-29T23:59:59Z)."
                    ),
                },
                "tool": {
                    "type": "string",
                    "description": "Filter entries to an exact MCP tool name.",
                },
                "request_id": {
                    "type": "string",
                    "description": (
                        "Filter entries to an exact X-Request-ID value."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": (
                        "Maximum audit entries to return per page (1..200)."
                    ),
                    "default": 50,
                },
                "cursor": {
                    "type": "string",
                    "description": (
                        "Opaque next_cursor token from a prior read_audit_log "
                        "page (each scan is bounded to a 4 MiB read budget)."
                    ),
                },
            },
            "additionalProperties": False,
        },
        fail_closed=False,
        unblocked=True,
        rate_bucket=None,
        precheck=None,
        initial_summary=None,
        handler=_run_read_audit_log,
    ),
)

CUSTOM_TOOL_SPEC_MAP: dict[str, ToolSpec] = {
    spec.name: spec for spec in CUSTOM_TOOL_SPECS
}
CUSTOM_TOOLS: list[dict[str, Any]] = [
    spec.to_mcp_tool() for spec in CUSTOM_TOOL_SPECS
]
CUSTOM_TOOL_MAP: dict[str, dict[str, Any]] = {
    tool["name"]: tool for tool in CUSTOM_TOOLS
}

_UPSTREAM_FAIL_CLOSED_TOOLS = frozenset(
    {"create_runtime", "create_session", "execute_code"}
)
_UPSTREAM_UNBLOCKED_TOOLS = frozenset({"delete_runtime"})

FAIL_CLOSED_TOOLS = _UPSTREAM_FAIL_CLOSED_TOOLS | frozenset(
    spec.name for spec in CUSTOM_TOOL_SPECS if spec.fail_closed
)
UNBLOCKED_TOOLS = _UPSTREAM_UNBLOCKED_TOOLS | frozenset(
    spec.name for spec in CUSTOM_TOOL_SPECS if spec.unblocked
)


def rate_bucket_for(tool_name: str) -> str | None:
    """Return the rate-limit bucket name for a tool, or None."""
    if tool_name == "create_runtime":
        return "runtime_create"
    spec = CUSTOM_TOOL_SPEC_MAP.get(tool_name)
    return spec.rate_bucket if spec is not None else None


def validate_tool_schema(tool_name: str, args: Any) -> str | None:
    """Return error message if custom tool args fail schema checks."""
    if not isinstance(args, dict):
        return "tool arguments must be an object"
    spec = CUSTOM_TOOL_SPEC_MAP.get(tool_name)
    if spec is None:
        return None
    schema = spec.input_schema
    props: dict[str, Any] = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in args:
            return f"missing required argument: {req}"
    if schema.get("additionalProperties") is False:
        extra = set(args) - set(props)
        if extra:
            return f"unexpected argument(s): {', '.join(sorted(extra))}"
    for key, val in args.items():
        err = _validate_property(key, val, props[key])
        if err is not None:
            return err
    return None


def _validate_property(
    key: str, val: Any, pspec: dict[str, Any]
) -> str | None:
    ptype = pspec.get("type")
    if ptype == "string" and not isinstance(val, str):
        return f"'{key}' must be a string"
    if ptype == "integer":
        if isinstance(val, bool) or not isinstance(val, int):
            return f"'{key}' must be an integer"
        min_v = pspec.get("minimum")
        max_v = pspec.get("maximum")
        if min_v is not None and val < min_v:
            return f"'{key}' must be >= {min_v}"
        if max_v is not None and val > max_v:
            return f"'{key}' must be <= {max_v}"
    if ptype == "object" and not isinstance(val, dict):
        return f"'{key}' must be an object"
    if ptype == "array" and (
        not isinstance(val, list) or not all(isinstance(x, str) for x in val)
    ):
        return f"'{key}' must be an array of strings"
    enum_vals = pspec.get("enum")
    if enum_vals is not None and val not in enum_vals:
        return f"'{key}' must be one of {enum_vals}"
    return None
