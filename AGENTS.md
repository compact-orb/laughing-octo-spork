# AGENTS.md

`colab-mcp` is a single-user Python 3.11+ MCP broker running on Gentoo behind
NGINX and `mcp-auth-proxy@colab-mcp` for `gemini.google.com`. It passes through
Google's 10 `https://colaboratory.googleapis.com/mcp` tools, mints 1-hour GCP
Compute Engine and GitHub App installation tokens, signs Bunny Storage S3
presigned URLs, lists S3 objects, and exposes read-only scrubbed JSONL audit
logs.

## Source Map

- `src/colab_mcp/config.py`: Env and `/etc/colab-mcp` credential loader with
  startup validation across all providers (`ConfigError`, `BrokerError`).
- `src/colab_mcp/scrub.py`: Mutex-guarded exact-value TTL scrubber with dual
  64-entry 90m rings (`register_secret()` and `register_ephemeral_secret()`,
  each capping raw + URL-encoded forms), linear-pass `_scrub_pem()`, regex
  backstops, and string dict-key scrubbing (`_scrub_dict_with_snapshot()`).
- `src/colab_mcp/audit.py`: `RotatingFileHandler` (`5x10 MiB`, bare
  `%(message)s`), `schema_version: 1`, 8 KiB cap, monotonic UTC timestamps,
  write-health tracking, and descriptor snapshot delegation.
- `src/colab_mcp/audit_reader.py`: Read-only cursor codec, file-bound probing,
  timestamp binary search, 64 KiB backward chunked scan with 4 MiB budget,
  `since` cutoff early exit, and byte-position resume checkpoints.
- `src/colab_mcp/http_transport.py`: Shared stdlib HTTP/HTTPS connection
  helpers, cached TLS context, `HttpConnectionPool` with liveness probing and
  active-socket abort, `ChunkedDecoder`, bounded reads, and HTTP error mapping.
- `src/colab_mcp/sse.py`: Socket-free `SseFrameBuffer`, SSE parsing/scrubbing,
  and 64 KiB UTF-8 head/tail `execute_code` output truncation.
- `src/colab_mcp/sse_relay.py`: Non-blocking `selectors.DefaultSelector` SSE
  relay (`relay_sse()`) with peer disconnect detection and TLS renegotiation
  handling.
- `src/colab_mcp/adc_auth.py`: Coalesced ADC OAuth2 token refresh cache
  (`AdcTokenCache`, `_RefreshFlight`) with CAS invalidation and socket
  lifecycle hooks.
- `src/colab_mcp/upstream_colab.py`: `http.client` adapter for Colab MCP with
  split connect/read timeouts, `HttpConnectionPool`, `AdcTokenCache`,
  `X-Goog-User-Project`, `relay_sse()`, and 2xx scrubbing.
- `src/colab_mcp/contents_api.py`: Jupyter Contents API PUT adapter targeting
  `content/.colab-broker/...` (`SUPPORTS_POSIX_MODE = False`) with pooled
  keep-alive reuse, `abort_contents_connections()`, and `close_contents_pool()`.
- `src/colab_mcp/providers/_common.py`: Cached RSA PEM loader, RS256 JWT
  signer, token fingerprinting, shared `HttpConnectionPool`, stale-socket retry
  in `http_request()`, `abort_provider_connections()`, `close_provider_pool()`,
  and `check_http_error()`.
- `src/colab_mcp/providers/gcp.py`: RS256 JWT mint for sandbox Compute Engine.
- `src/colab_mcp/providers/github.py`: RS256 JWT mint for GitHub App with
  strict allowlist `{contents, pull_requests, workflows, metadata}`.
- `src/colab_mcp/providers/bunny_s3.py`: Path-style `AWS4-HMAC-SHA256` signer
  and `ListObjectsV2` parser.
- `src/colab_mcp/tools.py`: Declarative custom tool registry (`ToolSpec`),
  JSON Schema validation, prechecks, lazy 4-worker `token-inject` executor
  (`_TOKEN_INJECT_MAX_WORKERS=4`, `close_token_inject_executor()`, `atexit`
  cleanup), handlers, and audit summaries.
- `src/colab_mcp/dispatch.py`: Transport-independent `BrokerApp`, JSON-RPC 2.0
  dispatch, `RateLimiter`, non-blocking lanes, two-phase audit writes, and
  `/healthz`.
- `src/colab_mcp/server.py`: `BoundedThreadingHTTPServer` (`max_workers=8`,
  `max_pending=16`), `McpRequestHandler` (`Connection: close`, chunked/capped
  POST), signal shutdown, and re-export layer.

## Conventions

- Keep Python, shell scripts, and wrappable Markdown within 80 columns.
- Use `from __future__ import annotations` in Python modules; keep runtime
  dependencies limited to Python stdlib plus `dev-python/cryptography`.
- Format shell commands with sorted GNU `--long` flags where supported (except
  `awk`/`mawk`).
- Keep `flake8 src tests` (`.flake8`: `max-line-length = 80`,
  `max-complexity = 15`) and `mypy --strict` clean; run `./lint.sh` before
  commits or pull requests.

## Security & Protocol Invariants

- Long-lived secrets stay on host behind
  `LoadCredential=colab-mcp:/etc/colab-mcp` (`root:root`, `0600` files); never
  log, return, or cache minted raw tokens in audit records or error messages.
- `colab_adc.json` must carry `quota_project_id`; every upstream Colab MCP call
  must send `X-Goog-User-Project: <quota_project_id>` or `create_runtime` fails
  with HTTP `403`.
- The broker locally rejects `execute_code` calls passing both `session` and
  `runtime` with `policy_rejected` before forwarding single-target calls
  upstream; full JSON Schema validation applies to `CUSTOM_TOOL_MAP` tools.
- Contents API root is `/` while runtime `cwd` is `/content`, and PUT creates
  mode `0o644`. Always write under `content/.colab-broker/...` and keep
  `SUPPORTS_POSIX_MODE = False` until runtime mode handling exists.
- GitHub App permission allowlist is strictly
  `{contents, pull_requests, workflows, metadata}`. `workflows: write` is
  enabled by default per owner decision (accepted feature-branch Actions-secrets
  risk); reject any other permission key with `policy_rejected`.
- Fail-closed pre-flight `started` audit writes gate `create_runtime`,
  `create_session`, `execute_code`, `inject_gcp_token`, `inject_github_token`,
  and `s3_presign`. Teardown (`delete_runtime`, `delete_session`) and read-only
  tools never abort on audit write failure.
- Never add mutating or deleting audit log tools.

## Related Repositories

Sibling checkouts sit at `../<repo>`:

- `../automatic-journey`: Gentoo overlay (`net-misc/colab-mcp` and
  `net-proxy/mcp-auth-proxy@.service`).
- `../potential-memory`: Ansible playbook (`roles/colab_mcp`).
- `../fluffy-couscous` and `../glowing-computing-machine`: style references.
