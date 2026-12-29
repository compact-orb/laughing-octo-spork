# AGENTS.md

`colab-mcp` is a single-user Python 3.11+ MCP broker running on Gentoo behind
NGINX and `mcp-auth-proxy@colab-mcp` for `gemini.google.com`. It passes through
Google's 10 `https://colaboratory.googleapis.com/mcp` tools, mints 1-hour GCP
Compute Engine and GitHub App installation tokens, signs Bunny Storage S3
presigned URLs, lists S3 objects, and exposes read-only scrubbed JSONL audit
logs.

## Source Map

- `src/colab_mcp/config.py`: Env and `/etc/colab-mcp` credential loader with
  startup validation (`ConfigError`, `BrokerError`).
- `src/colab_mcp/scrub.py`: Mutex-guarded exact-value TTL scrubber (64 total
  entries across raw + URL-encoded forms, up to 32 distinct secrets when both
  differ, 90m TTL) plus regex backstops.
- `src/colab_mcp/audit.py`: `RotatingFileHandler` (`5x10 MiB`, bare
  `%(message)s`), `schema_version: 1`, 8 KiB cap, 64 KiB backward chunked scan
  with 4 MiB budget and `[ts, request_id, phase]` cursor.
- `src/colab_mcp/upstream_colab.py`: `http.client` adapter for Colab MCP with
  ADC refresh, `X-Goog-User-Project`, `selectors` SSE relay, and 64 KiB output
  truncation.
- `src/colab_mcp/contents_api.py`: Jupyter Contents API PUT adapter targeting
  `content/.colab-broker/...` (`SUPPORTS_POSIX_MODE = False`).
- `src/colab_mcp/providers/gcp.py`: RS256 JWT mint for sandbox Compute Engine.
- `src/colab_mcp/providers/github.py`: RS256 JWT mint for GitHub App with
  strict allowlist `{contents, pull_requests, workflows, metadata}`.
- `src/colab_mcp/providers/bunny_s3.py`: Path-style `AWS4-HMAC-SHA256` signer
  and `ListObjectsV2` parser.
- `src/colab_mcp/server.py`: `BoundedThreadingHTTPServer` (`max_workers=8`),
  `Connection: close`, non-blocking lanes, rate limits, two-phase audit writes,
  and `/healthz`.

## Conventions

- Keep Python, shell scripts, and wrappable Markdown within 80 columns.
- Use `from __future__ import annotations` in Python modules; keep runtime
  dependencies limited to Python stdlib plus `dev-python/cryptography`.
- Format shell commands with sorted GNU `--long` flags where supported (except
  `awk`/`mawk`).
- Keep `flake8 --max-line-length=80` and `mypy --strict` clean; run
  `./lint.sh` before commits or pull requests.

## Security & Protocol Invariants

- Long-lived secrets stay on host behind
  `LoadCredential=colab-mcp:/etc/colab-mcp` (`root:root`, `0600` files); never
  log, return, or cache minted raw tokens in audit records or error messages.
- `colab_adc.json` must carry `quota_project_id`; every upstream Colab MCP call
  must send `X-Goog-User-Project: <quota_project_id>` or `create_runtime` fails
  with HTTP `403`.
- Upstream Colab MCP enforces the `execute_code` `oneof target` constraint
  (`session` or `runtime`, never both); the broker validates schemas only for
  `CUSTOM_TOOL_MAP` tools and forwards `execute_code` arguments verbatim.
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
