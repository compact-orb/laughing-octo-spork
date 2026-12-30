# Colab Broker MCP Server (`laughing-octo-spork`)

*   **Author:** compact-orb
*   **Status:** Phase 0 & Phase 1b Implemented
*   **Date:** 2026-12-29

--------------------------------------------------------------------------------

## Overview

`laughing-octo-spork` (service slug `colab-mcp`) is a single-user Python Model
Context Protocol (MCP) server built for an always-on Gentoo host (currently on
Oracle Cloud free tier, sized to also fit a 1 GB RAM `e2-micro` contingency)
behind NGINX and `mcp-auth-proxy` (an OAuth2/OIDC reverse proxy for MCP
endpoints). Its only client is `gemini.google.com`.

The server forwards runtime lifecycle and code-execution calls to Google's
hosted Colab MCP endpoint
([colaboratory.googleapis.com/mcp](https://colaboratory.googleapis.com/mcp))
and adds three host-side capabilities backed by `root:root 0600` secrets loaded
through systemd `LoadCredential=`:

*   1-hour OAuth2 access tokens for a dedicated sandbox Google Cloud project
    (Compute Engine fallback VMs when Colab lacks a feature such as nested
    virtualization).
*   1-hour GitHub App installation tokens for pulling, pushing non-default
    branches, and opening pull requests across all of the user's repositories
    (with optional per-request `repositories` downscoping).
*   Direct Colab-to-Bunny-Storage-S3 access using a dedicated sandbox storage
    zone ([docs.bunny.net/storage/s3](https://docs.bunny.net/storage/s3)) with
    server-minted AWS SigV4 presigned URLs plus a host-side listing tool, so
    bulk object payloads bypass the Gentoo host's disk and bandwidth.

Every MCP call is written to a secret-scrubbed, append-only, versioned JSONL
audit log inside the service's `StateDirectory` and exposed read-only via a
paginated MCP tool (`read_audit_log`). The existing email MCP server
(`mail-mcp`, an upstream Rust binary using `axum`/`rmcp`) stays unmodified on
legacy `mcp-auth-proxy.service` (`127.0.0.1:8002` -> `127.0.0.1:8001`). This
deliberately defers the `mail-mcp` cutover described in
[concepts_brief.md](../../concepts_brief.md#gate-0-verification--resolved-risk-posture)
(item 4) to avoid unnecessary cutover risk during initial `colab-mcp`
rollout.

Rollout proceeds through five staged milestones detailed in
`## Detailed Implementation Plan`: **Phase 0** (Gate 0 live upstream/host smoke
tests), **Phase 1a** (minimal end-to-end vertical prototype), **Phase 1b**
(full `laughing-octo-spork` Python package and tests), **Phase 2**
(`automatic-journey` Gentoo overlay packaging), and **Phase 3**
(`potential-memory` opt-in Ansible role).

Related repositories and project conventions:

*   `automatic-journey`: personal Gentoo Portage overlay hosting ebuilds and
    hardened systemd units (`net-mail/mail-mcp`, `net-proxy/mcp-auth-proxy`).
*   `potential-memory`: Gentoo `ansible-pull` playbook configuring services,
    NGINX vhosts, and GPG-verified repository pulls (`repo.asc` is the GPG
    public key file used to verify pulled commit signatures).
*   `fluffy-couscous` and `glowing-computing-machine`: sibling repos defining
    the `AGENTS.md` (agent onboarding guide), `EGM.md` (Elephant-Goldfish
    Model subsystem blueprints), `control-server` (C++17 daemon demonstrating
    `LoadCredential=`), 80-column line limits (exempting long URLs, tables, and
    unbreakable string literals as in Linux kernel style), sorted GNU `--long`
    flags (except `awk`/`mawk`), and offline mocked unit tests.

## The Problem

The current setup uses a thin proxy on Bunny Edge Scripts authenticated with
Google Cloud Application Default Credentials (ADC) so `gemini.google.com` can
call [colaboratory.googleapis.com/mcp](https://colaboratory.googleapis.com/mcp).
That allows spinning up Colab runtimes (included in the user's AI Pro plan at
no extra instance cost) and running Python code, but leaves three gaps:

1.  **No usable persistent storage across ephemeral runtimes.** Google Drive
    mounting (`colab drivemount`) relies on an undocumented tunnel endpoint
    and interactive browser consent, while exposing personal Drive files to an
    untrusted VM. Running `rclone` inside Colab risks runtime termination
    based on observed platform enforcement under
    [Colab Additional Terms of Service](https://research.google.com/colaboratory/tos_v6.html)
    (prohibited-use and resource-abuse restrictions).
2.  **No safe way to give Colab `gcloud` or `gh`/`git` access.** Storing
    long-lived keys, Vaultwarden credentials, or secret files in S3 lets
    prompt-injected code inside Colab steal credentials stored in that vault
    or accessible to the leaked key.
3.  **No inspectable audit history.** When an agent behaves unexpectedly,
    there is no secret-scrubbed, append-only record of what MCP calls ran,
    what tokens were minted, or which upstream execution IDs were used.

Moving the broker onto the always-on Gentoo host reuses the `LoadCredential=`
secret-isolation pattern from `mail-mcp` and `control-server`, adds direct S3
presigned URLs and 1-hour token minting, and keeps long-lived keys off Colab.

## Goals

*   **Upstream parity:** Pass through all 10 tools on
    [colaboratory.googleapis.com/mcp](https://colaboratory.googleapis.com/mcp)
    with unchanged names and input/output schemas (new capabilities are
    additive tools only).
*   **Host secret isolation & systemd hardening:** Store all long-lived
    credentials as `root:root 0600` files under `/etc/colab-mcp/`, load them
    via systemd `LoadCredential=colab-mcp:/etc/colab-mcp`, and match or beat
    `mail-mcp.service`'s offline `systemd-analyze security` exposure score of
    **`1.2 OK`** (measured with `systemd 261.2` on 2026-12-29 against
    `automatic-journey/net-mail/mail-mcp/files/mail-mcp.service`; re-verified
    on the target host in Phase 0).
*   **1-hour token brokering:** Mint 1-hour OAuth2 tokens for the sandbox GCP
    Compute Engine project and 1-hour GitHub App installation tokens
    (supporting optional per-request `repositories` scoping while keeping
    all-repo installation access; default branches protected by GitHub
    Repository Rulesets).
*   **Direct S3 sandbox transfers:** Keep Bunny Storage S3 keys on the host and
    serve `s3_list` plus short-lived AWS SigV4 presigned `GET`/`PUT` URLs
    signed with Python stdlib `hmac`/`hashlib`, so bulk object payloads travel
    directly between Colab and Bunny Storage.
*   **Inspectable, bounded audit trail:** Write append-only, secret-scrubbed,
    versioned JSONL records (`schema_version: 1`, 50 MiB total cap via stdlib
    `RotatingFileHandler`, `request_id` correlation across hops, pre-flight
    fail-closed check on capability-granting calls) readable via paginated
    `read_audit_log`.
*   **Additive rollout alongside `mail-mcp` (no restarts or port conflicts):**
    Ship `mcp-auth-proxy@.service` additively alongside unmodified
    `mcp-auth-proxy.service` and leave `mail-mcp` (`8001`/`8002`) unmodified.
    Run `colab-mcp` on `8003`/`8004`, targeting <40 MiB idle RSS inside
    systemd memory caps (`MemoryHigh=96M`, `MemoryMax=160M`).
*   **Timeout resilience:** Set NGINX `proxy_read_timeout` to `660s`
    (`proxy_buffering: false` in Ansible, emitting `proxy_buffering off;`) and
    pass through `executionId` so callers can reattach to 600s Colab runs
    after dropped HTTP requests without running code twice.
*   **Repository conventions:** Follow `fluffy-couscous` and
    `glowing-computing-machine` style rules (`AGENTS.md` <=160 lines, `EGM.md`
    blueprints, <=80 chars/line with the exceptions listed in `## Overview`,
    sorted GNU `--long` options except `awk`/`mawk`, `./lint.sh`, and offline
    mocked tests).

## Non-Goals

*   Storing, creating, or managing arbitrary user passwords or Vaultwarden
    entries from Gemini.
*   Mounting personal Google Drive (`colab drivemount`) or running `rclone`
    inside Colab runtimes.
*   Using GCE Spot VMs as the primary compute target (Colab AI Pro remains
    primary; Spot VMs are fallback-only).
*   Supporting MCP clients other than `gemini.google.com` or serving
    multi-user/public access to the user's Colab account.
*   Building a custom Jupyter WebSocket executor for rich images or plots in
    v1 (upstream text-only output capped at 1 MiB per field as observed in
    `colaboratory.googleapis.com/mcp` `tools/list` on 2026-12-29 stays as-is,
    verified in Phase 0, with broker truncation at 64 KiB total per field).
*   Proxying bulk S3 file transfers through the Gentoo host or storing bulk
    workspaces in `StateDirectory`.
*   Migrating or modifying `mail-mcp` or its existing `mcp-auth-proxy.service`
    configuration in this rollout.

## Critical User Journeys (CUJs)

### CUJ 1: Run Python Code on Colab from `gemini.google.com`

*   **Given:** `gemini.google.com` is connected to `colab-mcp` through NGINX
    and `mcp-auth-proxy@colab-mcp`, and `/etc/colab-mcp/colab_adc.json` is
    loaded via `LoadCredential=`.
*   **When:** Gemini calls `create_runtime` and `execute_code` (passing a UUID
    `executionId`), and either the script completes or the HTTP stream drops
    before the 600-second upstream deadline.
*   **Then:** Upstream calls pass through unchanged with `request_id` recorded
    in audit logs; final text fields larger than 64 KiB total are truncated to
    head + marker + tail fitting within 64 KiB; on dropped connections, Gemini
    re-calls `execute_code` with the same `session` and `executionId` to
    reattach; and call metadata is appended to `audit.jsonl`.

### CUJ 2: Persist Large Artifacts via Bunny Storage S3 Sandbox

*   **Given:** `/etc/colab-mcp/bunny_s3.json` is loaded on the Gentoo host and
    Colab has an active runtime.
*   **When:** Gemini calls `s3_list` to inspect objects, calls `s3_presign` for
    short-lived `PUT` or `GET` URLs, and runs code in Colab transferring files
    directly against Bunny Storage.
*   **Then:** Bulk object bytes travel directly between Colab and Bunny Storage
    (only small metadata calls and audit lines touch the Gentoo host); no S3
    secret key enters Colab; and each call is logged with object key, verb, and
    expiry (registered query signatures are redacted before writing).

### CUJ 3: Work on a GitHub Repository from Colab

*   **Given:** `/etc/colab-mcp/github_app.json` and `github_app.pem` are
    loaded on the host, and GitHub Repository Rulesets block direct pushes to
    default branches.
*   **When:** Gemini calls `inject_github_token` (optionally passing
    `repositories[]` and `permissions{}` within the broker allowlist), the
    broker writes the 1-hour raw installation token into Colab via the Jupyter
    Contents API (`SUPPORTS_POSIX_MODE = False`, default mode `0o644`), and
    Colab pushes to a feature branch and opens a pull request.
*   **Then:** The long-lived App private key never leaves the Gentoo host;
    direct pushes to protected default branches fail at GitHub; repos verified
    against `repo.asc` (such as `potential-memory`) still require human
    GPG-signed commits/merges on `main`; and the audit log records token
    scope, repo list, token fingerprint, and expiry.

### CUJ 4: Launch a Fallback GCE Spot VM from Colab

*   **Given:** `/etc/colab-mcp/gcp_sa.json` for the dedicated sandbox GCP
    project (sharing the user's billing account with existing budget alerts)
    is loaded on the host.
*   **When:** A task needs features Colab lacks (such as nested
    virtualization), Gemini calls `inject_gcp_token`, the broker writes the
    1-hour raw Compute Engine access token into
    `/content/.colab-broker/gcp-token` via the Contents API
    (`SUPPORTS_POSIX_MODE = False`, default mode `0o644`) for
    `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`, and Colab runs `gcloud` to create and
    delete a Spot VM.
*   **Then:** The Service Account private key never leaves the Gentoo host;
    the token expires after 1 hour; and the audit log records project ID,
    scope, token fingerprint, and expiry.

### CUJ 5: Investigate Anomalous Activity via Read-Only Audit Logs

*   **Given:** The user suspects unexpected agent behavior and asks Gemini to
    review recent MCP activity.
*   **When:** Gemini calls `read_audit_log` with filters (`since`, `until`,
    `tool`, `request_id`, `limit`, `cursor`).
*   **Then:** The server returns newest-first, bounded metadata summaries
    scrubbed of matching secrets; no MCP tool can edit, truncate, or delete
    audit files; total audit storage stops at 50 MiB; and if the pre-flight
    `started` audit write fails, capability-granting calls abort with
    `audit_write_failed` while teardown calls proceed with `stderr`
    (`journald`) fallback logging.

### CUJ 6: Additive Rollout Alongside `mail-mcp`

*   **Given:** `mail-mcp` is already running behind legacy
    `mcp-auth-proxy.service` (`127.0.0.1:8002` -> `127.0.0.1:8001`).
*   **When:** `automatic-journey` installs `mcp-auth-proxy@.service` alongside
    the unmodified legacy unit plus `net-misc/colab-mcp`, and
    `potential-memory` deploys `roles/colab_mcp/` (`8004` -> `8003`).
*   **Then:** `mail-mcp` experiences zero restarts or port conflicts;
    `colab-mcp.service` passes `systemd-analyze verify`, matches or beats
    `mail-mcp.service`'s offline `1.2 OK` exposure score (re-verified on host
    in Phase 0), and stays inside `MemoryMax=160M`; rollback stops
    `colab-mcp.service` and `mcp-auth-proxy@colab-mcp.service` and disables
    the NGINX vhost.

## Technical Plan (Architecture)

`colab-mcp` is a single-process Python HTTP server speaking MCP Streamable HTTP
on `127.0.0.1:8003`, fronted by `mcp-auth-proxy@colab-mcp` (`127.0.0.1:8004`)
and NGINX. `potential-memory`'s `roles/nginx/tasks/service_vhost.yml` accepts
`prefix`, `vhost_name`, `upstream`, `proxy_buffering: false`,
`proxy_read_timeout: 660s` (sets both `proxy_read_timeout` and
`proxy_send_timeout`), and `extra_location_config:
["proxy_set_header X-Request-ID $request_id;"]` (since `vhost.conf.j2` does not
emit `X-Request-ID` by default).

```text
gemini.google.com
      | HTTPS (Streamable HTTP MCP)
      v
    NGINX (TLS, proxy_buffering off, proxy_read_timeout 660s, X-Request-ID)
      | HTTP 127.0.0.1:8004
      v
mcp-auth-proxy@colab-mcp (OAuth2/OIDC front door)
      | HTTP 127.0.0.1:8003
      v
colab-mcp (Python broker, DynamicUser=yes, LoadCredential=)
  |-- Proxy adapter ----------> https://colaboratory.googleapis.com/mcp
  |-- Contents adapter -------> <connectionInfo.url>/api/contents/<path>
  |-- GCP token helper -------> oauth2.googleapis.com/token (RS256 JWT)
  |-- GitHub token helper ----> api.github.com (App JWT -> install token)
  |-- Bunny S3 signer --------> {region}-s3.storage.bunnycdn.com (SigV4)
  `-- Audit logger -----------> /var/lib/colab-mcp/audit.jsonl (50 MiB cap)

Colab VM <==== direct HTTPS presigned GET/PUT ====> Bunny Storage S3 zone
```

### Runtime Architecture & Concurrency Lanes

To fit a 1 GB RAM `e2-micro` contingency alongside `mail-mcp`, NGINX, and two
`mcp-auth-proxy` instances, the broker avoids heavy SDKs (`boto3`,
`google-api-python-client`, FastAPI/Uvicorn). It does not reuse `mail-mcp`'s
server code because `mail-mcp` is an upstream Rust binary (`axum`/`rmcp`).

*   **Standard library HTTP server (no keep-alive pinning):** A custom
    `BoundedThreadingHTTPServer` subclass of `http.server.HTTPServer` selects
    `AF_INET6` for IPv6-only hosts via `resolve_address_family` and dispatches
    accepted sockets onto `MAX_WORKERS = 8` daemon worker threads via a
    `queue.Queue` guarded by `BoundedSemaphore(MAX_PENDING_REQUESTS)`
    (`MAX_PENDING_REQUESTS = 16`); excess connections are closed immediately.
    Alongside those 8 workers, `tools.py` lazily creates a 4-worker
    `token-inject` `ThreadPoolExecutor` (`_TOKEN_INJECT_MAX_WORKERS = 4`,
    cleaned up via `atexit`) for `_fetch_runtime_and_mint_token()`, keeping
    peak threads well under `TasksMax=32`. `McpRequestHandler` sets
    `protocol_version = "HTTP/1.1"` with forced `Connection: close`
    (`close_connection = True`) behind loopback NGINX/proxy and
    `socket.settimeout(30)` on inbound request reads, preventing idle
    keep-alive sockets from pinning workers. Both `SIGINT` and `SIGTERM`
    trigger graceful `server.shutdown()` on a daemon thread; `server_close()`
    drains queued connections, waits up to `SHUTDOWN_GRACE_S = 15.0` for active
    requests before calling `app.upstream.abort_active()`,
    `abort_provider_connections()`, `abort_contents_connections()`, and
    `shutdown(SHUT_RDWR)` on lingering client sockets, waits via
    `_wait_for_active_requests(0.5)`, joins worker threads via
    `_join_workers(0.5)`, and records `server.drained` within
    `TimeoutStopSec=30s`. `main()` then closes upstream sockets, calls
    `close_provider_pool()`, `close_contents_pool()`, and
    `close_token_inject_executor()`, and closes `app.audit.close()` only when
    `server.drained` is `True`.
*   **Single external dependency:** `dev-python/cryptography` (in `::gentoo`)
    for RS256 signing of GCP service account and GitHub App JWTs.
*   **Non-blocking concurrency lanes (hardcoded constants):**
    *   `EXECUTE_CONCURRENCY = 2`: bounds concurrent `execute_code` upstream
        calls (which can hold sockets open up to 600s).
    *   `CONTROL_CONCURRENCY = 4`: bounds short upstream/provider calls
        (`list_*`, `get_*`, `create_*`, `delete_*`, `inject_*`, `s3_*`).
    *   Workers acquire lane semaphores **non-blockingly**
        (`semaphore.acquire(blocking=False)`), returning `quota_exceeded`
        immediately when a lane is full. Because workers never block waiting
        for a semaphore, at least 2 of the 8 workers remain free for unblocked
        `GET /healthz`, `read_audit_log`, and `delete_runtime`.
    *   During SSE relay (`http.client`, TLS verification enabled),
        `selectors.DefaultSelector` starts with `selectors.EVENT_READ` on both
        the upstream socket and the downstream client socket, checking client
        disconnects with `MSG_PEEK == b""`. Readable non-EOF client sockets are
        unregistered from the selector to prevent busy-spins, and `up_sock`
        temporarily switches to `selectors.EVENT_WRITE` on
        `ssl.SSLWantWriteError` during TLS renegotiation before restoring
        `selectors.EVENT_READ` once writable. A dropped client closes the
        upstream socket and releases the lane slot immediately even during
        silent 600s runs; Colab keeps executing and remains reattachable via
        `executionId`.
*   **Rate limits (`RATE_LIMITS`, sliding 60-second window, in-memory):**

| Bucket | Tools | Max Calls / 60s |
| --- | --- | --- |
| `runtime_create` | `create_runtime` | `4` |
| `token_inject` | `inject_gcp_token` + `inject_github_token` (combined) | `10` |
| `s3_presign` | `s3_presign` | `30` |
| `s3_list` | `s3_list` | `60` |

Excess calls return `quota_exceeded`. (No stateful active-runtime count is
tracked in memory; Colab's `list_runtimes` is the source of truth.)

### Core Modules

```text
src/colab_mcp/
  server.py            HTTP/1.1 shell, bounded worker pool, signals, re-exports
  dispatch.py          BrokerApp, /mcp JSON-RPC dispatch, lanes, rate limits,
                       two-phase audit writes, /healthz
  tools.py             Custom tool registry (ToolSpec), schemas, prechecks,
                       handlers, and audit summaries
  config.py            Env/credential loader and startup validation for all
                       providers
  http_transport.py    Shared HTTP/HTTPS connections, HttpConnectionPool,
                       liveness probe, cached TLS context, ChunkedDecoder,
                       bounded reads, and HTTP error mapping
  sse.py               Pure SSE frame buffer/parser/scrubber and 64 KiB
                       execute_code output truncation
  sse_relay.py         Non-blocking selectors SSE relay with disconnect check
  adc_auth.py          Coalesced ADC OAuth2 token refresh cache
  upstream_colab.py    Thin adapter to colaboratory.googleapis.com/mcp
  contents_api.py      Thin adapter to <connectionInfo.url>/api/contents
  providers/
    _common.py         Cached RSA key loader, RS256 JWT signer, fingerprints,
                       and shared provider HTTP/JSON helpers
    gcp.py             SA RS256 JWT -> 1-hour Compute Engine OAuth2 token
    github.py          App RS256 JWT -> 1-hour installation token
    bunny_s3.py        Path-style SigV4 ListObjectsV2 + presigned GET/PUT
  scrub.py             Dual exact-value TTL rings + regex secret scrubber
  audit.py             RotatingFileHandler JSONL writer + snapshot delegation
  audit_reader.py      Read-only cursor codec + bounded reverse log scanner
```

`config.py` owns all startup credential validation across providers; each
provider module exposes typed operation helpers, `tools.py` owns custom tool
schemas and audit summaries, and `dispatch.py` coordinates JSON-RPC routing.

### Credential Contract Table

All host secrets live `root:root 0600` under `/etc/colab-mcp/`. Required
`colab_adc.json` gates startup via
`ConditionPathExists=/etc/colab-mcp/colab_adc.json`. One static directory
credential (`LoadCredential=colab-mcp:/etc/colab-mcp`) mounts the directory
read-only inside `$CREDENTIALS_DIRECTORY/colab-mcp/`; `config.py` marks missing
optional provider files `unconfigured` without failing unit startup.

| Host File (`/etc/colab-mcp/`) | File Inside `$CREDENTIALS_DIRECTORY/colab-mcp/` | Req? | Format / Schema |
| --- | --- | --- | --- |
| `colab_adc.json` | `colab_adc.json` | Yes | Google `authorized_user` JSON: `type`, `client_id`, `client_secret`, `refresh_token`, `quota_project_id` |
| `gcp_sa.json` | `gcp_sa.json` | No | Service Account JSON: `type`, `project_id`, `client_email`, `private_key`, `token_uri` |
| `github_app.json` | `github_app.json` | No* | JSON: `app_id` (int/str), `installation_id` (int/str) |
| `github_app.pem` | `github_app.pem` | No* | RSA private key PEM |
| `bunny_s3.json` | `bunny_s3.json` | No | JSON: `region`, `bucket`, `access_key_id`, `secret_access_key` |

`*` `github_app.json` and `github_app.pem` are paired; if only one exists,
startup fails non-zero as a misconfiguration.

Required provider permissions:

*   `colab_adc.json`: OAuth scope `https://www.googleapis.com/auth/colaboratory`.
*   `gcp_sa.json`: Compute Instance Admin (`roles/compute.instanceAdmin.v1`) on
    the dedicated sandbox GCP project only.
*   GitHub App installation: `contents: write`, `pull_requests: write`,
    `workflows: write`, `metadata: read`.

Front-door proxy files (`mcp-auth-proxy@colab-mcp`, matching
`automatic-journey/net-proxy/mcp-auth-proxy/files/mcp-auth-proxy.service`):

*   `/etc/mcp-auth-proxy/colab-mcp.env` (Ansible-rendered, `root:root 0600`):
    `DATA_PATH=/var/lib/mcp-auth-proxy/colab-mcp`, `EXTERNAL_URL`,
    `LISTEN=127.0.0.1:8004`, `MCP_AUTH_PROXY_TARGET=http://127.0.0.1:8003`,
    `NO_AUTO_TLS=true`, `REFRESH_TOKEN_GRACE_PERIOD=60s`,
    `TRUSTED_PROXIES=127.0.0.1/32`.
*   `/etc/mcp-auth-proxy/colab-mcp.secrets.env` (host-managed,
    `root:root 0600`): `sigbit/mcp-auth-proxy` OAuth2/OIDC or `PASSWORD_HASH`
    secrets gating service startup. `DATA_PATH` stores `mcp-auth-proxy` OAuth
    client and token state.

### MCP Streamable HTTP & JSON-RPC Contract

*   **Endpoints:** `POST /mcp` (JSON-RPC 2.0), `GET /mcp` -> `405 Method Not
    Allowed` (`Allow: POST, DELETE`), `DELETE /mcp` -> `204 No Content`,
    `GET /healthz` (unauthenticated loopback only; never proxied by NGINX),
    and HTTP `404` on unknown routes (`GET`, `DELETE`, `POST`). `POST /mcp`
    enforces `MAX_POST_BODY_BYTES = 1024 * 1024` (returning HTTP `413` with
    JSON-RPC `-32700`), decodes `Transfer-Encoding: chunked` request bodies
    via `ChunkedDecoder`, returns HTTP `400` with `-32700` on missing/invalid
    `Content-Length`, truncated/malformed chunked bodies, or malformed UTF-8
    JSON, and returns HTTP `400` with JSON-RPC `-32600` when the parsed body
    is not a JSON object with `"jsonrpc": "2.0"`.
*   **JSON-RPC methods:** `initialize` (answered locally with
    `protocolVersion: "2025-03-26"`, `serverInfo: {"name": "colab-mcp",
    "version": "0.1.0"}`, `capabilities: {"tools": {}}`), any notification
    (`notifications/*`) or `id`-less request (HTTP `202 Accepted` with empty
    body), `ping`, `tools/list` (passed through directly without caching,
    merging the 5 local tool descriptors; control-lane exhaustion, upstream
    `BrokerError`, or unexpected exceptions return JSON-RPC `-32603` on HTTP
    `200`, while structured upstream JSON-RPC error objects are scrubbed and
    forwarded), and `tools/call`. Unrecognized methods return JSON-RPC
    `-32601` on HTTP `200`; invalid `params` or custom tool schema failures
    return JSON-RPC `-32602` on HTTP `200`.
*   **Framing & session header:** Local and buffered calls return
    `application/json`; upstream `text/event-stream` responses relay via
    `http.client` with chunked HTTP/1.1 framing. Forward `Mcp-Session-Id` if
    present (upstream did not emit it during Phase 0). Send
    `X-Goog-User-Project: <quota_project_id>` on every upstream Colab MCP call
    (required by `colaboratory.googleapis.com`; omitting it causes `403` on
    `create_runtime`).
*   **Upstream passthrough (10 tools):** `list_runtime_specs`,
    `get_subscription`, `list_runtimes`, `get_runtime`, `create_runtime`,
    `delete_runtime`, `create_session`, `list_sessions`, `delete_session`,
    `execute_code`.
    *   `colab_adc.json` refreshes via `https://oauth2.googleapis.com/token`
        (`grant_type=refresh_token`, `client_id`, `client_secret`,
        `refresh_token`) with a 300s expiry skew, monotonic clock, lock-free
        coalesced leader wait (`_RefreshFlight` with `threading.Event` so
        `_token_lock` is never held across network I/O), CAS invalidation,
        and a single HTTP `401` invalidation-and-retry before returning
        `token_expired`.
    *   `UpstreamColabClient` pools up to `MAX_IDLE_CONNECTIONS = 4` idle
        connections (`IDLE_CONNECTION_TTL_S = 60.0`), retries stale pooled
        sockets on pre-write failures or idempotent methods/tools, caps
        buffered responses at `MAX_RESPONSE_BYTES = 4 MiB` and SSE frames at
        `MAX_SSE_FRAME_BYTES = 4 MiB`, and scrubs HTTP 2xx JSON/SSE payloads
        (recursively registering and structurally redacting
        `connectionInfo.token`, including nested JSON inside `text` fields, on
        scrubbed 2xx responses, while internal `get_runtime_connection_info()`
        passes `scrub_response=False` to extract and register the raw proxy
        token).
    *   `request_id` comes from `X-Request-ID` (or generated UUIDv4), recorded
        in audit entries, and forwarded upstream (accepted in Phase 0).
    *   **Truncation vs. SSE streaming:** SSE progress notifications relay
        frame-by-frame immediately. Verified in Phase 0: `execute_code` returns
        `text/event-stream` with `result.structuredContent.{executionCount,
        executionId, session, stdout}` (and a JSON-stringified copy in
        `result.content[].text`). Text fields (`stdout`, `stderr`, `result`)
        exceeding `OUTPUT_CAP_BYTES = 65536` in the final frame subtract the
        `\n...[truncated <N> bytes]...\n` marker bytes from `OUTPUT_CAP_BYTES`
        before splitting head and tail (UTF-8 safe with `errors="replace"`).
        Reattachment is pure upstream passthrough (re-calling `execute_code`
        with the same `session` and `executionId`; verified live in Phase 0).

### Additive Custom Tools (Explicit Injection Only)

Runtimes start credential-free; no automatic injection occurs during
`create_runtime`. All 5 custom tools stay visible in `tools/list`; invoking a
tool whose optional provider is `unconfigured` returns `isError: true` with
`error_class: "auth_error"` (`"provider <name> is unconfigured on host"`).

*   **`inject_gcp_token`**
    *   *Input:* `{"runtime_id": string}` (`additionalProperties: false`,
        required: `["runtime_id"]`; format `runtimes/{id}`).
    *   *Behavior:* Mints 1-hour OAuth2 token with scope
        `https://www.googleapis.com/auth/compute` from `gcp_sa.json`; fetches
        `connectionInfo` (`url`, `token`) via `get_runtime` and registers
        `connectionInfo.token` and the minted token in `scrub.py`; ensures
        Contents API directory `content/.colab-broker` exists (Phase 0 proved
        the Contents API root is `/` while runtime `cwd` is `/content`) and
        writes the **raw plain-text OAuth2 access token string** (no JSON
        wrapper, matching `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`) to Contents API
        path `content/.colab-broker/gcp-token` (landing at
        `/content/.colab-broker/gcp-token`) via `PUT`
        (`{"type": "file", "format": "text", "content": ...}`, header
        `X-Colab-Runtime-Proxy-Token`, 30s connect / 60s read timeout). Phase 0
        observed default mode `0o644` (`SUPPORTS_POSIX_MODE = False`), so
        `/content/.colab-broker` should be created `0700` (or the token file
        pre-created `0600`) prior to calling `inject_gcp_token` rather than
        running `chmod 600` afterward.
    *   *Output:* `path`, `project_id`, `scope`, `token_fingerprint`
        (`sha256:<12hex>`), `expires_at`, `mode_verified` (bool), `env`
        (`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=/content/.colab-broker/gcp-token`,
        `CLOUDSDK_CORE_PROJECT`).
*   **`inject_github_token`**
    *   *Input:* `{"runtime_id": string, "repositories"?: string[],
        "permissions"?: object}` (`additionalProperties: false`, required:
        `["runtime_id"]`).
    *   *Behavior:* Mints 1-hour installation token via
        `POST /app/installations/{installation_id}/access_tokens` using
        `github_app.json` + `github_app.pem`. Enforces a **strict allowlist**:
        `metadata` (`read` only), `contents` (`read`|`write`), `pull_requests`
        (`read`|`write`), and `workflows` (`read`|`write`). Any key outside
        `{contents, pull_requests, workflows, metadata}` (including
        `administration`, `secrets`, `environments`, `actions`, `packages`,
        `deployments`, `checks`, `issues`, `pages`, `repository_hooks`,
        `security_events`, `vulnerability_alerts`) or invalid level is rejected
        with `policy_rejected`. Default permissions when omitted:
        `{"contents": "write", "pull_requests": "write", "workflows": "write",
        "metadata": "read"}` (author accepted that default `workflows: write`
        allows non-default-branch Actions YAML to run with repository Actions
        secrets). Registers the token in `scrub.py` and writes the **raw
        plain-text `ghs_*` token string** to Contents API path
        `content/.colab-broker/github-token` (landing at
        `/content/.colab-broker/github-token`) via `PUT` (same `0700`/`0600`
        pre-flight guard as `inject_gcp_token`).
    *   *Output:* `path`, `repositories`, `permissions`, `token_fingerprint`
        (`sha256:<12hex>`), `expires_at`, `mode_verified` (bool), `setup`
        (`export GH_TOKEN="$(cat /content/.colab-broker/github-token)"` and a
        `git config --global credential.helper` snippet reading the file
        without putting the token in argv).
*   **`s3_list`**
    *   *Input:* `{"prefix"?: string, "limit"?: int (default 50, max 100),
        "continuation_token"?: string}` (`additionalProperties: false`).
    *   *Behavior:* Calls Bunny Storage S3 `ListObjectsV2` host-side using
        path-style `AWS4-HMAC-SHA256` (signing region from `bunny_s3.json`,
        service `s3`). Parses XML errors into structured error classes.
    *   *Output:* `objects` (`[{key, size, etag, last_modified}]`),
        `next_continuation_token`.
*   **`s3_presign`**
    *   *Input:* `{"key": string, "method": "GET"|"PUT",
        "expires_seconds"?: int (default 900, max 3600)}`
        (`additionalProperties: false`, required: `["key", "method"]`).
    *   *Behavior:* Validates `key` (rejects leading `/`, `..` segments, NUL,
        and control chars with `policy_rejected`), signs path-style
        `AWS4-HMAC-SHA256` query URL with stdlib `hmac`/`hashlib`, and
        registers the resulting `X-Amz-Signature` in `scrub.py`.
    *   *Output:* `url`, `method`, `key`, `expires_at`.
*   **`inject_s3_credentials` *(Phase 0 fallback only)***
    *   Not exposed in normal deployments. Designed and enabled **replacing
        `s3_presign`** only if Phase 0 proves Bunny Storage S3 rejects SigV4
        presigned `PUT`/`GET`; writes sandbox-zone JSON
        (`region`, `bucket`, `endpoint`, `access_key_id`, `secret_access_key`)
        to `/content/.colab-broker/bunny-s3.json`.
*   **`read_audit_log`**
    *   *Input:* `{"since"?: RFC3339, "until"?: RFC3339, "tool"?: string,
        "request_id"?: string, "limit"?: int (default 50, max 200),
        "cursor"?: string}` (`additionalProperties: false`).
    *   *Behavior:* Read-only newest-first 64 KiB chunked backward scan over
        `audit.jsonl`, `audit.jsonl.1`..`.4` (inclusive `since`/`until`, hard
        4 MiB per-call scan budget returning `next_cursor` on partial scans,
        opaque base64url cursor carrying `[ts, request_id, phase, file_id,
        byte_offset]` with backward-compatible `[ts, request_id, phase]`
        decoding and timestamp binary-search fallback). Via MCP `tools/call`,
        `validate_tool_schema` rejects out-of-range `limit` (1..200) with
        JSON-RPC `-32602`, while malformed `since`/`until` or invalid `cursor`
        return `policy_rejected` (direct `AuditLogger.query()` calls also
        raise `InvalidCursorError` on `limit > 200`). Returns bounded metadata
        summaries only.
    *   *Output:* `entries[]`, `next_cursor`, `audit_degraded` (`true` if any
        audit write failed since process startup — sticky until restart even
        after later writes succeed — or if any malformed JSONL line was
        skipped (`corrupt_seen`) or any file open/stat/read error occurred
        (`read_error`) during the scan).

### Startup, Health Check & Error Taxonomy

`GET /healthz` returns HTTP `200` when `ok: true` and HTTP `503` when
`ok: false`, with body `{"ok": bool, "providers": {"colab": ..., "gcp": ...,
"github": ..., "bunny_s3": ...}, "audit_log_writable": bool,
"audit_degraded": bool, "uptime_s": int}` (zero upstream calls, zero secrets).
`ok` is `true` iff `colab` is `"configured"`, `audit_log_writable` is `true`,
and `audit_degraded` is `false` (optional providers marked `"unconfigured"`
keep `ok: true`). Unlike `read_audit_log`'s sticky write-loss latch,
`/healthz`'s `audit_degraded` tracks recoverable live write health and returns
to `false` (HTTP `200`) once a subsequent audit write succeeds. Allowed
`providers.<name>` enum: `"configured" | "unconfigured" | "error"`.

Request processing order: HTTP body/JSON-RPC parse (`-32700` / `-32600`) ->
schema/argument validation (`-32602`, including `validate_tool_schema` bounds
for `read_audit_log.limit` 1..200, `s3_list.limit` 1..100,
`s3_presign.expires_seconds` 1..3600, and `s3_presign.method` `GET`|`PUT`) ->
`execute_code` mutual-exclusion check (`session` + `runtime` ->
`policy_rejected`) and provider-configured / allowlist / key validation
(`isError: true`; for `inject_github_token`, `permissions` is validated here
before the pre-flight audit write, while `repositories` is validated inside
`mint_token`) -> rate-limit & non-blocking concurrency lane check
(`quota_exceeded`) -> pre-flight `phase: "started"` audit write ->
upstream/provider call -> post-call `phase: "completed"` audit write.

Runtime/policy/upstream tool errors return MCP `isError: true` with
`{"error_class": string, "http_status": int|null, "message": string}`
(scrubbed via `scrub.py`):

| Upstream / Condition | `error_class` |
| --- | --- |
| Missing/invalid ADC, unconfigured provider, invalid/non-RSA PEM, unsupported GCP/GitHub/ADC URL scheme, token refresh failure, or HTTP `401` (GCP HTTP `400`/`401`) on GCP/GitHub provider calls | `auth_error` |
| HTTP `401` on Colab MCP (after single token-invalidation retry) or Contents API call | `token_expired` |
| HTTP `403`, bad S3 key, disallowed GitHub permission or invalid `repositories`, `execute_code` with both `session` and `runtime`, malformed `since`/`until` or invalid `cursor`, S3 `AccessDenied`/`SignatureDoesNotMatch` | `policy_rejected` |
| HTTP `404` on Colab runtime/session, Contents API, or GitHub installation/repository, `get_runtime` `isError`, or S3 `NoSuchBucket`/`NoSuchKey` | `runtime_not_found` |
| HTTP `429`, S3 `SlowDown`, lane full, or rate limit exceeded | `quota_exceeded` |
| Socket timeout, SSE deadline exceeded, or HTTP `504` | `upstream_timeout` |
| Pre-flight `started` audit write I/O error | `audit_write_failed` |
| Broker shutting down during an active SSE relay or on a closed connection pool | `server_shutdown` |
| Unexpected uncaught exception inside tool dispatch | `internal_error` |
| Other HTTP 4xx/5xx, unsupported Bunny S3 URL scheme, XML/JSON error, response cap exceeded, or transport error | `upstream_error` |

### Audit Log Schema, Rotation & Secret Scrubbing

```json
{
  "schema_version": 1,
  "ts": "2026-12-29T09:15:00.123456Z",
  "request_id": "uuid-v4",
  "tool": "inject_github_token",
  "phase": "started",
  "duration_ms": null,
  "runtime_id": "runtimes/r-...",
  "execution_id": null,
  "status": "pending",
  "error_class": null,
  "upstream_status": null,
  "bytes_in": 124,
  "bytes_out": 0,
  "truncated": false,
  "summary": {
    "repositories": ["example"],
    "permissions": {"contents": "write", "pull_requests": "write"}
  }
}
```

Field enums: `phase` is `"started" | "completed"`; `status` is
`"pending" | "ok" | "error"`. Timestamps use UTC RFC 3339 with microsecond
precision so `[ts, request_id, phase]` uniquely orders every record.

*   **Two-phase fail-closed rule:** Capability-granting and side-effecting
    tools (`create_runtime`, `create_session`, `execute_code`,
    `inject_gcp_token`, `inject_github_token`, `s3_presign`, or fallback
    `inject_s3_credentials`) write a `phase: "started"` line *before* minting
    or calling upstream; failure aborts with `audit_write_failed`. If the
    post-call `completed` write fails after a side effect already ran, the
    tool returns its result with `audit_degraded: true` on non-streamed
    responses (an already-started `execute_code` SSE stream cannot be modified)
    and logs an alert to `stderr` (`journald`). Teardown (`delete_runtime`,
    `delete_session`) and read-only tools (`list_*`, `get_*`, `s3_list`,
    `read_audit_log`) never abort on audit write errors (logging fallback to
    `stderr`/`journald`).
*   **Exact-value + regex scrubbing (`scrub.py`):** Enforces exact-value
    scrubbing via dual mutex-guarded in-process 90-minute TTL rings (each
    capped at 64 entries across raw and `urllib.parse.quote` URL-encoded forms,
    i.e., up to 32 distinct secrets per ring when both forms differ): a primary
    ring (`register_secret()`) storing minted GCP/GitHub tokens and fetched
    `connectionInfo.token` values, and an isolated ephemeral ring
    (`register_ephemeral_secret()`, used by `bunny_s3.py`) storing presigned
    URL signatures so high-volume signing cannot evict primary tokens. Redacts
    PEM blocks in a single linear pass via `_scrub_pem()` and scrubs string
    dictionary keys via `_scrub_dict_with_snapshot()`. Regex rules backstop
    unknown formats: `ya29.*`, `gh[pousr]_*` (`ghp_`, `gho_`, `ghu_`, `ghs_`,
    `ghr_`) and `github_pat_*`, `Bearer *`,
    `Authorization: AWS4-HMAC-SHA256 *`, `X-Colab-Runtime-Proxy-Token`, and AWS
    query params (preserving the key name: `X-Amz-Signature=[REDACTED]`,
    `X-Amz-Credential=[REDACTED]`, `X-Amz-Security-Token=[REDACTED]`,
    `AWSAccessKeyId=[REDACTED]`).
*   **Rotation & size cap:** Stdlib `RotatingFileHandler` with bare
    `%(message)s` formatter under a mutex caps storage at 50 MiB
    (`maxBytes=10*1024*1024`, `backupCount=4`). Before JSON serialization,
    records exceeding `8192` bytes set `"truncated": true` and run a 5-stage
    progressive fallback so JSONL stays valid and bounded: (1) truncate
    `summary` string values to 256 chars; (2) replace `summary` with
    `{"note": "summary omitted (exceeded 8 KiB cap)"}`; (3) truncate non-fixed
    envelope string fields to 256 chars; (4) drop non-envelope keys; (5)
    progressively shrink remaining non-fixed string fields to 128, 64, 32, and
    16 chars. Startup/crash logs go to `stderr` (`systemd-journald`).

### Hardened Systemd Unit Baseline (`colab-mcp.service`)

Canonical directives (grouped thematically below; emitted unit files sort keys
in `C`-locale order; target offline `systemd-analyze security` score <=
`mail-mcp.service`'s offline `1.2 OK`):

*   **`[Unit]`:** `After=network-online.target`,
    `ConditionPathExists=/etc/colab-mcp/colab_adc.json`,
    `Description=Colab Broker MCP Server`, `Wants=network-online.target`.
*   **`[Service]` basics:** `EnvironmentFile=-/etc/colab-mcp/colab-mcp.env`,
    `ExecStart=/usr/bin/colab-mcp`,
    `LoadCredential=colab-mcp:/etc/colab-mcp`,
    `Restart=on-failure`, `RestartSec=5s`, `TimeoutStopSec=30s`,
    `Type=simple`, `UMask=0077`, `WorkingDirectory=/var/lib/colab-mcp`.
*   **Isolation:** `CapabilityBoundingSet=`, `DynamicUser=yes`,
    `LockPersonality=yes`, `NoNewPrivileges=yes`, `PrivateDevices=yes`,
    `PrivateTmp=yes`, `PrivateUsers=yes`, `ProcSubset=pid`,
    `ProtectClock=yes`, `ProtectControlGroups=yes`, `ProtectHome=yes`,
    `ProtectHostname=yes`, `ProtectKernelLogs=yes`,
    `ProtectKernelModules=yes`, `ProtectKernelTunables=yes`,
    `ProtectProc=invisible`, `ProtectSystem=strict`,
    `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (retains `AF_UNIX` for
    local NSS/`systemd-resolved`), `RestrictNamespaces=yes`,
    `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`,
    `StateDirectory=colab-mcp`, `StateDirectoryMode=0700`,
    `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`,
    `SystemCallFilter=~@privileged @resources`.
*   **W+X directive:** Include `MemoryDenyWriteExecute=yes`; drop only if
    runtime testing with CPython and `dev-python/cryptography` fails on
    `libffi`/ctypes.
*   **Resource bounds:** `MemoryHigh=96M`, `MemoryMax=160M`,
    `OOMScoreAdjust=200`, `TasksMax=32`.
*   **`[Install]`:** `WantedBy=multi-user.target`.

## Alternatives Considered

Decision provenance is recorded in
[concepts_brief.md](../../concepts_brief.md).

### Alternative A: Extend Bunny Edge Scripts Thin Proxy

*   **Pros:** Already deployed; zero Gentoo daemon or host memory footprint.
*   **Cons:** Lacks host-side `LoadCredential=` secret isolation, local
    append-only audit storage, and integration with `potential-memory` and
    `automatic-journey`.
*   **Reason for Rejection:** Does not support the target credential-brokering
    and audit-storage requirements. Kept live on its existing URL during
    cutover for rollback.

### Alternative B: C++17 Implementation

*   **Pros:** Matches `glowing-computing-machine/control-server`; lower idle
    RAM and no Python runtime dependency.
*   **Cons:** Adds manual memory-management, HTTP/TLS, OAuth2 JWT, AWS SigV4,
    and JSON parsing complexity for single-user traffic.
*   **Reason for Rejection:** Single-user throughput does not justify the
    implementation and maintenance overhead when lean Python fits 1 GB RAM.

### Alternative C: Google Drive FUSE (`colab drivemount`)

*   **Pros:** Native Colab storage experience for interactive browser users.
*   **Cons:** Relies on undocumented `/tun/m/credentials-propagation`, pauses
    for interactive browser consent, and grants the VM access to the entire
    personal Google Drive.
*   **Reason for Rejection:** Incompatible with headless MCP execution and
    exposes personal Drive files to an untrusted VM.

### Alternative D: Running `rclone` Inside Colab

*   **Pros:** Broad cloud-storage support and familiar CLI.
*   **Cons:** Risks runtime termination under Colab anti-abuse enforcement
    (see [Colab ToS](https://research.google.com/colaboratory/tos_v6.html)) and
    would require placing storage keys inside the VM.
*   **Reason for Rejection:** Unreliable on managed Colab runtimes due to
    platform anti-abuse rules.

### Alternative E: Vaultwarden / Bitwarden CLI Key or Secrets Stored in S3

*   **Pros:** Lets agents retrieve or store arbitrary credentials dynamically.
*   **Cons:** Putting a Vaultwarden API key/master password or an S3 secrets
    key inside Colab exposes credentials stored in that vault or bucket to
    prompt-injected code.
*   **Reason for Rejection:** Gemini does not need to create or save
    credentials, and exposing a full vault inside Colab widens prompt-injection
    blast radius to every stored secret.

### Alternative F: Host `StateDirectory` Workspaces / Proxied Bulk Files

*   **Pros:** Keeps all storage behind one host boundary with no external S3
    bucket needed.
*   **Cons:** Consumes Gentoo host disk space and routes all bulk upload and
    download bandwidth through the host.
*   **Reason for Rejection:** Avoids spending Gentoo host disk and bandwidth;
    Bunny Storage S3 presigned URLs transfer bulk bytes directly.

### Alternative G: Primary Compute on GCE Spot VMs

*   **Pros:** Full VM control, nested virtualization, and no Colab anti-abuse
    constraints.
*   **Cons:** Costs extra money per instance hour compared to Colab included
    in the user's AI Pro plan.
*   **Reason for Rejection:** Colab AI Pro is already paid for; GCE Spot VMs
    stay fallback-only.

### Alternative H: Official `googlecolab/colab-mcp` GitHub Repository

*   **Pros:** Maintained by Google Colab for interactive notebooks.
*   **Cons:** Runs as a local stdio process opening a `localhost` WebSocket to
    a browser tab.
*   **Reason for Rejection:** Incompatible with remote `gemini.google.com`
    Streamable HTTP custom app connections.

### Alternative I: Explicit GitHub Repository Allowlist (Excluding Infra Repos)

*   **Pros:** Limits blast radius of a 1-hour GitHub token and keeps
    `potential-memory` and `automatic-journey` outside App reach.
*   **Cons:** Requires updating an allowlist whenever working on another repo.
*   **Reason for Rejection:** All-repo installation is retained per
    [concepts_brief.md](../../concepts_brief.md#alternatives-weighed) to avoid
    manual allowlist updates. A strict permission allowlist
    (`{contents, pull_requests, workflows, metadata}`) blocks all other
    permissions (including `administration`, `secrets`, `environments`,
    `actions`, and `packages`); `workflows: write` stays enabled by default per
    author decision (accepting Actions-secrets exposure on non-default
    branches), GitHub rulesets protect default branches, and human GPG-signed
    merges remain required on `repo.asc`-gated repos.

### Alternative J: Defer GCP Token Minting or Require Automated Kill-Switch

*   **Pros:** Eliminates or hard-caps billing risk from runaway Spot VM
    creation inside a 1-hour token window.
*   **Cons:** Defers nested-virtualization fallback or adds Pub/Sub + Cloud
    Function deployment overhead before v1.
*   **Reason for Rejection:** Dedicated sandbox GCP project with existing
    billing alerts and manual response is retained in v1 per
    [concepts_brief.md](../../concepts_brief.md#alternatives-weighed);
    optional project quotas remain documented as a zero-code guardrail.

### Alternative K: Drop Agent-Readable Audit Log (`systemd-journald` Only)

*   **Pros:** Zero custom JSONL reader code; keeps historical call records
    outside `gemini.google.com` context.
*   **Cons:** Prevents asking Gemini to review past MCP actions during rare
    anomaly investigations.
*   **Reason for Rejection:** Historical read-only access via paginated
    `read_audit_log` is required for rare investigations per
    [concepts_brief.md](../../concepts_brief.md#alternatives-weighed).

## Risks & Mitigations

| Risk / Limit | Mitigation | Residual Exposure |
| --- | --- | --- |
| Prompt injection in `gemini.google.com` using 1-hour tokens | Explicit-only injection tools; 1-hour TTL; no long-lived keys in Colab; rate limits; strict GitHub allowlist `{contents, pull_requests, workflows, metadata}` | Abuse within 1 hour (junk non-default branches, PR spam, API exhaustion); default `workflows: write` lets feature-branch Actions YAML execute with repository Actions secrets (accepted by author) |
| All-repo GitHub App scope touching infra repos | Repository Rulesets block direct pushes to default branches; `potential-memory` verifies commits against `repo.asc` | Non-default branches can still be pushed; human GPG merges required on `repo.asc` repos |
| Sandbox GCP Compute Engine spend loop | Dedicated sandbox GCP project isolates billing; existing billing alerts; optional low vCPU/zero-GPU quotas documented | Budget alerts lag and do not halt spend automatically |
| Bunny Storage S3 unbounded uploads or failed presigning | Key validation (no `/`, `..`, NUL, control chars); presigned TTL max `3600s`; Phase 0 checks hard cap & `Content-Length` signing | Soft caps/overages allow large uploads during 1 hour; if fallback triggers, compromised VM holds sandbox-zone RW key |
| Untrusted history re-entering prompt via `read_audit_log` | Bounded metadata summaries only; exact-value + regex scrubbing; no mutating log tools | Past tool metadata/repo names visible when queried |
| `e2-micro` 1 GB RAM exhaustion | Non-blocking lanes; `Connection: close`; 64 KiB output cap; 8-worker pool; `MemoryHigh`/`MemoryMax` on both `colab-mcp` and `mcp-auth-proxy@colab-mcp`; `OOMScoreAdjust=200` | Phase 0 baseline RSS is recorded in the RAM budget table below (`~225 MiB` across measured components, `698 MiB` total host used on `oci-instance-1`); combined services plus peak load could still press a 1 GB `e2-micro` |
| Upstream API/auth breakage | Thin adapter isolation (`upstream_colab.py`, `contents_api.py`); Phase 0 live smoke tests before Phase 1a/1b | Google can change undocumented Contents API behavior |

## Non-Functional Requirements

*   **Security & Privacy:** Long-lived GCP, GitHub, Colab ADC, and Bunny S3
    keys stay exclusively on the Gentoo host behind `root:root 0600` files and
    `LoadCredential=`. Only 1-hour scoped tokens and short-lived presigned URLs
    reach Colab. Host NTP clock sync is required so RS256 JWTs and SigV4
    signatures do not fail on clock drift.
*   **Performance & RAM Budget (`e2-micro` 1 GB contingency):** Target <40 MiB
    idle RSS and <160 MiB peak RSS for `colab-mcp`. Baseline numbers below were
    measured on `oci-instance-1` (`aarch64`, 12 GiB RAM) on 2026-12-29:

    | Component | Measured RSS (Phase 0) | Budget / Cap |
    | --- | --- | --- |
    | Gentoo kernel + systemd + journald | `~110 MiB` (`systemd-journald` `VmRSS`; `73 MiB` cgroup; `698 MiB` total host used) | ~200 MiB |
    | NGINX | `57.2 MiB` total RSS (`22.8 MiB` cgroup) | ~30 MiB |
    | `mail-mcp` | `22.4 MiB` `VmRSS` (`10.0 MiB` cgroup) | ~60 MiB |
    | `mcp-auth-proxy` (legacy `mail-mcp`) | `35.4 MiB` `VmRSS` (`49.8 MiB` cgroup) | ~40 MiB |
    | `mcp-auth-proxy@colab-mcp` (new) | TBD | `MemoryHigh=64M` / `MemoryMax=96M` |
    | `colab-mcp` (new) | TBD | `MemoryHigh=96M` / `MemoryMax=160M` |

*   **Rollout & Rollback:** Keep Bunny Edge Scripts live on its existing URL
    while deploying `colab-mcp` on a separate NGINX vhost. Decommission Bunny
    Edge Scripts only after end-to-end verification in `gemini.google.com`.
    Rollback procedure: (1) run
    `systemctl stop colab-mcp mcp-auth-proxy@colab-mcp`, (2) disable or remove
    the `colab-mcp` NGINX vhost and reload NGINX. `mail-mcp` stays unaffected.

## Additional Resources

*   [concepts_brief.md](../../concepts_brief.md): brainstorm brief and review
    decision record in `laughing-octo-spork`.
*   [Bunny Storage S3 API docs](https://docs.bunny.net/storage/s3)
*   [Google Colab MCP endpoint](https://colaboratory.googleapis.com/mcp)
*   [Colab Additional Terms of Service](https://research.google.com/colaboratory/tos_v6.html)
*   Sibling repos (paths relative to the `laughing-octo-spork` repo root):
    `../automatic-journey`, `../potential-memory`, `../fluffy-couscous`,
    `../glowing-computing-machine`.

## Future Improvements

*   **Migrate `mail-mcp` to `mcp-auth-proxy@.service`:** Separate PR after
    `colab-mcp` stabilizes. Use a brief stop-legacy -> start-templated swap on
    `127.0.0.1:8002` with copy-not-move env/state paths, idempotency guards
    (`creates:`/`force: no`), and an explicit HTTP readiness check on
    `mail-mcp` (`127.0.0.1:8001`).
*   **Legacy unit removal:** Delete `mcp-auth-proxy.service` from
    `automatic-journey` once `mail-mcp` runs on
    `mcp-auth-proxy@mail-mcp.service`.
*   **Rich media outputs:** Swap `execute_code` from HTTP passthrough to direct
    Jupyter WebSockets if plot/image return values are needed later.
*   **Host-side anomaly circuit breaker:** Automatically pause token minting
    when burst rates or cross-repo fan-out exceed thresholds.
*   **Automated GCP billing kill-switch:** Pair the sandbox project budget
    alert with a Pub/Sub Cloud Function to stop instances automatically.

## Detailed Implementation Plan

Work proceeds across Phases 0, 1a, 1b, 2, and 3, each ending in a verifiable
state. Exact verification commands live once under `### Verification Plan`.

### Phase 0: Gate 0 Live Smoke Tests (No Repo Changes)

Run temporary scripts in `/tmp` on the target Gentoo host before Phase 1a:

1.  **Verified (`oci-instance-1`, 2026-12-29, quota project `vljodc`):**
    `initialize` returned `200`, `X-Request-ID` was accepted, `Mcp-Session-Id`
    was not returned, `tools/list` returned `200` with all 10 tools and the
    `1 MiB` cap note in `execute_code`. Discovered requirement:
    `colaboratory.googleapis.com` requires `X-Goog-User-Project: <project>`
    (without it, `create_runtime` returned `403`). Confirmed live schemas:
    `create_runtime` requires `runtime.runtimeSpec`; `create_session` takes
    `parent` and returns `name`; `execute_code` streams `text/event-stream`
    with `result.structuredContent.{executionCount, executionId, session,
    stdout}` (JSON duplicate in `result.content[].text`). `executionId`
    reattachment passed (`200`, `reattach_ok: true`). Temporary runtime deleted
    (`200`); `list_runtimes` confirmed `{}`.
2.  **Verified (`oci-instance-1`, 2026-12-29):** Contents API parent-dir `PUT`
    (`.colab-broker`) and file `PUT` (`.colab-broker/gate0-probe`) both
    returned `201` without interactive cookies. Critical catch: runtime `cwd`
    is `/content`, whereas Contents API root is `/` (file landed at
    `/.colab-broker/gate0-probe`) with mode `0o644` (`SUPPORTS_POSIX_MODE =
    False`). Broker must target `content/.colab-broker/...` so files land at
    `/content/.colab-broker/...`.
3.  **Verified (`oci-instance-1` + Colab VM outbound, 2026-12-29, zone
    `test-75236`, region `sg`):** Path-style `AWS4-HMAC-SHA256` against
    `https://sg-s3.storage.bunnycdn.com` returned `ListObjectsV2` `200`,
    presigned `PUT` `200`, presigned `PUT` with signed `Content-Length` `200`,
    negative `Content-Length` test (`signed=5`, `sent=10`) `403
    SignatureDoesNotMatch` (enforced), presigned `GET` `200` (byte-exact
    match), outbound Colab-to-Bunny presigned `PUT`/`GET` `200` (`vm_s3 200`),
    and cleanup `DELETE` `204` on all 4 probe objects.
    `inject_s3_credentials` fallback is not needed. Delete temporary zone
    `test-75236` after Phase 0; confirm dashboard hard-cap option separately.
4.  **Verified (`oci-instance-1`, 2026-12-29):** Baseline RSS recorded in the
    RAM budget table above (`mcp-auth-proxy@colab-mcp` cap raised from
    `48M`/`80M` to `MemoryHigh=64M` / `MemoryMax=96M` because live
    `mcp-auth-proxy.service` sits at `49.8 MiB` cgroup RSS). Upstream
    `sigbit/mcp-auth-proxy` `v2.11.5` source verified: `http.Server` sets no
    `ReadTimeout`/`WriteTimeout`/`IdleTimeout`, uses `FlushInterval: -1`, and
    preserves `X-Request-ID`. Host reports `Python 3.14.10`,
    `cryptography 50.0.2`, `NTP=yes`, and `NTPSynchronized=yes`.
5.  **Verified (`oci-instance-1`, 2026-12-29):** `systemd-analyze security
    --offline=true /usr/lib/systemd/system/mail-mcp.service` confirmed `1.2 OK`
    on `systemd 261.2`.

*Checkpoint:* All 5 Phase 0 checks passed (2026-12-29). Phase 1a/1b use
`X-Goog-User-Project`, Contents API prefix `content/.colab-broker/...`,
`SUPPORTS_POSIX_MODE = False`, `result.structuredContent` field paths, and no
S3 RW-key fallback.

### Phase 1a: Minimal Vertical Prototype (Superseded by Phase 1b)

Phase 0 live smoke tests verified the upstream Colab MCP, Contents API, and
Bunny S3 contracts directly against `oci-instance-1`, and the full broker
package in Phase 1b superseded a separate throwaway prototype. End-to-end
`gemini.google.com` smoke testing (`create_runtime` -> `execute_code` ->
custom tool -> `delete_runtime`) runs against the Phase 1b `colab-mcp` package
once deployed behind `mcp-auth-proxy@colab-mcp`.

### Phase 1b: Repository `laughing-octo-spork` (Implemented)

1.  `pyproject.toml` (Implemented)
    *   **Type / Scope:** Python Packaging & Tooling Metadata
    *   **Implemented:** `[build-system]` using `setuptools>=61`
        (`setuptools.build_meta`). Package `colab-mcp` `0.1.0`, entrypoint
        `colab-mcp = colab_mcp.server:main`, Python `>=3.11`, sole runtime
        dependency `cryptography`, optional `[project.optional-dependencies]`
        `dev = ["flake8", "mypy"]`, and `[tool.mypy]` with `strict = true`,
        `python_version = "3.11"`, `mypy_path = "src"`, and
        `packages = ["colab_mcp", "tests"]`.
2.  `.flake8` (Implemented)
    *   **Type / Scope:** Linter Configuration
    *   **Implemented:** Set `max-line-length = 80`, `max-complexity = 15`,
        and exclude build artifacts.
3.  `.github/workflows/ci.yml` (Implemented)
    *   **Type / Scope:** GitHub Actions CI
    *   **Implemented:** `lint` job running `./lint.sh --lint-only` with
        pinned `cryptography==51.0.1`, `flake8==7.5.0`, and `mypy==2.5.0`,
        plus `test-package` matrix across Python `3.11`, `3.12`, `3.13`, and
        `3.14` building the PEP 517 wheel, smoke-testing the `colab-mcp`
        console script, and running `unittest discover` with
        `-W error::ResourceWarning`.
4.  `src/colab_mcp/__init__.py` (Implemented)
    *   **Type / Scope:** Package Marker
    *   **Implemented:** Export `__version__ = "0.1.0"`.
5.  `src/colab_mcp/config.py` (Implemented)
    *   **Type / Scope:** Configuration & Credential Loader
    *   **Implemented:** Owns all startup credential validation across
        providers. Read `COLAB_MCP_HOST` (default `127.0.0.1`),
        `COLAB_MCP_PORT` (default `8003`, validated integer `1..65535`),
        `COLAB_MCP_CREDENTIALS_DIR`
        (fallback `$CREDENTIALS_DIRECTORY/colab-mcp`),
        and `COLAB_MCP_STATE_DIR` (fallback `$STATE_DIRECTORY`). Fail non-zero
        if neither credentials-dir nor state-dir variable is set, if
        `colab_adc.json` is missing, if only one of
        `github_app.json`/`github_app.pem` exists, or if any present file is
        malformed. Validate `type == "authorized_user"` and non-empty
        `quota_project_id` (`colab_adc.json`),
        `type == "service_account"` and HTTPS `token_uri` (`gcp_sa.json`),
        parseable RSA PEM via `cryptography` (`private_key` and
        `github_app.pem`, pre-parsed onto config dataclasses), numeric
        `app_id`/`installation_id`, and non-empty strings for
        `bunny_s3.json`. Missing optional providers become `unconfigured`.
6.  `src/colab_mcp/scrub.py` (Implemented)
    *   **Type / Scope:** Exact-Value + Regex Secret Scrubber
    *   **Implemented:** Dual mutex-guarded 90-minute TTL rings
        (`max_entries=64` per ring, `ttl_s=5400`) exposing
        `register_secret(value: str) -> None` (primary ring) and
        `register_ephemeral_secret(value: str) -> None` (isolated ephemeral
        ring used by `bunny_s3.py`), each storing raw and `urllib.parse.quote`
        URL-encoded forms as separate entries against its own 64-entry cap;
        `scrub_text(text: str) -> str`; and `scrub_obj(obj: Any) -> Any`
        (including string dict-key scrubbing via
        `_scrub_dict_with_snapshot()`). Redacts PEM blocks in a single linear
        pass via `_scrub_pem()`. Backstop regexes redact `ya29.*`,
        `gh[pousr]_*` (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`),
        `github_pat_*`, `Bearer *`, `Authorization: AWS4-HMAC-SHA256 *`,
        `X-Colab-Runtime-Proxy-Token`, and AWS query params preserving key
        names (`X-Amz-Signature=[REDACTED]`, etc.).
7.  `src/colab_mcp/audit.py` (Implemented)
    *   **Type / Scope:** Audit Writer & Snapshot Delegation
    *   **Implemented:** Wrap stdlib `RotatingFileHandler` with bare
        `%(message)s` formatter (`maxBytes=10*1024*1024`, `backupCount=4`,
        mutex-protected) writing `<state_dir>/audit.jsonl` (files scanned:
        `audit.jsonl`, `audit.jsonl.1`..`.4`). Emit `"schema_version": 1`,
        microsecond UTC `ts`, `phase` (`"started" | "completed"`), `status`
        (`"pending" | "ok" | "error"`). Enforce 8 KiB record cap via a 5-stage
        truncation cascade setting `"truncated": true` (truncate `summary`
        strings to 256 chars, omit `summary`, truncate non-fixed envelope
        strings to 256 chars, drop non-envelope keys, shrink remaining
        non-fixed string fields down to 16 chars). Expose
        `write_event(record)` (assigning monotonic UTC timestamps under the
        write lock, raising `AuditWriteError` on failure, setting recoverable
        `degraded=True` for `/healthz`/`is_writable()` and sticky
        `ever_write_failed=True` until process restart for `read_audit_log`),
        `is_writable()` (returning `False` when closed or degraded), and
        `query(...)` snapshotting rotated file descriptors under `self._lock`
        and delegating scanning to `audit_reader`. Re-export cursor helpers and
        `InvalidCursorError` for caller compatibility. No edit/delete methods.
8.  `src/colab_mcp/audit_reader.py` (Implemented)
    *   **Type / Scope:** Read-Only Audit Cursor Codec & Bounded Reverse Scanner
    *   **Implemented:** Cursor encoding/decoding (3-element legacy, 5-element
        positioned, and byte-position resume checkpoints), query parameter
        validation (`InvalidCursorError`, mapped to `policy_rejected` for
        invalid `cursor` or malformed `since`/`until`, while MCP `tools/call`
        enforces `limit` 1..200 via `-32602`), file-bound probing, timestamp
        binary-search fallback across rotated files preserving `until`,
        64 KiB backward chunked scan with configurable budget (default 4 MiB),
        early exit at `since - 5s`, and `audit_degraded` reporting on prior
        write failure, `corrupt_seen`, or `read_error`.
9.  `src/colab_mcp/http_transport.py` (Implemented)
    *   **Type / Scope:** Shared HTTP Transport, Connection Pool & Chunked
        Decoder
    *   **Implemented:** Cached process-wide TLS `SSLContext`,
        `open_host_connection()`, `open_connection()`,
        `connect_with_read_timeout()`, `is_connection_alive()` (including the
        `HTTPConnection` idle-state check in `_is_http_conn_idle()`),
        `HttpConnectionPool` (LIFO per-host idle pooling, TTL expiry, both
        pre-checkout and release-time liveness probing in `release()`,
        active-socket tracking, `abort_active()`, and `close()`),
        `read_bounded()`, `map_http_error()`, `scrub_transport_error()`, and
        incremental `ChunkedDecoder` with bounded chunk lines (`8192` bytes)
        and trailers (`16384` bytes).
10. `src/colab_mcp/sse.py` (Implemented)
    *   **Type / Scope:** Pure SSE Parser, Scrubber & Truncator
    *   **Implemented:** Socket-free `SseFrameBuffer` (O(n) incremental
        splitting with CRLF/CR normalization and `MAX_SSE_FRAME_BYTES = 4 MiB`
        cap), `parse_sse_events()`, `process_sse_frame()` (scrubbing before
        truncation), and `truncate_text()` / `truncate_execute_code_message()`
        enforcing `OUTPUT_CAP_BYTES = 65536` head/tail UTF-8 truncation on both
        `result.structuredContent` and `result.content[].text`.
11. `src/colab_mcp/sse_relay.py` (Implemented)
    *   **Type / Scope:** Non-Blocking SSE Socket Relay
    *   **Implemented:** `relay_sse()` driving `selectors.DefaultSelector` over
        the upstream and downstream client sockets (`MSG_PEEK == b""` closes
        upstream immediately, `ssl.SSLWantWriteError` switches to
        `EVENT_WRITE`, `shutdown_event` raises `server_shutdown`), streaming
        scrubbed/truncated SSE frames and enforcing deadline and `4 MiB` caps.
12. `src/colab_mcp/adc_auth.py` (Implemented)
    *   **Type / Scope:** Coalesced ADC OAuth2 Token Cache
    *   **Implemented:** `AdcTokenCache` refreshing `colab_adc.json` via
        `oauth2.googleapis.com/token` (`grant_type=refresh_token`, `client_id`,
        `client_secret`, `refresh_token`, 300s skew, monotonic clock,
        lock-free `_RefreshFlight` coalescing, CAS invalidation,
        `MAX_TOKEN_RESPONSE_BYTES = 64 KiB`, and active-socket registration
        hooks).
13. `src/colab_mcp/upstream_colab.py` (Implemented)
    *   **Type / Scope:** Colab MCP Streamable HTTP Adapter
    *   **Implemented:** Delegate ADC refresh to `AdcTokenCache`, SSE streaming
        to `relay_sse()`, and keep-alive pooling to `HttpConnectionPool`
        (`reject_after_close=True`, pre-checkout liveness probe, safe
        stale-socket retries); enforce split `30s` connect / `660s` read
        timeouts (`UPSTREAM_CONNECT_TIMEOUT_S = 30`), single HTTP `401` retry
        before `token_expired`, `X-Goog-User-Project: <quota_project_id>` and
        `X-Request-ID`, `4 MiB` buffered response cap, 2xx JSON/SSE scrubbing
        with recursive structural `connectionInfo.token` redaction (including
        nested JSON inside `text` fields via `_redact_connection_tokens()` and
        `_redact_json_text()`), internal `scrub_response=False` bypass in
        `get_runtime_connection_info()`, and `abort_active()` / `close()`
        lifecycle cleanup.
14. `src/colab_mcp/contents_api.py` (Implemented)
    *   **Type / Scope:** Jupyter Contents REST Adapter
    *   **Implemented:** Set `SUPPORTS_POSIX_MODE = False` and
        `CONTENT_PREFIX = "content/.colab-broker"` (verified in Phase 0: root
        is `/`, runtime `cwd` is `/content`, default mode `0o644`). Expose
        `ensure_dir(url, token, path, scrubber)` (`PUT` `{"type":
        "directory"}`, ignoring `409`/already-exists), `put_file(url, token,
        path, content, scrubber)` (`PUT <url>/api/contents/<path>`, `{"type":
        "file", "format": "text", "content": ...}`,
        `X-Colab-Runtime-Proxy-Token`, `30s` connect / `60s` read timeout),
        `ensure_dir_and_put_file(...)` (optimistic PUT with `HttpConnectionPool`
        keep-alive reuse, stale-socket retry, and 404 -> mkdir + PUT fallback),
        `abort_contents_connections()`, and `close_contents_pool()` (`atexit`).
        Report `mode_verified: false` when `SUPPORTS_POSIX_MODE` is `False`.
        Never echo content or token on error.
15. `src/colab_mcp/providers/_common.py` (Implemented)
    *   **Type / Scope:** Shared Provider Helpers
    *   **Implemented:** `b64url()`, `lru_cache`-backed
        `load_rsa_private_key()`, `sign_rs256_jwt()`, `token_fingerprint()`,
        shared `HttpConnectionPool` (`MAX_IDLE_PER_HOST = 4`,
        `MAX_IDLE_HOSTS = 16`, `IDLE_CONNECTION_TTL_S = 60.0`),
        `abort_provider_connections()`, `close_provider_pool()` (registered
        with `atexit`), `http_request()` (pooled keep-alive with pre-checkout
        liveness probe, active-socket abort, safe stale-socket retry, split
        `15s` connect / `30s` read timeouts, and `1 MiB` response cap),
        `parse_json_object()`, and `check_http_error()`.
16. `src/colab_mcp/providers/gcp.py` (Implemented)
    *   **Type / Scope:** GCP Sandbox OAuth2 Token Helper
    *   **Implemented:** `build_jwt_assertion()` and `mint_token()` (fresh
        mint per call, no cache) signing RS256 JWT (`iss=client_email`,
        `scope=https://www.googleapis.com/auth/compute`, `aud=token_uri`,
        `iat=now-60`, `exp=now+3540`), form POST
        `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`
        (`15s` connect / `30s` read), returning raw token, `project_id`,
        `scope`, `sha256:<12hex>` fingerprint, `expires_at`, and `env` dict
        (`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=/content/.colab-broker/gcp-token`,
        `CLOUDSDK_CORE_PROJECT`).
17. `src/colab_mcp/providers/github.py` (Implemented)
    *   **Type / Scope:** GitHub App Installation Token Helper
    *   **Implemented:** `validate_permissions()`, `build_app_jwt()`,
        `build_setup_snippet()`, and
        `mint_token(repositories=None, permissions=None)` signing App RS256 JWT
        (`iss=app_id`, `iat=now-60`, `exp=now+540`), calling
        `POST /app/installations/{installation_id}/access_tokens` with headers
        `Accept: application/vnd.github+json`, `Authorization: Bearer <jwt>`,
        `X-GitHub-Api-Version: 2022-11-28`, `User-Agent: colab-mcp/0.1.0`, and
        JSON body `{"repositories": ..., "permissions": ...}`. Enforce strict
        allowlist `{contents, pull_requests, workflows, metadata}` (default
        includes `workflows: write` per author decision; reject any other key
        with `policy_rejected`; validate `repositories` inside `mint_token`;
        map HTTP `404` to `runtime_not_found`). Return raw token, effective
        scope, `sha256:<12hex>` fingerprint, `expires_at`, and `setup` snippet
        (`GH_TOKEN` + `git` credential helper).
18. `src/colab_mcp/providers/bunny_s3.py` (Implemented)
    *   **Type / Scope:** Bunny Storage S3 SigV4 Signer & Lister
    *   **Implemented:** Endpoint
        `https://{region}-s3.storage.bunnycdn.com/{bucket}/{key}` with RFC 3986
        path encoding and stdlib `hmac`/`hashlib`: `validate_key()`,
        `list_objects(prefix="", limit=50, continuation_token=None)` (max
        `100`, `list-type=2`, `max-keys`, `prefix`, `continuation-token`,
        `x-amz-content-sha256` = empty SHA-256 `e3b0c442...`, parses
        `<Contents>/<Key|Size|ETag|LastModified>` and
        `<NextContinuationToken>`), `presign(key, method, expires_seconds=900)`
        (max `3600`, `UNSIGNED-PAYLOAD`, `X-Amz-Algorithm`/`Credential`/`Date`/
        `Expires`/`SignedHeaders`/`Signature`). Map XML `<Code>`:
        `NoSuchBucket`/`NoSuchKey` -> `runtime_not_found`,
        `AccessDenied`/`SignatureDoesNotMatch` -> `policy_rejected`,
        `SlowDown` -> `quota_exceeded`, others -> `upstream_error` (with HTTP
        `429`/`504` status fallbacks on non-XML bodies).
19. `src/colab_mcp/tools.py` (Implemented)
    *   **Type / Scope:** Custom Tool Registry, Validation & Audit Summaries
    *   **Implemented:** Declarative `ToolSpec` tuples (`CUSTOM_TOOL_SPECS`,
        `CUSTOM_TOOLS`, `CUSTOM_TOOL_MAP`, `FAIL_CLOSED_TOOLS`,
        `UNBLOCKED_TOOLS`), `ProviderAdapters`, `ToolContext`,
        `rate_bucket_for()`, `validate_tool_schema()` enforcing exact
        `inputSchema` objects with `additionalProperties: false` for all 5
        custom tools, provider prechecks, lazy 4-worker `token-inject`
        `ThreadPoolExecutor` (`_TOKEN_INJECT_MAX_WORKERS = 4`,
        `close_token_inject_executor(wait=False)`, `atexit` cleanup) and
        `_fetch_runtime_and_mint_token()` for concurrent runtime lookup and
        token minting, custom tool handlers, and audit summary builders.
20. `src/colab_mcp/dispatch.py` (Implemented)
    *   **Type / Scope:** JSON-RPC 2.0 Dispatcher & Two-Phase Audit Engine
    *   **Implemented:** `BrokerApp`, `RateLimiter` (`RATE_LIMITS`, combined
        `10/min` for `inject_*`), non-blocking `EXECUTE_CONCURRENCY = 2` and
        `CONTROL_CONCURRENCY = 4` semaphores (`quota_exceeded` when full);
        unblocked `/healthz` (`200`/`503`), `read_audit_log`, and
        `delete_runtime`; local `execute_code` `session`+`runtime`
        `policy_rejected` check; `initialize` / generic `202` / `ping` /
        `tools/list` (`-32603` on failure) / `tools/call` / `-32600` /
        `-32601` / `-32602` routing; check-before-audit ordering; two-phase
        audit writes (exempting `delete_runtime`, `delete_session`, and
        read-only tools from pre-flight fail-closed abort); `internal_error`
        fallback; and `stderr` fallback logging.
21. `src/colab_mcp/server.py` (Implemented)
    *   **Type / Scope:** HTTP/1.1 Server Shell & Entrypoint
    *   **Implemented:** `resolve_address_family()` (IPv6 support),
        `BoundedThreadingHTTPServer` (`MAX_WORKERS = 8` daemon worker threads,
        `MAX_PENDING_REQUESTS = 16`, `SHUTDOWN_GRACE_S = 15.0`,
        `server_close()` drain + `abort_active()` +
        `abort_provider_connections()` + `abort_contents_connections()` +
        `_wait_for_active_requests(0.5)` + `_join_workers(0.5)` +
        `server.drained` tracking), `McpRequestHandler` (`Connection: close`,
        `socket.settimeout(30)`, `MAX_POST_BODY_BYTES = 1024 * 1024` returning
        HTTP `413`, chunked POST decoding via `ChunkedDecoder`,
        `405 Allow: POST, DELETE`, `204`, `404`, SSE chunked streaming),
        `SIGINT`/`SIGTERM` graceful shutdown in `main()` calling
        `close_provider_pool()`, `close_contents_pool()`,
        `close_token_inject_executor()`, and drained-guarded
        `app.audit.close()`, and compatibility re-exports.
22. `tests/helpers.py` (Implemented)
    *   **Type / Scope:** Shared Test Infrastructure
    *   **Implemented:** `FakeUpstreamServer` context manager binding
        `127.0.0.1` port `0` with `add_route()`, `add_raw_route()`,
        `add_json_route()`, default `Connection: close` (opt-in `keep_alive`),
        and clean teardown; `make_rsa_keypair_pem()` /
        `cached_rsa_keypair_pem()`; `write_json()`.
23. `tests/test_config.py`, `tests/test_http_transport.py`,
    `tests/test_scrub_audit.py`, `tests/test_sse_relay.py`,
    `tests/test_adc_auth.py`, `tests/test_upstream_colab.py`,
    `tests/test_contents_api.py`, `tests/test_providers.py`,
    `tests/test_tools.py`, `tests/test_server.py`, `tests/test_module_map.py`
    (Implemented)
    *   **Type / Scope:** Offline Unit Test Suite
    *   **Implemented:** Config validation, HTTP transport/connection pool &
        chunked decoder, scrubbing & rotating audit cursor/pagination, SSE
        relay & truncation, ADC OAuth2 token cache, upstream Colab pooling/
        timeouts/ResourceWarning checks, Contents API optimistic PUT/pooling,
        GCP/GitHub/Bunny S3 providers, concurrent token injection in
        `tools.py`, HTTP server & JSON-RPC dispatch/lanes/shutdown, and
        module-map/inventory/lint doc drift checks.
24. `lint.sh` (Implemented)
    *   **Type / Scope:** Lint & Test Runner
    *   **Implemented:** Run `bash -n`, a strict 80-column `awk` check on
        `lint.sh` and Python files under `src` and `tests` with no exemptions,
        `shellcheck`, fail-on-missing `flake8 src tests` (enforcing `.flake8`
        `max-line-length = 80` and `max-complexity = 15`) and `mypy --strict`,
        and `PYTHONPATH=src python3 -W error::ResourceWarning -m unittest
        discover --pattern "test_*.py" --start-directory tests --verbose` (no
        custom `tests/run_tests.py`).
25. `AGENTS.md`, `EGM.md`, `README.md` (Implemented)
    *   **Type / Scope:** Blueprint & Operator Documentation
    *   **Implemented:** `AGENTS.md` (<=160 lines), `EGM.md` blueprint,
        and `README.md` covering runtime configuration, pre-injection token
        mode setup, credential setup, optional GCP quotas, GitHub rulesets,
        `workflows: write` Actions-secrets risk, human GPG merges for
        `repo.asc` repos, NTP sync, rollback, and host-side audit reading.

*Checkpoint:* Phase 1b verification command in `### Verification Plan` exits
`0`.

### Phase 2: Repository `automatic-journey` (Gentoo Overlay)

1.  `net-proxy/mcp-auth-proxy/files/mcp-auth-proxy@.service` (Create)
    *   **Type / Scope:** Templated Hardened Systemd Unit
    *   **Proposed Changes:** Mirror `mcp-auth-proxy.service` (`C`-locale
        sorted keys), parameterized with `%i`:
        `DATA_PATH=/var/lib/mcp-auth-proxy/%i`,
        `EnvironmentFile=-/etc/mcp-auth-proxy/%i.env`,
        `EnvironmentFile=-/etc/mcp-auth-proxy/%i.secrets.env`,
        `MemoryHigh=64M`, `MemoryMax=96M`, `OOMScoreAdjust=200`,
        `StateDirectory=mcp-auth-proxy/%i`, and
        `WorkingDirectory=/var/lib/mcp-auth-proxy/%i`.
2.  `net-proxy/mcp-auth-proxy/mcp-auth-proxy-2.11.5-r1.ebuild` (Create)
    *   **Type / Scope:** Additive Gentoo Ebuild Revision
    *   **Proposed Changes:** Install both unmodified `mcp-auth-proxy.service`
        and new `mcp-auth-proxy@.service`.
3.  `tests/test-mcp-auth-proxy-ebuild.sh` (Modify)
    *   **Type / Scope:** Ebuild Unit Test
    *   **Proposed Changes:** Assert both legacy and templated units install.
4.  `net-misc/colab-mcp/files/colab-mcp.service` (Create)
    *   **Type / Scope:** Hardened Systemd Unit
    *   **Proposed Changes:** Implement the canonical directives listed under
        `### Hardened Systemd Unit Baseline` (including `[Unit]`, `[Install]
        WantedBy=multi-user.target`, and
        `LoadCredential=colab-mcp:/etc/colab-mcp`).
5.  `net-misc/colab-mcp/colab-mcp-0.1.0.ebuild`, `metadata.xml`, `Manifest`
    (Create)
    *   **Type / Scope:** Gentoo Ebuild Package
    *   **Proposed Changes:** `EAPI=8`, `PYTHON_COMPAT=( python3_{11..14} )`,
        `DISTUTILS_USE_PEP517=setuptools`, `inherit distutils-r1 systemd`,
        `SRC_URI="https://github.com/compact-orb/laughing-octo-spork/archive/refs/tags/v${PV}.tar.gz -> ${P}.tar.gz"`,
        `LICENSE="Unlicense"`, `SLOT="0"`, `KEYWORDS="~amd64 ~arm64"`, runtime
        dep `dev-python/cryptography`, install `colab-mcp.service`, create
        `/etc/colab-mcp` (`root:root 0700`). Generate `Manifest` with
        `ebuild colab-mcp-0.1.0.ebuild manifest`.
6.  `tests/test-colab-mcp-ebuild.sh` (Create)
    *   **Type / Scope:** Ebuild Unit Test
    *   **Proposed Changes:** Validate ebuild metadata, hardening directives,
        and permissions matching `tests/test-mail-mcp-ebuild.sh`.

*Checkpoint:* Phase 2 verification commands in `### Verification Plan` exit
`0`.

### Phase 3: Repository `potential-memory` (Ansible Playbook)

Portage package installation (`net-misc/colab-mcp` and
`>=net-proxy/mcp-auth-proxy-2.11.5-r1`) runs out-of-band via `emerge`, matching
`roles/mail_mcp`. Repository terms used below: `pm_*` are custom Jinja tests
defined in `test_plugins/pm_validators.py`; `systemd_is_booted` is a boolean
fact set in `local.yml` `pre_tasks`; readiness facts
(`_colab_mcp_adc_ready`, `_colab_mcp_auth_proxy_secrets_ready`) gate service
startup; `tests/test_systemd_reloads.py` forbids role-level `Reload systemd
manager` handlers and unnotified handlers.

1.  `roles/colab_mcp/defaults/main.yml` (Create)
    *   **Type / Scope:** Role Defaults
    *   **Proposed Changes:** `colab_mcp_enabled: false`,
        `colab_mcp_http_port: 8003`, `colab_mcp_auth_proxy_port: 8004`,
        `colab_mcp_proxy_buffering: false`,
        `colab_mcp_proxy_read_timeout: 660s`,
        `colab_mcp_extra_location_config`
        (`["proxy_set_header X-Request-ID $request_id;"]`),
        `colab_mcp_http_path: /mcp`, and shared NGINX/Certbot defaults matching
        `roles/mail_mcp/defaults/main.yml`: `colab_mcp_certbot_enabled`,
        `colab_mcp_certbot_email`, `colab_mcp_certbot_webroot`,
        `colab_mcp_allow_edge_only`, `colab_mcp_trusted_proxies`, and
        `colab_mcp_real_ip_header`.
2.  `roles/colab_mcp/tasks/main.yml` and `configure.yml` (Create)
    *   **Type / Scope:** Role Tasks
    *   **Proposed Changes:** Validate inputs using `pm_https_origin_url`,
        `pm_bare_host_or_ip`, `pm_port`, `pm_subpath`, `pm_abs_path`,
        `pm_go_duration`, `pm_list_of`, and `pm_nginx_proxy_read_timeout`.
        Validate and configure the NGINX vhost via
        `roles/nginx/tasks/service_vhost.yml`. Ensure `/etc/colab-mcp`
        (`root:root 0700`) and `/etc/mcp-auth-proxy` (`root:root 0750`) exist.
        `stat` `/etc/colab-mcp/colab_adc.json` and
        `/etc/mcp-auth-proxy/colab-mcp.secrets.env` to set readiness facts (no
        dynamic drop-in rendering or `Reload systemd manager` needed because
        `LoadCredential=colab-mcp:/etc/colab-mcp` loads the whole directory).
        Render `/etc/colab-mcp/colab-mcp.env` (`root:root 0600`) and
        `/etc/mcp-auth-proxy/colab-mcp.env` (`root:root 0600`), both readable
        by systemd before dropping privileges for `DynamicUser=yes`. Enable
        and start `colab-mcp.service` and `mcp-auth-proxy@colab-mcp.service`
        only when `systemd_is_booted` and their readiness facts are `true`.
3.  `roles/colab_mcp/handlers/main.yml` (Create)
    *   **Type / Scope:** Role Handlers
    *   **Proposed Changes:** `Restart colab-mcp` and
        `Restart mcp-auth-proxy@colab-mcp` (both notified by template tasks,
        gated on `systemd_is_booted` and readiness facts; no role-level
        `Reload systemd manager` handler).
4.  `roles/colab_mcp/templates/colab-mcp.env.j2` and
    `mcp-auth-proxy-colab-mcp.env.j2` (Create)
    *   **Type / Scope:** Config Templates
    *   **Proposed Changes:** Render `COLAB_MCP_HOST`, `COLAB_MCP_PORT`, and
        `COLAB_MCP_STATE_DIR=/var/lib/colab-mcp` for `colab-mcp`; mirror
        `roles/mail_mcp/templates/mcp-auth-proxy.env.j2` binding `8004` ->
        `8003` with `DATA_PATH=/var/lib/mcp-auth-proxy/colab-mcp`.
5.  `local.yml` (Modify)
    *   **Type / Scope:** Playbook Role Registration
    *   **Proposed Changes:** Add `colab_mcp` immediately after `mail_mcp`.
6.  `tests/test_colab_mcp.py` (Create)
    *   **Type / Scope:** Offline Ansible Unit Test
    *   **Proposed Changes:** Assert defaults, template rendering, IPv6
        bracketing, `proxy_read_timeout: 660s`, `X-Request-ID` header config,
        `stat`-gated startup, and `test_systemd_reloads.py` compliance.

*Checkpoint:* Phase 3 verification command in `### Verification Plan` exits `0`
with zero changes to `roles/mail_mcp/*`.

### Verification Plan

*   **Phase 0 (Gate 0):** Live Colab MCP (`execute_code` JSON paths +
    `executionId` reattachment), Contents API (parent-dir creation, path root,
    mode `0600`), Bunny S3 SigV4 (path-style, hard cap, `Content-Length`, host
    and Colab outbound), `X-Request-ID`, `mcp-auth-proxy` `>=660s` timeouts, and
    baseline RSS + host `mail-mcp.service` `1.2 OK` check.
*   **Phase 1a:** Superseded by Phase 1b; live `gemini.google.com` smoke
    testing (`create_runtime` -> `execute_code` -> custom tool ->
    `delete_runtime`) runs against the Phase 1b package.
*   **Phase 1b (`laughing-octo-spork`):** `./lint.sh` (syntax, 80-col,
    `shellcheck`, fail-on-missing `flake8 src tests` with `.flake8`
    `max-line-length = 80` and `max-complexity = 15`, `mypy --strict`, and
    `PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover
    --pattern "test_*.py" --start-directory tests --verbose`).
*   **Phase 2 (`automatic-journey`):** `./lint.sh`,
    `tests/test-mcp-auth-proxy-ebuild.sh`, `tests/test-colab-mcp-ebuild.sh`.
*   **Phase 3 (`potential-memory`):** `./lint.sh` (`yamllint`, `ansible-lint`,
    `ansible-playbook --syntax-check local.yml`,
    `tests/test_systemd_reloads.py`, `tests/test_mail_mcp.py`,
    `tests/test_colab_mcp.py`).
*   **Static systemd analysis:** `systemd-analyze verify` and
    `systemd-analyze security --offline=true colab-mcp.service` (confirm score
    <= `1.2 OK`).
*   **Live runtime hardening & acceptance:** Start `colab-mcp.service` and
    exercise `cryptography` RS256 JWT signing to test
    `MemoryDenyWriteExecute=yes` and `PrivateUsers=yes` (drop
    `MemoryDenyWriteExecute=yes` if `libffi`/ctypes fails; a `PrivateUsers=yes`
    failure is a hard stop requiring kernel/userns investigation). Verify
    `GET http://127.0.0.1:8003/healthz` returns HTTP `200` with
    `"ok": true`; verify `systemctl is-active mail-mcp.service
    mcp-auth-proxy.service` and HTTP response on `http://127.0.0.1:8002` with
    unchanged `ExecMainStartTimestamp`; verify CUJs 1-6 from `gemini.google.com`
    before retiring Bunny Edge Scripts.
