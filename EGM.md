# EGM Blueprint: laughing-octo-spork

## Architecture

```text
MCP Client
  -> [TLS + Authenticating Reverse Proxy]
     (response buffering off, read/send timeout >= 720s, ~1 MiB body limit)
  -> laughing-octo-spork (127.0.0.1:8003)
       |-- https://colaboratory.googleapis.com/mcp (10 passthrough tools)
       |-- Colab Contents API (content/.laughing-octo-spork/{gcp,github}-token)
       |-- oauth2.googleapis.com (1h Compute Engine token mint)
       |-- api.github.com (1h GitHub App installation token mint)
       |-- <s3 endpoint_url> (path-style SigV4 presign + list)
       `-- <state_dir>/audit.jsonl (append-only, 5x10 MiB)
```

## Trust Boundaries

- Host running `laughing-octo-spork`: holds long-lived keys in
  `LAUGHING_OCTO_SPORK_CREDENTIALS_DIR` (`0700` dir, `0600` regular files; or
  `$CREDENTIALS_DIRECTORY` with `laughing-octo-spork_<filename>` / `<filename>`
  when run under systemd `LoadCredential=`).
- Colab runtime (untrusted): receives only 1-hour scoped tokens written via
  Contents API (`0o644`) and short-lived presigned S3 URLs. No S3 secret keys
  or long-lived credentials ever enter Colab.
- MCP client: authenticated by the operator's reverse proxy; sees metadata
  summaries and `read_audit_log`, never raw credentials.

## Credential Contract

| File | Required | Validation |
| --- | --- | --- |
| `colab_adc.json` | Yes | `authorized_user`, `client_id`, `client_secret`, `refresh_token`, `quota_project_id` |
| `gcp_sa.json` | No | `service_account`, HTTPS `token_uri`, RSA `private_key`, `project_id`, `client_email` |
| `github_app.json` + `.pem` | No (pair) | Digits `app_id`/`installation_id`, parseable RSA PEM |
| `s3.json` | No | HTTPS `endpoint_url` (no creds/query/fragment), lowercase DNS-label `region`, `bucket` (rejects `.`, `..`, whitespace, `/`, `?`, `#`, control chars), `access_key_id`, `secret_access_key` |

Missing optional files mark that provider `unconfigured` in `/healthz` and
return `auth_error` when called.

## MCP Wire Contract

- Streamable HTTP (`POST /mcp`), JSON-RPC `2.0`, protocol `2025-03-26`.
- `POST /mcp` enforces `MAX_POST_BODY_BYTES = 1024 * 1024` (HTTP `413` with
  `-32700`), decodes `Transfer-Encoding: chunked` via `ChunkedDecoder`, returns
  HTTP `400` with `-32700` on conflicting `Transfer-Encoding` and
  `Content-Length`, duplicate or missing/invalid `Content-Length`, unsupported
  `Transfer-Encoding`, malformed chunked framing, truncated `Content-Length`
  bodies, or invalid JSON, and HTTP `400` with `-32600` on non-object or
  non-`2.0` JSON-RPC payloads, missing string `method`, invalid `id` types, or
  non-printable ASCII `X-Request-ID`/`Mcp-Session-Id` headers. Echoed
  `Mcp-Session-Id` response headers drop non-printable-ASCII values via
  `is_safe_header_value`.
- `GET /mcp` returns `405` (`Allow: POST, DELETE`); `DELETE /mcp` returns
  `204`; unknown routes return `404`; any `notifications/*` or `id`-less
  request returns HTTP `202`; unrecognized methods return JSON-RPC `-32601`;
  schema/argument errors return `-32602`; `tools/list` propagates scrubbed
  upstream JSON-RPC error objects with their original code on HTTP `200` and
  returns `-32603` for broker-originated or malformed errors.
- `GET /healthz` returns `200` when Colab ADC is configured, the audit log is
  writable, and live `audit_degraded` (`AuditLogger.degraded`) is `false`;
  otherwise `503` (recovers to `200` once a subsequent audit write succeeds,
  unlike `read_audit_log`'s sticky write-failure flag).
- Custom tools (`additionalProperties: false`): `inject_gcp_token`,
  `inject_github_token`, `s3_list`, `s3_presign`, `read_audit_log`.
- Non-blocking lanes: `EXECUTE_CONCURRENCY = 2`, `CONTROL_CONCURRENCY = 4`;
  `/healthz`, `read_audit_log`, and `delete_runtime` bypass lanes.
- Sliding 60s rate limits: `runtime_create` (`create_runtime`) `4/min`,
  `token_inject` (combined `inject_*`) `10/min`, `s3_presign` `30/min`,
  `s3_list` `60/min`.
- `execute_code` streams SSE via `selectors.DefaultSelector`, closes upstream on
  client disconnect, emits 15s `: keepalive\n\n` SSE comments while waiting for
  upstream response headers (`wait_for_upstream_response()` in `sse_relay.py`),
  wraps any delayed JSON response in a `data:` frame via `_finish_sse()` in
  `server.py` after pre-header keepalives, and truncates final text output to
  64 KiB head/tail.

## Two-Phase Audit & Scrubbing

- Records use `"schema_version": 1`, microsecond UTC `ts`, `phase`
  (`"started"`/`"completed"`), and `status` (`"pending"`/`"ok"`/`"error"`).
- Pre-flight `started` writes fail closed for `create_runtime`,
  `create_session`, `execute_code`, `inject_gcp_token`, `inject_github_token`,
  and `s3_presign`; teardown and read-only calls degrade to `stderr`.
- Post-call audit write failure sets `"audit_degraded": true` via
  `_mark_audit_degraded()` in `dispatch.py` inside `result` or `error.data`
  (creating `error.data` when absent and skipping non-dict `error.data`),
  including after pre-header keepalives until non-keepalive data sets
  `sse_relayed`; once non-keepalive SSE data has been relayed, the stream
  cannot be modified.
- `SecretScrubber` maintains a non-expiring static set
  (`register_static_secret()`) for host-owned credentials (ADC refresh token
  and client secret, S3 secret key, configured provider PEMs) plus dual
  64-entry 90-minute TTL rings — primary (`register_secret()`) for
  runtime/OAuth tokens and ephemeral (`register_ephemeral_secret()`) for
  `s3_presign` and `s3_list` (`ListObjectsV2`) SigV4 signatures — with each
  ring's 64-entry cap shared by raw and URL-encoded forms (up to 32 distinct
  secrets per ring when both forms differ), alongside linear-pass PEM scrubbing
  (`_scrub_pem()`), string dict-key scrubbing (`_scrub_dict_with_snapshot()`),
  and regex backstops for Google/GitHub/Bearer/SigV4/Colab tokens and AWS query
  params. On scrubbed 2xx responses, `upstream_colab.py` structurally registers
  and redacts `connectionInfo.token` values across nested, embedded, and
  unicode-escaped JSON strings; `sse.py` parses JSON `dict`, `list`, and `str`
  SSE `data:` frames and runs `redact_payload` before scrubbing non-data lines.
- Records cap at 8 KiB with `"truncated": true` via a 5-stage fallback
  (truncate `summary` strings to 256 chars, omit `summary`, truncate non-fixed
  envelope strings to 256 chars, drop non-envelope keys, shrink remaining
  non-fixed strings down to 16 chars). `read_audit_log` snapshots descriptors
  under lock, scans backward in 64 KiB chunks up to 4 MiB per call across
  rotated files using a positioned opaque cursor (with legacy
  `[ts, request_id, phase]` and timestamp binary-search fallback), and reports
  sticky `audit_degraded: true` on any prior write failure since startup
  (`_ever_write_failed`, latched until restart), corrupt JSONL, or file read
  error.
