# EGM Blueprint: colab-mcp

Authoritative design spec:
[docs/designs/colab-broker-mcp.md](docs/designs/colab-broker-mcp.md).
Decision record and brainstorm brief:
[concepts_brief.md](concepts_brief.md).

## Architecture

```text
gemini.google.com
  -> NGINX (proxy_buffering off, 660s timeouts, X-Request-ID)
  -> mcp-auth-proxy@colab-mcp (127.0.0.1:8004 -> 127.0.0.1:8003)
  -> colab-mcp (127.0.0.1:8003, DynamicUser, LoadCredential)
       |-- https://colaboratory.googleapis.com/mcp (10 passthrough tools)
       |-- Colab Contents API (content/.colab-broker/{gcp,github}-token)
       |-- oauth2.googleapis.com (1h Compute Engine token mint)
       |-- api.github.com (1h GitHub App installation token mint)
       |-- https://{region}-s3.storage.bunnycdn.com (SigV4 presign + list)
       `-- /var/lib/colab-mcp/audit.jsonl (append-only, 5x10 MiB)
```

`mail-mcp` stays untouched on legacy `mcp-auth-proxy.service` (`8002` ->
`8001`).

## Trust Boundaries

- Host (`oci-instance-1`, Gentoo): holds long-lived keys in `/etc/colab-mcp/`
  (`root:root`, `0700` dir, `0600` files) passed via systemd
  `LoadCredential=colab-mcp:/etc/colab-mcp`.
- Colab runtime (untrusted): receives only 1-hour scoped tokens written via
  Contents API (`0o644`) and short-lived presigned S3 URLs. No `rclone`, no
  Drive FUSE, no Vaultwarden keys, no S3 secret keys.
- `gemini.google.com` client: authenticated by `mcp-auth-proxy@colab-mcp`; sees
  metadata summaries and `read_audit_log`, never raw credentials.

## Credential Contract

| File | Required | Validation |
| --- | --- | --- |
| `colab_adc.json` | Yes | `authorized_user`, `client_id`, `client_secret`, `refresh_token`, `quota_project_id` |
| `gcp_sa.json` | No | `service_account`, HTTPS `token_uri`, RSA `private_key`, `project_id`, `client_email` |
| `github_app.json` + `.pem` | No (pair) | Digits `app_id`/`installation_id`, parseable RSA PEM |
| `bunny_s3.json` | No | `region`, `bucket`, `access_key_id`, `secret_access_key` |

Missing optional files mark that provider `unconfigured` in `/healthz` and
return `auth_error` when called.

## MCP Wire Contract

- Streamable HTTP (`POST /mcp`), JSON-RPC `2.0`, protocol `2025-03-26`.
- `POST /mcp` enforces `MAX_POST_BODY_BYTES = 1024 * 1024` (HTTP `413` with
  `-32700`), decodes `Transfer-Encoding: chunked` via `ChunkedDecoder`, returns
  HTTP `400` with `-32700` on missing/invalid `Content-Length`, malformed
  chunked framing, or invalid JSON, and HTTP `400` with `-32600` on non-object
  or non-`2.0` JSON-RPC payloads.
- `GET /mcp` returns `405` (`Allow: POST, DELETE`); `DELETE /mcp` returns
  `204`; unknown routes return `404`; any `notifications/*` or `id`-less
  request returns HTTP `202`; unrecognized methods return JSON-RPC `-32601`,
  schema/argument errors return `-32602`, and `tools/list` failures return
  `-32603` on HTTP `200`.
- `GET /healthz` returns `200` when Colab ADC is configured, the audit log is
  writable, and live `audit_degraded` is `false`; otherwise `503` (recovers to
  `200` once a subsequent audit write succeeds).
- Custom tools (`additionalProperties: false`): `inject_gcp_token`,
  `inject_github_token`, `s3_list`, `s3_presign`, `read_audit_log`.
- Non-blocking lanes: `EXECUTE_CONCURRENCY = 2`, `CONTROL_CONCURRENCY = 4`;
  `/healthz`, `read_audit_log`, and `delete_runtime` bypass lanes.
- Sliding 60s rate limits: `runtime_create` (`create_runtime`) `4/min`,
  `token_inject` (combined `inject_*`) `10/min`, `s3_presign` `30/min`,
  `s3_list` `60/min`.
- `execute_code` streams SSE via `selectors.DefaultSelector`, closes upstream on
  client disconnect, and truncates final text output to 64 KiB head/tail.

## Two-Phase Audit & Scrubbing

- Records use `"schema_version": 1`, microsecond UTC `ts`, `phase`
  (`"started"`/`"completed"`), and `status` (`"pending"`/`"ok"`/`"error"`).
- Pre-flight `started` writes fail closed for `create_runtime`,
  `create_session`, `execute_code`, `inject_gcp_token`, `inject_github_token`,
  and `s3_presign`; teardown and read-only calls degrade to `stderr`.
- Post-call audit write failure sets `"audit_degraded": true` on non-streamed
  responses only; an already-started `execute_code` SSE stream cannot be
  modified.
- `SecretScrubber` maintains dual 64-entry 90-minute TTL rings — primary
  (`register_secret()`) for runtime/OAuth tokens and ephemeral
  (`register_ephemeral_secret()`) for S3 presigned signatures — with each ring
  capping raw and URL-encoded forms independently (up to 32 distinct secrets
  per ring when both forms differ), alongside linear-pass PEM scrubbing
  (`_scrub_pem()`), string dict-key scrubbing (`_scrub_dict_with_snapshot()`),
  and regex backstops for Google/GitHub/Bearer/SigV4/Colab tokens and AWS query
  params.
- Records cap at 8 KiB with `"truncated": true` via a 5-stage fallback
  (truncate `summary` strings to 256 chars, omit `summary`, truncate non-fixed
  envelope strings to 256 chars, drop non-envelope keys, shrink remaining
  non-fixed strings down to 16 chars). `read_audit_log` snapshots descriptors
  under lock, scans backward in 64 KiB chunks up to 4 MiB per call across
  rotated files using a positioned opaque cursor (with legacy
  `[ts, request_id, phase]` and timestamp binary-search fallback), and reports
  `audit_degraded: true` on any prior write failure since startup (sticky until
  restart), corrupt JSONL, or file read error.
