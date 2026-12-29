# colab-mcp

Single-user Python MCP broker connecting `gemini.google.com` to Google Colab
runtimes with short-lived credential injection, Bunny Storage S3 presigned
URLs, and secret-scrubbed append-only audit logging.

Designed for Gentoo hosts behind NGINX and `mcp-auth-proxy@colab-mcp`. Design
details live in [docs/designs/colab-broker-mcp.md](docs/designs/colab-broker-mcp.md)
and [EGM.md](EGM.md).

## Features

- Passes through all 10 `https://colaboratory.googleapis.com/mcp` tools (SSE
  streaming, `X-Goog-User-Project`, `X-Request-ID`, 64 KiB output cap).
- `inject_gcp_token`: mints a 1-hour Compute Engine OAuth2 token for a sandbox
  GCP project and writes `/content/.colab-broker/gcp-token`.
- `inject_github_token`: mints a 1-hour GitHub App installation token with
  strict allowlist `{contents, pull_requests, workflows, metadata}` and writes
  `/content/.colab-broker/github-token`.
- `s3_list` and `s3_presign`: path-style `AWS4-HMAC-SHA256` against Bunny
  Storage S3 (no S3 keys ever enter Colab).
- `read_audit_log`: read-only paginated cursor scan over
  `/var/lib/colab-mcp/audit.jsonl*`.

## Requirements

- Python `>=3.11` and `dev-python/cryptography` (no other runtime deps).
- Host NTP clock synchronization (`timedatectl status` -> `NTPSynchronized=yes`)
  so RS256 JWTs and SigV4 signatures do not fail on drift.
- `net-misc/colab-mcp` and `>=net-proxy/mcp-auth-proxy-2.11.5-r1` from
  `automatic-journey`, configured via `potential-memory` `roles/colab_mcp`.

## Host Credential Setup

Create `/etc/colab-mcp/` (`root:root`, mode `0700`) and store every credential
file owned by `root:root`, mode `0600`. Systemd passes the whole directory via
`LoadCredential=colab-mcp:/etc/colab-mcp`.

1. **Required: `/etc/colab-mcp/colab_adc.json`**
   Authorized-user OAuth2 JSON with `type: "authorized_user"`, `client_id`,
   `client_secret`, `refresh_token`, and **`quota_project_id`** (required by
   `colaboratory.googleapis.com`; omitting it causes HTTP `403` on
   `create_runtime`).

2. **Optional: `/etc/colab-mcp/gcp_sa.json`**
   Service account JSON for a dedicated sandbox GCP project (Compute Engine
   fallback for nested virtualization). Billing alerts lag and do not stop
   spend automatically; consider setting low vCPU and zero-GPU quotas on the
   sandbox project.

3. **Optional: `/etc/colab-mcp/github_app.json` + `github_app.pem`**
   Both files must exist or both be omitted. `github_app.json` contains
   `{"app_id": "...", "installation_id": "..."}`; `github_app.pem` is an RSA
   private key.
   - Protect default branches with GitHub Repository Rulesets.
   - On repos gated by `repo.asc` (for example `potential-memory`), require
     human GPG-signed merges.
   - `workflows: write` is enabled by default in the allowlist. That lets a
     1-hour token push workflow YAML to non-default branches and run GitHub
     Actions with repository Actions secrets. Restrict the GitHub App
     permissions in the App settings if you do not want that exposure.

4. **Optional: `/etc/colab-mcp/bunny_s3.json`**
   JSON with `region`, `bucket`, `access_key_id`, and `secret_access_key` for a
   dedicated S3-enabled Bunny Storage zone.

5. **Proxy secrets: `/etc/mcp-auth-proxy/colab-mcp.secrets.env`**
   Mode `0600`, `root:root`, containing `mcp-auth-proxy` secrets (for example
   `PASSWORD_HASH`) separate from `mail-mcp`'s
   `/etc/mcp-auth-proxy/secrets.env`.

### Colab Pre-Flight Mode Guard

Phase 0 verified that Jupyter's Contents API root is `/` while runtime `cwd` is
`/content`, and `PUT` creates files with mode `0o644` (`SUPPORTS_POSIX_MODE =
False`). The broker writes to `content/.colab-broker/...` so files land at
`/content/.colab-broker/{gcp-token,github-token}`. Before reading a token
inside Colab, tighten permissions in the notebook/shell:

```bash
chmod 0700 /content/.colab-broker
chmod 0600 /content/.colab-broker/*
```

## Development & Verification

```bash
./lint.sh              # full lint + unit tests (fails if linters missing)
./lint.sh --tests-only # unittest suite only
./lint.sh --lint-only  # bash -n, shellcheck, 80-col, flake8, mypy --strict
```

## Host-Side Audit Reading

The service writes secret-scrubbed JSONL records (`schema_version: 1`) to
`/var/lib/colab-mcp/audit.jsonl` (rotated `.1` through `.4`, 50 MiB total cap):

```bash
jq -c '{ts, tool, phase, status, error_class, summary}' \
  /var/lib/colab-mcp/audit.jsonl
```

Startup failures and audit-write fallback alerts go to `journald`:

```bash
journalctl --unit=colab-mcp.service --lines=50
```

## Rollback

Keep the previous Bunny Edge Scripts proxy live until end-to-end checks in
`gemini.google.com` succeed. To roll back without affecting `mail-mcp`:

```bash
systemctl stop colab-mcp.service mcp-auth-proxy@colab-mcp.service
```

Then disable or remove the `colab-mcp` NGINX vhost and reload NGINX.

## License

Unlicense. See [LICENSE](LICENSE).
