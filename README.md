# laughing-octo-spork

Single-user Python 3.11+ MCP broker connecting remote MCP clients to Google
Colab runtimes, with short-lived credential injection, S3-compatible
presigned URLs, and secret-scrubbed append-only audit logging.

Runs on Linux or anywhere Python 3.11+ and `cryptography` are available. The
broker itself performs no client authentication: bind it to loopback and place
any TLS-terminating authenticating reverse proxy in front.

## Features

- Passes through all 10 `https://colaboratory.googleapis.com/mcp` tools
  (`X-Goog-User-Project`, `X-Request-ID`, 64 KiB output cap; SSE streaming
  applies only to `execute_code`).
- `inject_gcp_token`: mints a 1-hour Compute Engine OAuth2 token for a sandbox
  GCP project and writes `/content/.laughing-octo-spork/gcp-token`.
- `inject_github_token`: mints a 1-hour GitHub App installation token with
  strict allowlist `{contents, pull_requests, workflows, metadata}` and writes
  `/content/.laughing-octo-spork/github-token`.
- `s3_list` and `s3_presign`: path-style `AWS4-HMAC-SHA256` against any
  S3-compatible endpoint (no S3 keys ever enter Colab).
- `read_audit_log`: read-only paginated cursor scan over
  `<state_dir>/audit.jsonl*`.

## Requirements

- Python `>=3.11` and `cryptography` (no other runtime dependencies).
- Synchronized host clock (NTP) so RS256 JWTs and AWS SigV4 signatures do not
  fail on clock drift.

## Reverse Proxy & Authentication

Keep `laughing-octo-spork` bound to loopback (default `127.0.0.1:8003`) behind
your own TLS-terminating authenticating reverse proxy (for example NGINX,
Caddy, Traefik, or an OAuth/OIDC MCP auth proxy). Configure the proxy to:

- Disable response buffering and compression for SSE streaming (`execute_code`);
  the broker emits 15s `: keepalive` SSE comments while waiting for upstream
  `execute_code` responses.
- Allow read/send timeouts of at least `720s` (60s margin over the broker's
  `660s` upstream timeout) so the broker returns structured timeout errors.
- Limit POST bodies to ~1 MiB (matching `MAX_POST_BODY_BYTES = 1048576`).
- Forward `X-Request-ID` (optional; the broker generates one when absent).

Expose `https://<your-domain>/mcp` to your MCP client. Do not expose `/healthz`
publicly unless desired.

## Installation

```bash
python3 -m pip install .
```

## Credential Setup

Store credentials in a private directory (mode `0700`) with regular files
(mode `0600`). Do not use symlinks if loading the directory with systemd
`LoadCredential=`, because systemd ignores symlinks inside credential dirs.

1. **Required: `colab_adc.json`**
   Enable `colaboratory.googleapis.com` in a Google Cloud project, then run:
   ```bash
   gcloud auth application-default login \
     --scopes="openid,https://www.googleapis.com/auth/userinfo.email,https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/colaboratory"
   gcloud auth application-default set-quota-project <PROJECT_ID>
   ```
   Copy `~/.config/gcloud/application_default_credentials.json` to
   `<credentials_dir>/colab_adc.json` (`0600`). Confirm it contains
   `"type": "authorized_user"`, `client_id`, `client_secret`, `refresh_token`,
   and a non-empty `"quota_project_id"` (omitting it causes HTTP `403` on
   `create_runtime`).

2. **Optional: `gcp_sa.json`**
   Use a dedicated sandbox GCP project so billing alerts isolate spend:
   - Enable `compute.googleapis.com`.
   - Create a service account with `roles/compute.instanceAdmin.v1` (add
     `roles/iam.serviceAccountUser` if instances attach a service account).
   - Download its JSON key to `<credentials_dir>/gcp_sa.json` (`0600`).
   - Optionally set low vCPU and zero-GPU quotas on the sandbox project;
     billing alerts lag and do not stop spend automatically.

3. **Optional: `github_app.json` + `github_app.pem`**
   Both files must exist or both be omitted:
   - Create a GitHub App with repository permissions: **Contents** (R/W),
     **Pull requests** (R/W), **Workflows** (R/W), and **Metadata** (R).
   - Generate and download its RSA private key as
     `<credentials_dir>/github_app.pem` (`0600`).
   - Install the App on your account/repos.
   - Note the numeric App ID (App settings page) and Installation ID (from the
     URL `.../settings/installations/<ID>`), and write
     `<credentials_dir>/github_app.json` (`0600`):
     ```json
     {"app_id": "123456", "installation_id": "78901234"}
     ```
   - Protect default branches with GitHub Repository Rulesets.
   - `workflows: write` is enabled by default in the allowlist. That lets a
     1-hour token push workflow YAML to non-default branches and run GitHub
     Actions with repository Actions secrets. Restrict **Workflows** in the
     GitHub App settings if you do not want that exposure.

4. **Optional: `s3.json`**
   Configure a dedicated bucket on any S3-compatible object store supporting
   path-style `AWS4-HMAC-SHA256` requests and write `<credentials_dir>/s3.json`
   (`0600`):
   ```json
   {
     "endpoint_url": "https://<s3-endpoint-host>",
     "region": "<region>",
     "bucket": "<bucket-name>",
     "access_key_id": "<access-key-id>",
     "secret_access_key": "<secret-access-key>"
   }
   ```
   `endpoint_url` must use `https://` without embedded credentials, query
   parameters, or fragments (optional port and base path are supported).

Missing optional provider files report `unconfigured` in `GET /healthz` and
return `auth_error` when called.

### Colab Pre-Flight Mode Guard

Jupyter's Contents API root is `/` while runtime `cwd` is `/content`, and `PUT`
creates files with mode `0o644` (`SUPPORTS_POSIX_MODE = False`). The broker
writes to `content/.laughing-octo-spork/...` so files land at
`/content/.laughing-octo-spork/{gcp-token,github-token}`. Because `PUT` does
not set `0600` atomically, running `chmod` after injection leaves a race
window.

Before calling `inject_gcp_token` or `inject_github_token`, pre-create the
directory as `0700` inside Colab:

```bash
mkdir --mode=0700 --parents /content/.laughing-octo-spork
```

Or pre-create empty `0600` token files before injection:

```bash
mkdir --mode=0700 --parents /content/.laughing-octo-spork
install --mode=0600 /dev/null /content/.laughing-octo-spork/gcp-token
install --mode=0600 /dev/null /content/.laughing-octo-spork/github-token
```

## Runtime Configuration

Start the broker with the `laughing-octo-spork` console script:

```bash
LAUGHING_OCTO_SPORK_CREDENTIALS_DIR=/path/to/creds \
LAUGHING_OCTO_SPORK_STATE_DIR=/path/to/state \
laughing-octo-spork
```

Environment variables (`src/laughing_octo_spork/config.py`):

- `LAUGHING_OCTO_SPORK_CREDENTIALS_DIR` (required unless
  `CREDENTIALS_DIRECTORY` is set): directory with `colab_adc.json` and optional
  provider files. Falls back to `$CREDENTIALS_DIRECTORY`, resolving
  `laughing-octo-spork_<filename>` (systemd
  `LoadCredential=laughing-octo-spork:/path/to/creds`) or `<filename>`
  (per-file `LoadCredential=`).
- `LAUGHING_OCTO_SPORK_STATE_DIR` (required unless `STATE_DIRECTORY` is set):
  writable directory for `audit.jsonl*`. Falls back to `$STATE_DIRECTORY`.
- `LAUGHING_OCTO_SPORK_HOST` (optional, default `127.0.0.1`): bind address.
- `LAUGHING_OCTO_SPORK_PORT` (optional, default `8003`): TCP port (`1..65535`).

Health check:

```bash
curl --fail http://127.0.0.1:8003/healthz
```

## Audit Logs

The broker writes secret-scrubbed JSONL records (`schema_version: 1`) to
`<state_dir>/audit.jsonl` (rotated `.1` through `.4`, 50 MiB total cap):

```bash
jq -c '{ts, tool, phase, status, error_class, summary}' \
  /path/to/state/audit.jsonl
```

Startup errors and audit-write fallback alerts go to `stderr`.

## Development & Verification

```bash
./lint.sh              # full lint + unit tests (fails if linters missing)
./lint.sh --tests-only # unittest suite only
./lint.sh --lint-only  # bash -n, shellcheck, 80-col, flake8, mypy --strict
```

## License

Unlicense. See [LICENSE](LICENSE).
