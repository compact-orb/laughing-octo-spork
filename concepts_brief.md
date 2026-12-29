# Colab Broker MCP Server (`laughing-octo-spork`)

* **Author:** compact-orb
* **Date:** 2026-12-29

## Overview

`laughing-octo-spork` is a lightweight Python Model Context Protocol (MCP)
server intended to sit on an always-on Gentoo host behind NGINX and
`mcp-auth-proxy` (an OAuth2/OIDC reverse proxy for MCP endpoints). Its only
client is `gemini.google.com` for a single user.

Today, a thin proxy on Bunny Edge Scripts forwards `gemini.google.com` calls
to Google's hosted Colab MCP endpoint
(`https://colaboratory.googleapis.com/mcp`) using Google Cloud Application
Default Credentials (ADC). That allows runtime creation and Python execution
on Google Colab (included in the user's AI Pro plan), but lacks persistent
storage across ephemeral VMs, scoped credentials for `gcloud` and `gh`/`git`,
and an inspectable audit log.

This server wraps `colaboratory.googleapis.com/mcp` as a passthrough for
runtime control and code execution while adding three host-side capabilities
backed by `root:root 0600` credentials loaded via systemd `LoadCredential=`:

1. Short-lived 1-hour OAuth2 token minting for a dedicated sandbox GCP project
   (Compute Engine fallback VMs when Colab lacks a feature such as nested
   virtualization).
2. Short-lived 1-hour GitHub App installation tokens for code pull/push and PR
   workflows across all of the user's repositories (with optional per-request
   `repositories` scoping).
3. Direct Colab-to-Bunny-Storage-S3 access using a dedicated sandbox storage
   zone (`https://docs.bunny.net/storage/s3`) with server-minted AWS SigV4
   presigned URLs plus a host-side `s3_list` tool, so bulk transfers skip the
   Gentoo host's disk and bandwidth.

All MCP actions are written to a secret-scrubbed, append-only, versioned JSONL
audit log under the daemon's `StateDirectory` and exposed via a paginated
read-only MCP tool (`read_audit_log`). The server is sized to coexist with
`mail-mcp` (an existing email MCP server on the same host) and
`mcp-auth-proxy` inside a 1 GB RAM `e2-micro` footprint if Oracle's free tier
ends.

Reference repositories mentioned in this brief:

* `automatic-journey`: personal Gentoo Portage overlay hosting ebuilds and
  hardened systemd units (`net-mail/mail-mcp`, `net-proxy/mcp-auth-proxy`).
* `potential-memory`: Gentoo `ansible-pull` playbook configuring services,
  NGINX vhosts, and GPG-verified repo pulls (`repo.asc`).
* `fluffy-couscous` and `glowing-computing-machine`: sibling repos defining
  the target `AGENTS.md`, `EGM.md`, 80-column style, sorted GNU `--long`
  flags, and offline test conventions.

## Analysis

Seven parallel Goldfish review lenses evaluated this concept (architecture and
cost, contrarian/YAGNI, observability/SRE, UX/ergonomics,
migration/compatibility, maintainability/tech debt, and inventive
contradiction resolution). Most policy items are now resolved by the author;
live endpoint verification (Gate 0) remains a prerequisite before full build.

### Gate 0 Verification & Resolved Risk Posture

1. **Unverified upstream contracts (`design`, `zoom_out`,
   `implementation_readiness`, `structural`).** Live tests from the Gentoo
   host must confirm (a) ADC reaches `colaboratory.googleapis.com/mcp`,
   (b) `<connectionInfo.url>/api/contents/<path>` accepts direct writes with
   `connectionInfo.token`, and (c) AWS SigV4 presigned `PUT`/`GET` succeeds
   against the new S3-compatible Bunny Storage zone (Bunny documents native
   `AWS4-HMAC-SHA256` presigned URLs at `https://docs.bunny.net/storage/s3`,
   enabled only when creating a new storage zone). Isolate Colab MCP and
   Jupyter Contents calls behind thin adapter interfaces.

2. **GCP sandbox spending exposure (`design`, `zoom_out`,
   `inventive_catalyst`).** The author keeps 1-hour Compute Engine OAuth2
   token minting in v1 for the dedicated sandbox GCP project sharing the
   billing account, relying on existing budget alerts and explicit user
   instruction to be frugal. Risk accepted by author. Setup docs should note
   optional Compute Engine project quotas (low vCPU cap, zero GPUs) as a
   zero-code guardrail.

3. **All-repo GitHub App scope and `potential-memory` GPG rule (`design`,
   `zoom_out`, `codebase_details`, `implementation_readiness`, `structural`).**
   The author keeps the GitHub App installed across all repositories (risk
   accepted by author). Default-branch writes remain blocked via GitHub
   Repository Rulesets / branch protection (PRs required for default branches).
   When minting tokens, the server supports optional per-request `repositories`
   scoping. Docs must note that `potential-memory` (and any other
   `repo.asc`-verified repo) requires human GPG-signed commits/merges on
   `main` so unsigned App commits never stall `ansible-pull`.

4. **Zero-downtime `mcp-auth-proxy@.service` migration (`design`, `zoom_out`,
   `implementation_readiness`, `structural`).** Ship templated
   `mcp-auth-proxy@.service` additively alongside legacy
   `mcp-auth-proxy.service` in `automatic-journey`. In `potential-memory`,
   copy (never move) `/etc/mcp-auth-proxy/mcp-auth-proxy.env` and existing
   state into the `mail-mcp` instance paths, assign a separate loopback port
   for the Colab proxy, verify `mail-mcp` health on
   `mcp-auth-proxy@mail-mcp.service` before stopping the legacy unit, and
   keep rollback steps intact.

5. **Audit log schema, scrubbing, and `request_id` correlation
   (`codebase_details`, `comprehension`).** Requests cross at least six hops
   (`gemini.google.com` -> NGINX -> `mcp-auth-proxy` -> broker -> upstream
   APIs). Propagate a `request_id` tied to runtime ID, `executionId`, and
   non-secret minted-token fingerprints (SHA-256 prefix, GitHub token ID,
   scope, expiry, target project/repo) so mint logs map back to GCP Cloud
   Audit Logs, GitHub App logs, and Bunny Storage access logs. Store
   append-only, versioned JSONL (`schema_version`) records in
   `StateDirectory` with host-side rotation, a hard total disk cap (50 MiB),
   exact-value scrubbing of every in-process minted token plus regex
   scrubbing, and fail-closed handling if writes fail. Standard startup and
   crash diagnostics go to `stderr` (captured by `systemd-journald`
   automatically without custom journald code).

6. **MCP tool surface and S3 contract (`comprehension`,
   `inventive_catalyst`).** Pass through the 10 upstream Colab MCP tool names
   and schemas verbatim (additive custom tools only). Use server-minted AWS
   SigV4 presigned `GET`/`PUT` URLs plus host-side `s3_list` (keeping S3 keys
   strictly in `LoadCredential=` on the Gentoo host and signing with Python
   stdlib `hmac`/`hashlib`). Bulk bytes travel directly between Colab and
   Bunny Storage. If Gate 0 hits an unexpected Bunny edge case, fall back to
   injecting the dedicated sandbox zone's RW key as approved by the author.

### Major Design, Cost & Maintainability Safeguards

* **600-second timeout alignment (`design`).** Set NGINX `proxy_read_timeout`
  to `660s` with `proxy_buffering: false` and expose `executionId`
  reattachment/polling so dropped HTTP requests do not orphan running Colab
  executions or trigger duplicate retries.
* **1 GB `e2-micro` RAM and dependency budget (`design`, `codebase_details`,
  `implementation_readiness`, `structural`).** Measure baseline RSS before
  rollout; apply systemd `MemoryMax=`, `MemoryHigh=`, and safe
  `OOMScoreAdjust=` on the new unit; cap concurrent upstream calls (2-4);
  and keep Python dependencies minimal (stdlib HTTP/JSON/SigV4 plus
  Portage-available crypto for RS256 JWT signing; no `boto3` or
  `google-api-python-client`).
* **Output and log pagination caps (`design`, `comprehension`).** Truncate
  broker-returned `stdout`/`stderr` defaults (e.g., 64 KiB head/tail with a
  byte-count marker) and keep `read_audit_log` strictly paginated (`since`,
  `tool`, `limit`, cursor) returning bounded metadata summaries by default
  plus lookup by `request_id`. Never log raw tokens or unredacted full code
  blobs unless bounded and scrubbed.
* **Decoupled provider interface & token lifecycle (`structural`,
  `comprehension`).** Keep GCP, GitHub, and S3 minting behind a uniform
  provider interface (mint, scope, TTL, redaction patterns) decoupled from
  Colab runtime lifecycle state. Return `expires_at` on injected tokens,
  document exact VM file paths/env vars (including
  `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` and `gh`/`git` wiring), validate
  credential files (JSON/PEM) at startup, and expose a non-secret loopback
  health check.
* **Safe cutover (`implementation_readiness`, `codebase_details`).** Keep the
  Bunny Edge Scripts proxy running on its existing URL while deploying
  `laughing-octo-spork` on a separate NGINX vhost until `gemini.google.com`
  verification passes. Log sanitized upstream HTTP status, non-secret
  headers (e.g., `WWW-Authenticate` without tokens), and distinct failure
  classes (auth/expiry, policy rejection, quota, preemption, timeout).

### Minor Operational Notes (Nits)

* Add simple in-memory caps: max concurrent active runtimes (1-2), per-minute
  mint/create rate limits, and idle TTL tracking (`design`).
* Write injected credential files with mode `0600`, keep tokens out of shell
  arguments, and remove them on runtime teardown (`design`).
* Document host NTP clock sync as a prerequisite for JWT/SigV4
  (`codebase_details`).
* Verify a minimal Python prototype end-to-end before investing in overlay
  packaging and Ansible role scaffolding (`zoom_out`).

### Inventive Contradictions & Ideal Final Result (`inventive_catalyst`)

1. **Direct bulk transfer vs. least-privilege S3 containment.**
   * *Patterns:* **Extraction / Taking Out**, **Intermediary**, and
     **Segmentation**. Keep the S3 signing key on the Gentoo host; expose
     `s3_list` and short-lived, per-object presigned `GET`/`PUT` URLs.
   * *Secondary trade-offs:* Colab scripts use broker-returned URLs instead of
     stock `boto3` listing; depends on Gate 0 confirming Bunny Storage S3
     presigned URL behavior (fallback: dedicated sandbox zone RW key).
   * *Ideal Final Result (IFR):* Bulk bytes move directly between Colab and
     object storage with zero S3 keys inside the VM and per-object access only.

2. **Frictionless `gcloud`/`gh` access vs. bounded 1-hour blast radius.**
   * *Patterns:* **Segmentation** (optional per-repo GitHub token scoping) and
     **Beforehand Cushioning** (optional GCP project quotas + rulesets).
   * *Secondary trade-offs:* Author declined mandatory repo allowlists and
     broker-only Spot VM wrappers, accepting residual 1-hour abuse risk in
     exchange for unrestricted workflow flexibility across repos and `gcloud`.
   * *Ideal Final Result (IFR):* Legitimate tasks access any repo or sandbox
     VM with 1-hour tokens and no long-lived keys on the Colab VM.

3. **Agent-visible auditability vs. prompt-injection isolation.**
   * *Patterns:* **Extraction / Taking Out** (bounded metadata summaries,
     strictly read-only `read_audit_log`, immutable host JSONL file with
     exact-value token scrubbing).
   * *Secondary trade-offs:* Author insists on keeping historical log access
     available over MCP for rare anomaly investigations, accepting the small
     risk of untrusted historical summaries re-entering context when queried.
   * *Ideal Final Result (IFR):* Every call is recorded safely on disk and
     remains inspectable on demand without leaking secrets or letting an agent
     alter logs.

4. **Low `e2-micro` memory vs. safe coexistence with `mail-mcp`.**
   * *Patterns:* **Preliminary Action** (additive `mcp-auth-proxy@.service`
     rollout) and **Cheap Dispensables** (minimal stdlib deps + `MemoryMax=`).
   * *Secondary trade-offs:* Brief temporary unit duplication in
     `automatic-journey`; thin stdlib HTTP/SigV4 wrappers require unit tests.
   * *Ideal Final Result (IFR):* The Colab broker deploys, restarts, or hits
     its memory cap without affecting `mail-mcp`.

## Goals vs. Non-Goals

* **In-Scope Goals:**
  * Run a minimal Python MCP server behind NGINX + `mcp-auth-proxy` on the
    always-on Gentoo host, sized for `e2-micro` (1 GB RAM) alongside
    `mail-mcp`.
  * Pass through Google's hosted `https://colaboratory.googleapis.com/mcp`
    tools verbatim for `gemini.google.com` (additive custom tools only).
  * Isolate long-lived secrets in `root:root 0600` files via systemd
    `LoadCredential=` with `DynamicUser=yes`, `ProtectHome=yes`, and
    `ProtectSystem=strict`.
  * Mint short-lived (1-hour) tokens for GitHub (`gh`/`git`, all repos,
    optional per-request repo scoping) and sandbox GCP Compute Engine
    (`gcloud`).
  * Support direct Colab-to-Bunny-Storage-S3 transfers via server-minted
    AWS SigV4 presigned URLs + `s3_list` (fallback: dedicated sandbox zone RW
    key if Gate 0 hits an edge case).
  * Record secret-scrubbed, append-only, versioned JSONL audit logs (50 MiB
    cap, `request_id` correlation) exposed read-only via paginated
    `read_audit_log`.
  * Package for `automatic-journey` and deploy via an opt-in Ansible role in
    `potential-memory` following `fluffy-couscous` and
    `glowing-computing-machine` style conventions (`<=80` chars/line, sorted
    GNU `--long` options where applicable except `awk`/`mawk`, `./lint.sh`,
    offline mocked tests, `AGENTS.md` + `EGM.md`).

* **Out-of-Scope Non-Goals:**
  * Storing, creating, or managing arbitrary user passwords or Vaultwarden
    entries from Gemini.
  * Google Drive FUSE mounting (`colab drivemount`) or running `rclone`
    inside Colab runtimes.
  * Using GCE Spot VMs as the primary compute target (Colab AI Pro remains
    primary).
  * Supporting clients other than `gemini.google.com` or returning rich
    image/plot media via custom Jupyter WebSockets in v1.
  * Replacing `mail-mcp` or hosting multi-user/public access to Colab.

## Alternatives Weighed

* **Bunny Edge Scripts thin proxy (current setup):** Retained live during
  cutover, but rejected by author as the final design because it lacks
  persistent storage integration, scoped credential minting, and audit
  logging.
* **C++17 implementation:** Rejected by author: single-user throughput does
  not justify C++ HTTP/OAuth/SigV4 implementation and memory-safety overhead,
  and Python fits `e2-micro` RAM when kept lean.
* **Google Drive FUSE (`colab drivemount`):** Rejected because it depends on
  undocumented `/tun/m/credentials-propagation`, requires interactive browser
  consent, and exposes personal Google Drive to an untrusted VM.
* **`rclone` inside Colab:** Rejected because Colab anti-abuse checks
  terminate runtimes running `rclone`.
* **Vaultwarden / Bitwarden CLI API key or credential files in S3:** Rejected
  because placing vault credentials or a secrets-reading S3 key inside Colab
  exposes every stored secret to prompt-injected code; Gemini does not need to
  create or save credentials.
* **Host `StateDirectory` disk workspaces / proxying bulk files via Gentoo
  host:** Rejected by author to avoid spending Gentoo host disk and bandwidth.
* **Primary compute on GCE Spot VMs:** Rejected by author because Colab is
  already included in the AI Pro plan at no extra instance cost.
* **`googlecolab/colab-mcp` (official GitHub repo):** Rejected because it is
  a local stdio + browser-tab WebSocket bridge incompatible with remote
  `gemini.google.com`.
* **Explicit GitHub repository allowlist (excluding infra repos):** Weighed
  during Goldfish review; declined by author (all-repo installation kept,
  default branches protected by rulesets, risks accepted; human GPG commits
  still required on `repo.asc`-gated repos).
* **Deferring GCP Compute Engine token minting / requiring billing
  kill-switch in v1:** Weighed during Goldfish review; declined by author
  (dedicated sandbox project + existing billing alerts kept, risks accepted).
* **Dropping agent-readable historical audit log (`journald`-only):** Weighed
  during Goldfish review; declined by author because rare anomaly
  investigations require MCP read-only historical log access.

## Key Decisions & Staging for Next Steps

All 7 brainstorming decisions are resolved and staged for `/egm-draft`:

1. **Pre-build spike (Gate 0):** Run a minimal smoke test from the Gentoo
   host confirming (a) ADC reaches `colaboratory.googleapis.com/mcp`,
   (b) `<connectionInfo.url>/api/contents` accepts direct writes with
   `connectionInfo.token`, and (c) live AWS SigV4 presigned `PUT`/`GET`
   succeeds against the new S3-compatible Bunny Storage zone.
2. **S3 credential model:** Server-minted AWS SigV4 presigned URLs +
   host-side `s3_list` (supported per `https://docs.bunny.net/storage/s3`),
   signed with Python stdlib `hmac`/`hashlib`. Fallback if Gate 0 hits an
   unexpected Bunny edge case: inject the dedicated sandbox zone's RW key.
3. **GitHub scope & `potential-memory` boundary:** Keep all-repo GitHub App
   installation (risk accepted by author) with optional per-request
   `repositories` scoping when minting 1-hour tokens. Enforce non-default
   branch pushes via GitHub Repository Rulesets / branch protection, and
   document human GPG-signed merge requirements for `repo.asc`-verified repos.
4. **GCP v1 scope:** Keep 1-hour sandbox Compute Engine OAuth2 token minting
   in v1 using the existing billing account and budget alerts (risk accepted
   by author). Document optional Compute Engine project quotas in setup docs.
5. **Audit log design & MCP exposure:** Keep read-only, strictly paginated
   `read_audit_log` backed by an append-only, secret-scrubbed, versioned
   JSONL file (`schema_version`, 50 MiB total cap, host-side rotation,
   fail-closed writes, exact-value scrubbing of every minted token plus
   regexes). Daemon startup/crash errors log to `stderr` (`systemd-journald`
   captures them automatically with zero extra code).
6. **`mcp-auth-proxy` migration (minimal downtime):** Ship
   `mcp-auth-proxy@.service` additively alongside legacy
   `mcp-auth-proxy.service` in `automatic-journey`. In `potential-memory`,
   copy (never move) `mail-mcp`'s env and state, assign a separate loopback
   port for Colab, verify `mail-mcp` health on
   `mcp-auth-proxy@mail-mcp.service` before disabling the legacy unit, and
   preserve instant rollback.
7. **Execution timeout UX, cutover, & `e2-micro` bounds:** Keep Bunny Edge
   Scripts live during cutover; pass through the 10 upstream Colab tool
   names/schemas verbatim (additive custom tools only); set NGINX
   `proxy_read_timeout` to `660s` (`proxy_buffering: false`) with
   `executionId` reattachment/polling; cap `stdout`/`stderr` defaults (64 KiB
   head/tail); enforce systemd `MemoryMax=`/`MemoryHigh=` and 2-4 concurrent
   upstream calls; keep dependencies minimal (stdlib HTTP/JSON/SigV4 plus
   Portage-native crypto for RS256 JWT signing).
