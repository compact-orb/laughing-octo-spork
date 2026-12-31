"""Environment and credential loading with startup validation."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric import rsa


class ConfigError(Exception):
    """Raised when required configuration or credentials are invalid."""


class BrokerError(Exception):
    """Structured error mapped to MCP isError payloads."""

    def __init__(
        self,
        error_class: str,
        message: str,
        http_status: int | None = None,
        audit_summary: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.message = message
        self.http_status = http_status
        self.audit_summary = audit_summary


@dataclass(frozen=True)
class ColabAdcConfig:
    client_id: str
    client_secret: str
    refresh_token: str
    quota_project_id: str


@dataclass(frozen=True)
class GcpSaConfig:
    project_id: str
    client_email: str
    private_key_pem: str
    token_uri: str
    private_key: rsa.RSAPrivateKey | None = field(
        default=None, repr=False, compare=False
    )


@dataclass(frozen=True)
class GitHubAppConfig:
    app_id: str
    installation_id: str
    private_key_pem: str
    private_key: rsa.RSAPrivateKey | None = field(
        default=None, repr=False, compare=False
    )


@dataclass(frozen=True)
class S3Config:
    endpoint_url: str
    region: str
    bucket: str
    access_key_id: str
    secret_access_key: str


@dataclass(frozen=True)
class AppConfig:
    host: str
    port: int
    credentials_dir: str
    state_dir: str
    colab_adc: ColabAdcConfig
    gcp_sa: GcpSaConfig | None
    github_app: GitHubAppConfig | None
    s3: S3Config | None


def _read_json(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise ConfigError(
            f"failed reading {os.path.basename(path)}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{os.path.basename(path)} must be a JSON object")
    return data


def _req_str(data: Mapping[str, Any], key: str, fname: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"{fname}: '{key}' must be a non-empty string")
    return val.strip()


def parse_ascii_uint(raw: str) -> int | None:
    """Parse an ASCII unsigned decimal integer, or return None."""
    text = raw.strip(" \t\r\n")
    if not text or not text.isascii() or not text.isdigit():
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _req_digits(data: Mapping[str, Any], key: str, fname: str) -> str:
    val = data.get(key)
    if isinstance(val, bool):
        raise ConfigError(f"{fname}: '{key}' must be numeric")
    if isinstance(val, int) and val > 0:
        return str(val)
    if isinstance(val, str):
        parsed = parse_ascii_uint(val)
        if parsed is not None and parsed > 0:
            return val.strip()
    raise ConfigError(f"{fname}: '{key}' must be a positive integer or digits")


def _validate_rsa_pem(pem_text: str, label: str) -> rsa.RSAPrivateKey:
    from .providers._common import load_rsa_private_key

    try:
        return load_rsa_private_key(pem_text, key_label=label)
    except BrokerError as exc:
        if exc.message == f"{label} private key must be RSA":
            raise ConfigError(f"{label}: private key must be RSA") from exc
        detail = exc.message.removeprefix(f"{label} invalid private key PEM: ")
        raise ConfigError(
            f"{label}: invalid private key PEM: {detail}"
        ) from exc


def _load_colab_adc(path: str) -> ColabAdcConfig:
    fname = os.path.basename(path)
    creds_dir = os.path.dirname(path)
    if not os.path.isfile(path):
        raise ConfigError(
            f"missing required credential file {fname} in {creds_dir}; "
            "provide ADC JSON via LAUGHING_OCTO_SPORK_CREDENTIALS_DIR or "
            "systemd LoadCredential"
        )
    data = _read_json(path)
    if data.get("type") != "authorized_user":
        raise ConfigError(f"{fname}: 'type' must be 'authorized_user'")
    raw_qp = data.get("quota_project_id")
    if not isinstance(raw_qp, str) or not raw_qp.strip():
        raise ConfigError(
            f"{fname}: 'quota_project_id' must be a non-empty string "
            "(required for X-Goog-User-Project header on Colab MCP calls)"
        )
    return ColabAdcConfig(
        client_id=_req_str(data, "client_id", fname),
        client_secret=_req_str(data, "client_secret", fname),
        refresh_token=_req_str(data, "refresh_token", fname),
        # Required by colaboratory.googleapis.com; omitting causes HTTP 403.
        quota_project_id=raw_qp.strip(),
    )


def _load_gcp_sa(path: str) -> GcpSaConfig | None:
    if not os.path.exists(path):
        return None
    fname = os.path.basename(path)
    data = _read_json(path)
    if data.get("type") != "service_account":
        raise ConfigError(f"{fname}: 'type' must be 'service_account'")
    token_uri = _req_str(data, "token_uri", fname)
    _parse_https_url(token_uri, "token_uri", fname)
    pem = _req_str(data, "private_key", fname)
    private_key = _validate_rsa_pem(pem, fname)
    return GcpSaConfig(
        project_id=_req_str(data, "project_id", fname),
        client_email=_req_str(data, "client_email", fname),
        private_key_pem=pem,
        token_uri=token_uri,
        private_key=private_key,
    )


def _load_github_app(json_path: str, pem_path: str) -> GitHubAppConfig | None:
    has_json = os.path.exists(json_path)
    has_pem = os.path.exists(pem_path)
    if not has_json and not has_pem:
        return None
    if has_json != has_pem:
        missing = "github_app.pem" if has_json else "github_app.json"
        present = "github_app.json" if has_json else "github_app.pem"
        creds_dir = os.path.dirname(json_path)
        raise ConfigError(
            f"incomplete GitHub App credentials in {creds_dir}: "
            f"{present} is present but {missing} is missing"
        )
    fname = os.path.basename(json_path)
    data = _read_json(json_path)
    try:
        with open(pem_path, encoding="utf-8") as fh:
            pem = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(
            f"failed reading {os.path.basename(pem_path)}: {exc}"
        ) from exc
    private_key = _validate_rsa_pem(pem, "github_app.pem")
    return GitHubAppConfig(
        app_id=_req_digits(data, "app_id", fname),
        installation_id=_req_digits(data, "installation_id", fname),
        private_key_pem=pem,
        private_key=private_key,
    )


_S3_REGION_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_S3_BUCKET_BAD_RE = re.compile(r"[\s/?#\x00-\x1f\x7f]")
_SYSTEMD_CRED_PREFIX = "laughing-octo-spork_"


def _resolve_cred_path(
    creds_dir: str,
    filename: str,
    *,
    systemd_creds: bool,
) -> str:
    if systemd_creds:
        # systemd LoadCredential=ID:DIR flattens files as <ID>_<filename>.
        prefixed = os.path.join(
            creds_dir, f"{_SYSTEMD_CRED_PREFIX}{filename}"
        )
        if os.path.exists(prefixed):
            return prefixed
    return os.path.join(creds_dir, filename)


def _parse_https_url(
    url: str, key: str, fname: str
) -> urllib.parse.ParseResult:
    try:
        parsed = urllib.parse.urlparse(url)
        _ = parsed.port
    except ValueError as exc:
        raise ConfigError(
            f"{fname}: '{key}' is not a valid URL: {exc}"
        ) from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise ConfigError(f"{fname}: '{key}' must be an https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{fname}: '{key}' must not include credentials")
    return parsed


def _validate_s3_endpoint(raw: str, fname: str) -> str:
    url = raw.rstrip("/")
    parsed = _parse_https_url(url, "endpoint_url", fname)
    if parsed.params or parsed.query or parsed.fragment:
        raise ConfigError(
            f"{fname}: 'endpoint_url' must not include params, query, "
            "or fragment"
        )
    return url


def _load_s3(path: str) -> S3Config | None:
    if not os.path.exists(path):
        return None
    fname = os.path.basename(path)
    data = _read_json(path)
    endpoint_url = _validate_s3_endpoint(
        _req_str(data, "endpoint_url", fname), fname
    )
    region = _req_str(data, "region", fname)
    if _S3_REGION_RE.fullmatch(region) is None:
        raise ConfigError(
            f"{fname}: 'region' must be a lowercase DNS label"
        )
    bucket = _req_str(data, "bucket", fname)
    if bucket in (".", "..") or _S3_BUCKET_BAD_RE.search(bucket) is not None:
        raise ConfigError(
            f"{fname}: 'bucket' must not be '.' or '..' and must not contain "
            "whitespace, '/', '?', '#', or control characters"
        )
    return S3Config(
        endpoint_url=endpoint_url,
        region=region,
        bucket=bucket,
        access_key_id=_req_str(data, "access_key_id", fname),
        secret_access_key=_req_str(data, "secret_access_key", fname),
    )


def load_config(env: Mapping[str, str] | None = None) -> AppConfig:
    """Load and validate broker configuration from environment variables."""
    environ = os.environ if env is None else env
    host = (
        environ.get("LAUGHING_OCTO_SPORK_HOST", "127.0.0.1").strip()
        or "127.0.0.1"
    )
    raw_port = environ.get("LAUGHING_OCTO_SPORK_PORT", "8003").strip()
    port = parse_ascii_uint(raw_port)
    if port is None:
        raise ConfigError(
            f"invalid LAUGHING_OCTO_SPORK_PORT '{raw_port}': "
            "must be an integer in 1..65535"
        )
    if not (1 <= port <= 65535):
        raise ConfigError(
            f"LAUGHING_OCTO_SPORK_PORT out of range ({port}): must be 1..65535"
        )

    creds_dir = environ.get("LAUGHING_OCTO_SPORK_CREDENTIALS_DIR", "").strip()
    from_systemd_creds = False
    if not creds_dir:
        sys_creds = environ.get("CREDENTIALS_DIRECTORY", "").strip()
        if sys_creds:
            creds_dir = sys_creds
            from_systemd_creds = True
    if not creds_dir:
        raise ConfigError(
            "LAUGHING_OCTO_SPORK_CREDENTIALS_DIR or systemd "
            "CREDENTIALS_DIRECTORY (via LoadCredential) must be set"
        )

    state_dir = environ.get("LAUGHING_OCTO_SPORK_STATE_DIR", "").strip()
    if not state_dir:
        state_dir = environ.get("STATE_DIRECTORY", "").strip()
    if not state_dir:
        raise ConfigError(
            "LAUGHING_OCTO_SPORK_STATE_DIR or systemd STATE_DIRECTORY "
            "must be set"
        )

    def cred_path(name: str) -> str:
        return _resolve_cred_path(
            creds_dir, name, systemd_creds=from_systemd_creds
        )

    return AppConfig(
        host=host,
        port=port,
        credentials_dir=creds_dir,
        state_dir=state_dir,
        colab_adc=_load_colab_adc(cred_path("colab_adc.json")),
        gcp_sa=_load_gcp_sa(cred_path("gcp_sa.json")),
        github_app=_load_github_app(
            cred_path("github_app.json"),
            cred_path("github_app.pem"),
        ),
        s3=_load_s3(cred_path("s3.json")),
    )
