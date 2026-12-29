"""Path-style AWS4-HMAC-SHA256 signer and ListObjectsV2 for Bunny S3."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import http.client
import socket
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from ..config import BrokerError, BunnyS3Config
from ..http_transport import open_host_connection, scrub_transport_error
from ..scrub import SecretScrubber

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_LIST_LIMIT = 100
MAX_PRESIGN_EXPIRES = 3600
_XML_ERROR_MAP = {
    "NoSuchBucket": "runtime_not_found",
    "NoSuchKey": "runtime_not_found",
    "AccessDenied": "policy_rejected",
    "SignatureDoesNotMatch": "policy_rejected",
    "SlowDown": "quota_exceeded",
}


def validate_config(cfg: BunnyS3Config) -> None:
    for val in (
        cfg.region, cfg.bucket, cfg.access_key_id, cfg.secret_access_key
    ):
        if not val.strip():
            raise ValueError("bunny_s3 config fields must be non-empty")


def validate_key(key: str) -> None:
    """Reject empty, leading '/', '..' segments, NUL, and control chars."""
    if not isinstance(key, str) or not key:
        raise BrokerError("policy_rejected", "S3 key must be non-empty")
    if key.startswith("/"):
        raise BrokerError("policy_rejected", "S3 key must not start with '/'")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise BrokerError("policy_rejected", "S3 key contains control chars")
    if ".." in key.split("/"):
        raise BrokerError("policy_rejected", "S3 key must not contain '..'")


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret: str, date_stamp: str, region: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    return _hmac_sha256(k_service, "aws4_request")


def _encode_path(path: str) -> str:
    return "/".join(
        urllib.parse.quote(seg, safe="-_.~") for seg in path.split("/")
    )


def _canonical_query(params: dict[str, str]) -> str:
    pairs = sorted(
        (
            urllib.parse.quote(k, safe="-_.~"),
            urllib.parse.quote(v, safe="-_.~"),
        )
        for k, v in params.items()
    )
    return "&".join(f"{k}={v}" for k, v in pairs)


_XML_ERROR_HINTS = {
    "NoSuchBucket": "check bunny_s3.json bucket and region",
    "AccessDenied": "check bunny_s3.json access_key_id and permissions",
    "SignatureDoesNotMatch": (
        "check bunny_s3.json secret_access_key and host clock"
    ),
    "SlowDown": "retry with backoff",
}


def _parse_xml_error(raw: bytes, status: int) -> BrokerError:
    code = ""
    message = ""
    try:
        root = ET.fromstring(raw)
        code = (root.findtext(".//Code") or "").strip()
        message = (root.findtext(".//Message") or "").strip()
    except ET.ParseError:
        pass
    err_class = _XML_ERROR_MAP.get(code, "upstream_error")
    hint = _XML_ERROR_HINTS.get(code)
    if code:
        detail = f"S3 HTTP {status} {code}: {message}"
        if hint:
            detail = f"{detail} ({hint})"
    else:
        detail = f"S3 HTTP {status}"
    return BrokerError(err_class, detail, status)


def presign(
    cfg: BunnyS3Config,
    scrubber: SecretScrubber,
    key: str,
    method: str,
    expires_seconds: int = 900,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Sign a path-style AWS4-HMAC-SHA256 presigned GET or PUT URL."""
    validate_key(key)
    if method not in ("GET", "PUT"):
        raise BrokerError("policy_rejected", "method must be GET or PUT")
    if isinstance(expires_seconds, bool) or not isinstance(
        expires_seconds, int
    ):
        raise BrokerError(
            "policy_rejected", "expires_seconds must be an integer"
        )
    if not (1 <= expires_seconds <= MAX_PRESIGN_EXPIRES):
        raise BrokerError(
            "policy_rejected",
            f"expires_seconds must be 1..{MAX_PRESIGN_EXPIRES}",
        )

    now_dt = now or dt.datetime.now(dt.timezone.utc)
    amz_date = now_dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now_dt.strftime("%Y%m%d")
    host = f"{cfg.region}-s3.storage.bunnycdn.com"
    canon_uri = _encode_path(f"/{cfg.bucket}/{key}")
    scope = f"{date_stamp}/{cfg.region}/s3/aws4_request"
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{cfg.access_key_id}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires_seconds),
        "X-Amz-SignedHeaders": "host",
    }
    canon_qs = _canonical_query(params)
    canon_req = "\n".join(
        [method, canon_uri, canon_qs, f"host:{host}\n", "host",
         "UNSIGNED-PAYLOAD"]
    )
    str_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
        ]
    )
    sig = hmac.new(
        _signing_key(cfg.secret_access_key, date_stamp, cfg.region),
        str_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    scrubber.register_secret(sig)
    url = f"https://{host}{canon_uri}?{canon_qs}&X-Amz-Signature={sig}"
    expires_at = (
        now_dt + dt.timedelta(seconds=expires_seconds)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "url": url,
        "method": method,
        "key": key,
        "expires_at": expires_at,
    }


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def list_objects(
    cfg: BunnyS3Config,
    scrubber: SecretScrubber,
    prefix: str = "",
    limit: int = 50,
    continuation_token: str | None = None,
    endpoint_override: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Run ListObjectsV2 host-side against Bunny Storage S3."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise BrokerError("policy_rejected", "limit must be an integer")
    if not (1 <= limit <= MAX_LIST_LIMIT):
        raise BrokerError(
            "policy_rejected", f"limit must be 1..{MAX_LIST_LIMIT}"
        )

    now_dt = now or dt.datetime.now(dt.timezone.utc)
    amz_date = now_dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now_dt.strftime("%Y%m%d")
    if endpoint_override:
        parsed = urllib.parse.urlparse(endpoint_override)
        scheme = parsed.scheme
        host_hdr = parsed.netloc
        conn_host = parsed.hostname or ""
        conn_port = parsed.port or (443 if scheme == "https" else 80)
    else:
        scheme = "https"
        host_hdr = f"{cfg.region}-s3.storage.bunnycdn.com"
        conn_host = host_hdr
        conn_port = 443

    query: dict[str, str] = {"list-type": "2", "max-keys": str(limit)}
    if prefix:
        query["prefix"] = prefix
    if continuation_token:
        query["continuation-token"] = continuation_token

    canon_uri = _encode_path(f"/{cfg.bucket}")
    canon_qs = _canonical_query(query)
    scope = f"{date_stamp}/{cfg.region}/s3/aws4_request"
    canon_hdrs = (
        f"host:{host_hdr}\n"
        f"x-amz-content-sha256:{EMPTY_SHA256}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_hdrs = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join(
        ["GET", canon_uri, canon_qs, canon_hdrs, signed_hdrs, EMPTY_SHA256]
    )
    str_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
        ]
    )
    sig = hmac.new(
        _signing_key(cfg.secret_access_key, date_stamp, cfg.region),
        str_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    scrubber.register_secret(sig)
    auth = (
        f"AWS4-HMAC-SHA256 Credential={cfg.access_key_id}/{scope}, "
        f"SignedHeaders={signed_hdrs}, Signature={sig}"
    )
    target = f"{canon_uri}?{canon_qs}"

    conn = open_host_connection(scheme, conn_host, conn_port, 30)
    try:
        conn.request(
            "GET",
            target,
            headers={
                "Authorization": auth,
                "Host": host_hdr,
                "x-amz-content-sha256": EMPTY_SHA256,
                "x-amz-date": amz_date,
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
    except (
        socket.timeout,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise scrub_transport_error(exc, scrubber, "S3 list ") from exc
    finally:
        conn.close()

    if resp.status >= 400:
        raise _parse_xml_error(raw, resp.status)

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise BrokerError(
            "upstream_error", f"bad S3 XML response: {exc}"
        ) from exc

    objects: list[dict[str, Any]] = []
    next_tok: str | None = None
    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "Contents":
            item: dict[str, Any] = {}
            for sub in child:
                stag = _strip_ns(sub.tag)
                if stag == "Key":
                    item["key"] = sub.text or ""
                elif stag == "Size":
                    try:
                        item["size"] = int(sub.text or "0")
                    except ValueError as exc:
                        raise BrokerError(
                            "upstream_error",
                            f"bad S3 XML Size value: {sub.text!r}",
                        ) from exc
                elif stag == "ETag":
                    item["etag"] = (sub.text or "").strip('"')
                elif stag == "LastModified":
                    item["last_modified"] = sub.text or ""
            if "key" in item:
                objects.append(item)
        elif tag == "NextContinuationToken" and child.text:
            next_tok = child.text.strip()
    return {
        "objects": objects,
        "next_continuation_token": next_tok,
    }
