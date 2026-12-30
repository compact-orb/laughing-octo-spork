"""Path-style AWS4-HMAC-SHA256 signer and ListObjectsV2 for S3 storage."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from ..config import BrokerError, S3Config
from ..scrub import SecretScrubber
from ._common import classify_http_status, http_request, scrub_error_body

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


def validate_key(key: str) -> None:
    """Reject empty, leading '/', '..' segments, NUL, and control chars."""
    # Path-style URIs embed key under /<bucket>/<key>; reject traversal and
    # control characters so callers cannot escape the bucket prefix.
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


def _parse_endpoint(
    cfg: S3Config, endpoint_override: str | None = None
) -> tuple[str, str, str]:
    base_url = (endpoint_override or cfg.endpoint_url).rstrip("/")
    parsed = urllib.parse.urlparse(base_url)
    return parsed.scheme, parsed.netloc, parsed.path.rstrip("/")


_XML_ERROR_HINTS = {
    "NoSuchBucket": "check s3.json endpoint_url, bucket, and region",
    "AccessDenied": "check s3.json access_key_id and permissions",
    "SignatureDoesNotMatch": (
        "check s3.json secret_access_key and host clock"
    ),
    "SlowDown": "retry with backoff",
}


def _sign_v4(
    cfg: S3Config,
    *,
    method: str,
    canon_uri: str,
    canon_qs: str,
    canon_hdrs: str,
    signed_hdrs: str,
    payload_hash: str,
    amz_date: str,
    date_stamp: str,
    scope: str,
) -> str:
    canon_req = "\n".join(
        [method, canon_uri, canon_qs, canon_hdrs, signed_hdrs, payload_hash]
    )
    str_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
        ]
    )
    return hmac.new(
        _signing_key(cfg.secret_access_key, date_stamp, cfg.region),
        str_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


# Override http_transport defaults so non-XML S3 401/403/404 responses map
# to upstream_error instead of Colab-specific auth/runtime error classes.
_S3_FALLBACK_OVERRIDES: dict[int, str] = {
    401: "upstream_error",
    403: "upstream_error",
    404: "upstream_error",
}


def _parse_xml_error(
    raw: bytes, status: int, scrubber: SecretScrubber
) -> BrokerError:
    code = ""
    message = ""
    try:
        root = ET.fromstring(raw)
        for elem in root.iter():
            tag = _strip_ns(elem.tag)
            if tag == "Code" and not code and elem.text:
                code = elem.text.strip()
            elif tag == "Message" and not message and elem.text:
                message = elem.text.strip()
    except ET.ParseError:
        pass
    message = scrub_error_body(message, scrubber)
    err_class = _XML_ERROR_MAP.get(code)
    if err_class is None:
        err_class = classify_http_status(
            status, overrides=_S3_FALLBACK_OVERRIDES
        )
    hint = _XML_ERROR_HINTS.get(code)
    if code:
        detail = (
            f"S3 HTTP {status} {code}: {message}"
            if message
            else f"S3 HTTP {status} {code}"
        )
        if hint:
            detail = f"{detail} ({hint})"
    else:
        detail = f"S3 HTTP {status}"
    return BrokerError(err_class, scrubber.scrub_text(detail), status)


def presign(
    cfg: S3Config,
    scrubber: SecretScrubber,
    key: str,
    method: str,
    expires_seconds: int = 900,
    endpoint_override: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Sign a path-style AWS4-HMAC-SHA256 presigned GET, PUT, or DELETE URL."""
    scrubber.register_static_secret(cfg.secret_access_key)
    validate_key(key)
    if method not in ("GET", "PUT", "DELETE"):
        raise BrokerError(
            "policy_rejected", "method must be GET, PUT, or DELETE"
        )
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
    scheme, host_hdr, base_path = _parse_endpoint(cfg, endpoint_override)
    # Path-style URIs (<base_path>/<bucket>/<key>) work across S3 stores.
    canon_uri = _encode_path(f"{base_path}/{cfg.bucket}/{key}")
    scope = f"{date_stamp}/{cfg.region}/s3/aws4_request"
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{cfg.access_key_id}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires_seconds),
        "X-Amz-SignedHeaders": "host",
    }
    canon_qs = _canonical_query(params)
    # UNSIGNED-PAYLOAD lets callers upload arbitrary bodies without re-signing.
    sig = _sign_v4(
        cfg,
        method=method,
        canon_uri=canon_uri,
        canon_qs=canon_qs,
        canon_hdrs=f"host:{host_hdr}\n",
        signed_hdrs="host",
        payload_hash="UNSIGNED-PAYLOAD",
        amz_date=amz_date,
        date_stamp=date_stamp,
        scope=scope,
    )
    # Isolate presigned query signatures in the ephemeral ring so high-volume
    # S3 calls cannot evict long-lived runtime or OAuth tokens.
    scrubber.register_ephemeral_secret(sig)
    url = f"{scheme}://{host_hdr}{canon_uri}?{canon_qs}&X-Amz-Signature={sig}"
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


def _parse_contents_item(elem: ET.Element) -> dict[str, Any]:
    item: dict[str, Any] = {}
    for sub in elem:
        stag = _strip_ns(sub.tag)
        if stag == "Key":
            item["key"] = sub.text or ""
        elif stag == "Size":
            try:
                item["size"] = int(sub.text or "0")
            except ValueError as exc:
                raise BrokerError(
                    "upstream_error", "S3 response has invalid Size"
                ) from exc
        elif stag == "ETag":
            item["etag"] = (sub.text or "").strip('"')
        elif stag == "LastModified":
            item["last_modified"] = sub.text or ""
    return item


def _parse_list_xml(raw: bytes) -> dict[str, Any]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise BrokerError("upstream_error", f"bad S3 XML response: {exc}")

    objects: list[dict[str, Any]] = []
    next_tok: str | None = None
    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "Contents":
            item = _parse_contents_item(child)
            if "key" in item:
                objects.append(item)
        elif tag == "NextContinuationToken" and child.text:
            next_tok = child.text.strip()
    return {
        "objects": objects,
        "next_continuation_token": next_tok,
    }


def list_objects(
    cfg: S3Config,
    scrubber: SecretScrubber,
    prefix: str = "",
    limit: int = 50,
    continuation_token: str | None = None,
    endpoint_override: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Run ListObjectsV2 host-side against an S3-compatible endpoint."""
    scrubber.register_static_secret(cfg.secret_access_key)
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise BrokerError("policy_rejected", "limit must be an integer")
    if not (1 <= limit <= MAX_LIST_LIMIT):
        raise BrokerError(
            "policy_rejected", f"limit must be 1..{MAX_LIST_LIMIT}"
        )

    now_dt = now or dt.datetime.now(dt.timezone.utc)
    amz_date = now_dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now_dt.strftime("%Y%m%d")
    scheme, host_hdr, base_path = _parse_endpoint(cfg, endpoint_override)

    query: dict[str, str] = {"list-type": "2", "max-keys": str(limit)}
    if prefix:
        query["prefix"] = prefix
    if continuation_token:
        query["continuation-token"] = continuation_token

    canon_uri = _encode_path(f"{base_path}/{cfg.bucket}")
    canon_qs = _canonical_query(query)
    scope = f"{date_stamp}/{cfg.region}/s3/aws4_request"
    canon_hdrs = (
        f"host:{host_hdr}\n"
        f"x-amz-content-sha256:{EMPTY_SHA256}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_hdrs = "host;x-amz-content-sha256;x-amz-date"
    sig = _sign_v4(
        cfg,
        method="GET",
        canon_uri=canon_uri,
        canon_qs=canon_qs,
        canon_hdrs=canon_hdrs,
        signed_hdrs=signed_hdrs,
        payload_hash=EMPTY_SHA256,
        amz_date=amz_date,
        date_stamp=date_stamp,
        scope=scope,
    )
    scrubber.register_ephemeral_secret(sig)
    auth = (
        f"AWS4-HMAC-SHA256 Credential={cfg.access_key_id}/{scope}, "
        f"SignedHeaders={signed_hdrs}, Signature={sig}"
    )
    target_url = f"{scheme}://{host_hdr}{canon_uri}?{canon_qs}"
    status, raw = http_request(
        "GET",
        target_url,
        headers={
            "Authorization": auth,
            "Host": host_hdr,
            "x-amz-content-sha256": EMPTY_SHA256,
            "x-amz-date": amz_date,
        },
        scrubber=scrubber,
        error_prefix="S3 list",
    )
    if status >= 400:
        raise _parse_xml_error(raw, status, scrubber)
    return _parse_list_xml(raw)
