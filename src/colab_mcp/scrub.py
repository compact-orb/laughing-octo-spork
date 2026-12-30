"""Exact-value TTL ring and regex secret scrubber."""

from __future__ import annotations

import collections
import re
import threading
import time
import urllib.parse
from typing import Any, Callable

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"[\s\S]*?"
    r"-----END [A-Z ]*PRIVATE KEY-----"
)
_FAST_REGEX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_RE, "[REDACTED]"),
    (re.compile(r"ya29\.[A-Za-z0-9._-]+"), "[REDACTED]"),
    (
        re.compile(r"gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+"),
        "[REDACTED]",
    ),
)
_CI_REGEX_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "bearer",
        re.compile(r"(?i)(Bearer\s+)[^\s\"']+"),
        r"\1[REDACTED]",
    ),
    (
        "aws4-hmac-sha256",
        re.compile(r"(?i)(Authorization:\s*AWS4-HMAC-SHA256\s+)[^\r\n]+"),
        r"\1[REDACTED]",
    ),
    (
        "x-colab-runtime-proxy-token",
        re.compile(r"(?i)(X-Colab-Runtime-Proxy-Token[:=]\s*)[^\s\"',}]+"),
        r"\1[REDACTED]",
    ),
)
_CI_CUE_CHUNK_CHARS = 32768
_CI_CUE_OVERLAP_CHARS = max(len(cue) for cue, _, _ in _CI_REGEX_RULES) - 1
_AWS_QUERY_RE = re.compile(
    r"(X-Amz-Signature|X-Amz-Credential|"
    r"X-Amz-Security-Token|AWSAccessKeyId)=[^&\s\"']+"
)
_AWS_QUERY_REPL = r"\1=[REDACTED]"


def _matching_ci_rules(
    text: str,
) -> list[tuple[re.Pattern[str], str]]:
    """Return _CI_REGEX_RULES whose cues appear in text, in rule order."""
    if len(text) <= _CI_CUE_CHUNK_CHARS:
        folded = text.lower() if text.isascii() else text.casefold()
        return [
            (pattern, repl)
            for cue, pattern, repl in _CI_REGEX_RULES
            if cue in folded
        ]
    matched = [False] * len(_CI_REGEX_RULES)
    remaining = len(_CI_REGEX_RULES)
    window = _CI_CUE_CHUNK_CHARS + _CI_CUE_OVERLAP_CHARS
    for pos in range(0, len(text), _CI_CUE_CHUNK_CHARS):
        chunk = text[pos:pos + window]
        folded = chunk.lower() if chunk.isascii() else chunk.casefold()
        for idx, (cue, _, _) in enumerate(_CI_REGEX_RULES):
            if not matched[idx] and cue in folded:
                matched[idx] = True
                remaining -= 1
        if remaining == 0:
            break
    return [
        (pattern, repl)
        for idx, (_, pattern, repl) in enumerate(_CI_REGEX_RULES)
        if matched[idx]
    ]


class SecretScrubber:
    """Thread-safe exact-value TTL scrubber with regex backstops."""

    def __init__(
        self,
        max_entries: int = 64,
        ttl_s: float = 5400.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # 64-entry cap is shared by raw and URL-encoded forms; 90m TTL covers
        # 1-hour tokens plus retry and audit-write tail.
        self._max_entries = max_entries
        self._ttl_s = ttl_s
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: collections.OrderedDict[str, float] = (
            collections.OrderedDict()
        )
        self._cached_secrets: tuple[str, ...] = ()
        self._min_secret_len: int = 0
        self._next_expiry: float = float("inf")

    def _evict_locked(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for key in expired:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def _rebuild_cache_locked(self) -> None:
        if not self._entries:
            self._cached_secrets = ()
            self._min_secret_len = 0
            self._next_expiry = float("inf")
            return
        # Replace longest secrets first so shorter substrings cannot leave
        # partial fragments of a longer secret unredacted.
        ordered = tuple(sorted(self._entries.keys(), key=len, reverse=True))
        self._cached_secrets = ordered
        self._min_secret_len = len(ordered[-1])
        self._next_expiry = min(self._entries.values())

    def _snapshot_secrets(self) -> tuple[tuple[str, ...], int]:
        now = self._clock()
        with self._lock:
            if now >= self._next_expiry:
                self._evict_locked(now)
                self._rebuild_cache_locked()
            return self._cached_secrets, self._min_secret_len

    def register_secret(self, value: str) -> None:
        # 6-char floor prevents redacting short common substrings in logs.
        if not value or len(value) < 6:
            return
        forms = [value]
        encoded = urllib.parse.quote(value, safe="")
        if encoded != value:
            forms.append(encoded)
        now = self._clock()
        exp = now + self._ttl_s
        with self._lock:
            for form in forms:
                self._entries.pop(form, None)
                self._entries[form] = exp
            self._evict_locked(now)
            self._rebuild_cache_locked()

    @staticmethod
    def _scrub_text_with_snapshot(
        text: str, secrets: tuple[str, ...], min_len: int
    ) -> str:
        out = text
        if secrets and len(out) >= min_len:
            for secret in secrets:
                if secret in out:
                    out = out.replace(secret, "[REDACTED]")
        for pattern, repl in _FAST_REGEX_RULES:
            out = pattern.sub(repl, out)
        for pattern, repl in _matching_ci_rules(out):
            out = pattern.sub(repl, out)
        if "X-Amz-" in out or "AWSAccessKeyId=" in out:
            out = _AWS_QUERY_RE.sub(_AWS_QUERY_REPL, out)
        # Preserve original identity when unchanged; callers (e.g. sse.py)
        # rely on `is not` checks for copy-on-write fast paths.
        return text if out == text else out

    def scrub_text(self, text: str) -> str:
        secrets, min_len = self._snapshot_secrets()
        return self._scrub_text_with_snapshot(text, secrets, min_len)

    # Preserve container identity when unchanged so copy-on-write callers
    # (e.g. sse.py) can skip re-encoding clean payloads.
    def _scrub_obj_with_snapshot(
        self, obj: Any, secrets: tuple[str, ...], min_len: int
    ) -> Any:
        if isinstance(obj, str):
            return self._scrub_text_with_snapshot(obj, secrets, min_len)
        if isinstance(obj, dict):
            out_dict: dict[Any, Any] | None = None
            for k, v in obj.items():
                sv = self._scrub_obj_with_snapshot(v, secrets, min_len)
                if out_dict is not None:
                    out_dict[k] = sv
                elif sv is not v:
                    out_dict = {}
                    for pk, pv in obj.items():
                        if pk is k:
                            break
                        out_dict[pk] = pv
                    out_dict[k] = sv
            return out_dict if out_dict is not None else obj
        if isinstance(obj, list):
            out_list: list[Any] | None = None
            for idx, v in enumerate(obj):
                sv = self._scrub_obj_with_snapshot(v, secrets, min_len)
                if out_list is not None:
                    out_list.append(sv)
                elif sv is not v:
                    out_list = obj[:idx]
                    out_list.append(sv)
            return out_list if out_list is not None else obj
        if isinstance(obj, tuple):
            return [
                self._scrub_obj_with_snapshot(v, secrets, min_len)
                for v in obj
            ]
        return obj

    def scrub_obj(self, obj: Any) -> Any:
        secrets, min_len = self._snapshot_secrets()
        return self._scrub_obj_with_snapshot(obj, secrets, min_len)
