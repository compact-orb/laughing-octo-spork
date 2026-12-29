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
_REGEX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_RE, "[REDACTED]"),
    (re.compile(r"ya29\.[A-Za-z0-9._-]+"), "[REDACTED]"),
    (
        re.compile(r"gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+"),
        "[REDACTED]",
    ),
    (re.compile(r"(?i)(Bearer\s+)[^\s\"']+"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)(Authorization:\s*AWS4-HMAC-SHA256\s+)[^\r\n]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(X-Colab-Runtime-Proxy-Token[:=]\s*)[^\s\"',}]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(X-Amz-Signature|X-Amz-Credential|"
            r"X-Amz-Security-Token|AWSAccessKeyId)=[^&\s\"']+"
        ),
        r"\1=[REDACTED]",
    ),
)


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

    def _evict_locked(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for key in expired:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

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

    def scrub_text(self, text: str) -> str:
        out = text
        now = self._clock()
        with self._lock:
            self._evict_locked(now)
            # Replace longest secrets first so shorter substrings cannot leave
            # partial fragments of a longer secret unredacted.
            exact = sorted(self._entries.keys(), key=len, reverse=True)
        for secret in exact:
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        for pattern, repl in _REGEX_RULES:
            out = pattern.sub(repl, out)
        return out

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            return {k: self.scrub_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [self.scrub_obj(v) for v in obj]
        return obj
