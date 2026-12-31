"""Static-credential, dual TTL-ring, and regex secret scrubber."""

from __future__ import annotations

import collections
from collections.abc import Iterator
import re
import threading
import time
import urllib.parse
from typing import Any, Callable

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_FAST_REGEX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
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
        re.compile(r'(?i)(AWS4-HMAC-SHA256\s+)[^\r\n"\']+'),
        r"\1[REDACTED]",
    ),
    (
        "x-colab-runtime-proxy-token",
        re.compile(
            r'(?i)(X-Colab-Runtime-Proxy-Token["\']?\s*[:=]\s*["\']?)'
            r'[^\s"\',}]+'
        ),
        r"\1[REDACTED]",
    ),
    (
        "x-amz-",
        re.compile(
            r"(?i)(X-Amz-Signature|X-Amz-Credential|"
            r"X-Amz-Security-Token)=[^&\s\"']+"
        ),
        r"\1=[REDACTED]",
    ),
    (
        "awsaccesskeyid=",
        re.compile(r"(?i)(AWSAccessKeyId)=[^&\s\"']+"),
        r"\1=[REDACTED]",
    ),
)
_CI_CUE_CHUNK_CHARS = 32768
_CI_CUE_OVERLAP_CHARS = max(len(cue) for cue, _, _ in _CI_REGEX_RULES) - 1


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


def _scrub_pem(text: str) -> str:
    """Redact PEM private key blocks in a single linear pass.

    Scanning with paired begin/end searches avoids quadratic regex
    backtracking on inputs containing unclosed PEM headers.
    """
    if "-----BEGIN " not in text or "-----END " not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            break
        end = _PEM_END_RE.search(text, begin.end())
        if end is None:
            break
        parts.append(text[pos:begin.start()])
        parts.append("[REDACTED]")
        pos = end.end()
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _copy_dict_prefix(src: dict[Any, Any], count: int) -> dict[Any, Any]:
    """Copy the first count items of src in insertion order."""
    out: dict[Any, Any] = {}
    for p_idx, (pk, pv) in enumerate(src.items()):
        if p_idx == count:
            break
        out[pk] = pv
    return out


class _DictFrame:
    __slots__ = (
        "src",
        "items",
        "idx",
        "out",
        "pending_k",
        "pending_sk",
        "pending_v",
    )

    def __init__(self, src: dict[Any, Any]) -> None:
        self.src = src
        self.items: Iterator[tuple[Any, Any]] = iter(src.items())
        self.idx = 0
        self.out: dict[Any, Any] | None = None
        self.pending_k: Any = None
        self.pending_sk: Any = None
        self.pending_v: Any = None

    def apply(self, k: Any, sk: Any, v: Any, sv: Any) -> None:
        if self.out is not None:
            self.out[sk] = sv
        elif sk is not k or sv is not v:
            # Stop the copy-on-write prefix loop by index rather than key
            # identity/equality, since scrubbing can rewrite k or collide
            # with an earlier key.
            self.out = _copy_dict_prefix(self.src, self.idx)
            self.out[sk] = sv
        self.idx += 1

    def finish(self) -> dict[Any, Any]:
        return self.out if self.out is not None else self.src


class _ListFrame:
    __slots__ = ("src", "idx", "out")

    def __init__(self, src: list[Any]) -> None:
        self.src = src
        self.idx = 0
        self.out: list[Any] | None = None

    def apply(self, v: Any, sv: Any) -> None:
        if self.out is not None:
            self.out.append(sv)
        elif sv is not v:
            self.out = self.src[:self.idx]
            self.out.append(sv)
        self.idx += 1

    def finish(self) -> list[Any]:
        return self.out if self.out is not None else self.src


class _TupleFrame:
    __slots__ = ("src", "idx", "out")

    def __init__(self, src: tuple[Any, ...]) -> None:
        self.src = src
        self.idx = 0
        self.out: list[Any] = []

    def apply(self, _v: Any, sv: Any) -> None:
        self.out.append(sv)
        self.idx += 1

    def finish(self) -> list[Any]:
        return self.out


_ScrubFrame = _DictFrame | _ListFrame | _TupleFrame


def _make_scrub_frame(obj: Any) -> _ScrubFrame | None:
    if isinstance(obj, dict):
        return _DictFrame(obj)
    if isinstance(obj, list):
        return _ListFrame(obj)
    if isinstance(obj, tuple):
        return _TupleFrame(obj)
    return None


class SecretScrubber:
    """Thread-safe exact-value scrubber with regex backstops.

    Tracks non-expiring static host credentials (_static_entries via
    register_static_secret()), dual bounded TTL rings for runtime and
    ephemeral secrets, and linear PEM/regex backstops.
    """

    def __init__(
        self,
        max_entries: int = 64,
        ttl_s: float = 5400.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # _evict_locked enforces _max_entries (64) separately per ring
        # (_entries and _ephemeral_entries), with each ring's cap shared by
        # raw and URL-encoded forms; 90m TTL covers 1-hour tokens plus retry
        # and audit-write tail.
        self._max_entries = max_entries
        self._ttl_s = ttl_s
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: collections.OrderedDict[str, float] = (
            collections.OrderedDict()
        )
        # Separate bounded ring for ephemeral signatures (e.g., S3 presign)
        # so high-volume signing cannot evict long-lived runtime/OAuth tokens.
        self._ephemeral_entries: collections.OrderedDict[str, float] = (
            collections.OrderedDict()
        )
        # Non-expiring, non-evictable set for static host-owned credentials
        # (ADC refresh token/client secret, S3 secret key, provider PEMs).
        self._static_entries: set[str] = set()
        self._cached_secrets: tuple[str, ...] = ()
        self._min_secret_len: int = 0
        self._next_expiry: float = float("inf")

    @staticmethod
    def _evict_ring(
        ring: collections.OrderedDict[str, float],
        now: float,
        max_entries: int,
    ) -> None:
        expired = [k for k, exp in ring.items() if exp <= now]
        for key in expired:
            del ring[key]
        while len(ring) > max_entries:
            ring.popitem(last=False)

    def _evict_locked(self, now: float) -> None:
        self._evict_ring(self._entries, now, self._max_entries)
        self._evict_ring(self._ephemeral_entries, now, self._max_entries)

    def _rebuild_cache_locked(self) -> None:
        if (
            not self._entries
            and not self._ephemeral_entries
            and not self._static_entries
        ):
            self._cached_secrets = ()
            self._min_secret_len = 0
            self._next_expiry = float("inf")
            return
        # Replace longest secrets first so shorter substrings cannot leave
        # partial fragments of a longer secret unredacted.
        all_keys = (
            set(self._entries)
            | set(self._ephemeral_entries)
            | self._static_entries
        )
        ordered = tuple(sorted(all_keys, key=len, reverse=True))
        self._cached_secrets = ordered
        self._min_secret_len = len(ordered[-1])
        next_exp = float("inf")
        if self._entries:
            next_exp = min(next_exp, min(self._entries.values()))
        if self._ephemeral_entries:
            next_exp = min(next_exp, min(self._ephemeral_entries.values()))
        self._next_expiry = next_exp

    def _snapshot_secrets(self) -> tuple[tuple[str, ...], int]:
        now = self._clock()
        with self._lock:
            if now >= self._next_expiry:
                self._evict_locked(now)
                self._rebuild_cache_locked()
            return self._cached_secrets, self._min_secret_len

    def _register_in_ring(
        self, ring: collections.OrderedDict[str, float], value: str
    ) -> None:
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
                ring.pop(form, None)
                ring[form] = exp
            self._evict_locked(now)
            self._rebuild_cache_locked()

    def register_secret(self, value: str) -> None:
        self._register_in_ring(self._entries, value)

    def register_ephemeral_secret(self, value: str) -> None:
        self._register_in_ring(self._ephemeral_entries, value)

    def register_static_secret(self, value: str) -> None:
        """Register a non-expiring host credential (raw and URL-encoded)."""
        if not value or len(value) < 6:
            return
        forms = [value]
        encoded = urllib.parse.quote(value, safe="")
        if encoded != value:
            forms.append(encoded)
        with self._lock:
            changed = False
            for form in forms:
                if form not in self._static_entries:
                    self._static_entries.add(form)
                    changed = True
            if changed:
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
        out = _scrub_pem(out)
        for pattern, repl in _FAST_REGEX_RULES:
            out = pattern.sub(repl, out)
        for pattern, repl in _matching_ci_rules(out):
            out = pattern.sub(repl, out)
        # Preserve original identity when unchanged; callers (e.g. sse.py)
        # rely on `is not` checks for copy-on-write fast paths.
        return text if out == text else out

    def scrub_text(self, text: str) -> str:
        secrets, min_len = self._snapshot_secrets()
        return self._scrub_text_with_snapshot(text, secrets, min_len)

    def _step_scrub_frame(
        self, frame: _ScrubFrame, secrets: tuple[str, ...], min_len: int
    ) -> _ScrubFrame | None:
        if isinstance(frame, _DictFrame):
            for k, v in frame.items:
                # Scrub string keys too so secrets echoed as dict keys never
                # leak.
                sk = (
                    self._scrub_text_with_snapshot(k, secrets, min_len)
                    if isinstance(k, str)
                    else k
                )
                if isinstance(v, str):
                    sv = self._scrub_text_with_snapshot(v, secrets, min_len)
                    frame.apply(k, sk, v, sv)
                else:
                    child = _make_scrub_frame(v)
                    if child is not None:
                        frame.pending_k = k
                        frame.pending_sk = sk
                        frame.pending_v = v
                        return child
                    frame.apply(k, sk, v, v)
            return None

        src = frame.src
        while frame.idx < len(src):
            v = src[frame.idx]
            if isinstance(v, str):
                sv = self._scrub_text_with_snapshot(v, secrets, min_len)
                frame.apply(v, sv)
            else:
                child = _make_scrub_frame(v)
                if child is not None:
                    return child
                frame.apply(v, v)
        return None

    # Preserve container identity when unchanged so copy-on-write callers
    # (e.g. sse.py) can skip re-encoding clean payloads.
    def _scrub_obj_with_snapshot(
        self, obj: Any, secrets: tuple[str, ...], min_len: int
    ) -> Any:
        if isinstance(obj, str):
            return self._scrub_text_with_snapshot(obj, secrets, min_len)
        root = _make_scrub_frame(obj)
        if root is None:
            return obj
        stack: list[_ScrubFrame] = [root]
        while True:
            frame = stack[-1]
            child = self._step_scrub_frame(frame, secrets, min_len)
            if child is not None:
                stack.append(child)
                continue
            result: Any = frame.finish()
            stack.pop()
            if not stack:
                return result
            parent = stack[-1]
            if isinstance(parent, _DictFrame):
                parent.apply(
                    parent.pending_k,
                    parent.pending_sk,
                    parent.pending_v,
                    result,
                )
            else:
                parent.apply(parent.src[parent.idx], result)

    def scrub_obj(self, obj: Any) -> Any:
        secrets, min_len = self._snapshot_secrets()
        return self._scrub_obj_with_snapshot(obj, secrets, min_len)
