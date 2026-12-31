"""Pure, socket-free SSE frame parsing and execute_code output truncation."""

from __future__ import annotations

import codecs
import json
from typing import Any, Callable

from .scrub import SecretScrubber

OUTPUT_CAP_BYTES = 65536
MAX_SSE_FRAME_BYTES = 4 * 1024 * 1024
_EXECUTE_TEXT_FIELDS = ("stdout", "stderr", "result")
_ASCII_WS_BYTES = frozenset(b" \t\r\n\v\f")


def truncate_text(text: str, cap: int = OUTPUT_CAP_BYTES) -> tuple[str, bool]:
    """Truncate UTF-8 text to head + marker + tail within cap bytes."""
    raw = text.encode("utf-8")
    if cap <= 0:
        return "", len(raw) > 0
    if len(raw) <= cap:
        return text, False
    omitted = len(raw) - cap
    marker = f"\n...[truncated {omitted} bytes]...\n"
    marker_b = marker.encode("utf-8")
    if len(marker_b) >= cap:
        return marker[:cap], True
    remain = cap - len(marker_b)
    head_len = remain // 2
    tail_len = remain - head_len
    # Slicing raw UTF-8 bytes mid-codepoint with errors="replace" can expand
    # 1-2 truncated bytes into 3-byte U+FFFD replacement chars and exceed cap,
    # so shrink tail/head and recompute the omitted-byte marker until it fits.
    while True:
        head = raw[:head_len].decode("utf-8", errors="replace")
        tail = (
            raw[-tail_len:].decode("utf-8", errors="replace")
            if tail_len
            else ""
        )
        actual_omitted = max(0, len(raw) - head_len - tail_len)
        marker = f"\n...[truncated {actual_omitted} bytes]...\n"
        result = head + marker + tail
        if len(result.encode("utf-8")) <= cap:
            return result, True
        if tail_len > 0:
            tail_len = max(0, tail_len - 16)
        elif head_len > 0:
            step = 16 if head_len > 16 else 1
            head_len = max(0, head_len - step)
        else:
            return marker[:cap], True


def _truncate_fields(
    obj: dict[str, Any], cap: int
) -> tuple[dict[str, Any], bool]:
    """Truncate stdout/stderr/result string fields in a dict."""
    changed = False
    out = dict(obj)
    for field in _EXECUTE_TEXT_FIELDS:
        val = obj.get(field)
        if isinstance(val, str):
            trunc, did = truncate_text(val, cap)
            if did:
                out[field] = trunc
                changed = True
    return out, changed


def _truncate_content_item(
    item: Any, cap: int
) -> tuple[Any, bool]:
    if not (isinstance(item, dict) and item.get("type") == "text"):
        return item, False
    txt = item.get("text")
    if not isinstance(txt, str):
        return item, False
    new_item = dict(item)
    try:
        parsed = json.loads(txt)
    except (json.JSONDecodeError, ValueError, RecursionError):
        trunc, did = truncate_text(txt, cap)
        if did:
            new_item["text"] = trunc
        return new_item, did
    if isinstance(parsed, dict):
        new_parsed, did = _truncate_fields(parsed, cap)
        if did:
            serialized = json.dumps(new_parsed, ensure_ascii=False)
            extra = {
                k: v
                for k, v in new_parsed.items()
                if k not in _EXECUTE_TEXT_FIELDS
            }
            extra_bytes = (
                len(json.dumps(extra, ensure_ascii=False).encode("utf-8"))
                if extra
                else 0
            )
            if extra_bytes > cap:
                trunc, _ = truncate_text(serialized, cap)
                new_item["text"] = trunc
            else:
                new_item["text"] = serialized
            return new_item, True
    trunc, did_raw = truncate_text(txt, cap)
    if did_raw:
        new_item["text"] = trunc
        return new_item, True
    return new_item, False


def truncate_execute_code_message(
    msg: dict[str, Any], cap: int = OUTPUT_CAP_BYTES
) -> tuple[dict[str, Any], bool]:
    """Truncate execute_code stdout/stderr/result in structured & text views."""
    res = msg.get("result")
    if not isinstance(res, dict):
        return msg, False
    changed = False
    out_res = dict(res)

    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        new_sc, did = _truncate_fields(sc, cap)
        if did:
            out_res["structuredContent"] = new_sc
            changed = True

    content = res.get("content")
    if isinstance(content, list):
        new_content: list[Any] = []
        for item in content:
            new_item, did = _truncate_content_item(item, cap)
            if did:
                changed = True
            new_content.append(new_item)
        out_res["content"] = new_content

    if changed:
        out = dict(msg)
        out["result"] = out_res
        return out, True
    return msg, False


def _skip_leading_ws_bytes(frame: bytes, start: int, end: int) -> int:
    """Return offset past leading whitespace in frame[start:end]."""
    # Inspect UTF-8 lead bytes directly so ASCII/Unicode whitespace is skipped
    # without decoding the entire SSE line.
    while start < end:
        byte = frame[start]
        if byte < 0x80:
            if byte not in _ASCII_WS_BYTES:
                break
            start += 1
            continue
        if byte < 0xC2:
            break
        if byte < 0xE0:
            seq_len = 2
        elif byte < 0xF0:
            seq_len = 3
        elif byte < 0xF5:
            seq_len = 4
        else:
            break
        if start + seq_len > end:
            break
        ch = frame[start:start + seq_len].decode("utf-8", errors="replace")
        if len(ch) == 1 and ch.isspace():
            start += seq_len
            continue
        break
    return start


def _parse_sse_frame_bytes(
    frame: bytes,
) -> tuple[list[tuple[int, int]], bool, Any]:
    """Split SSE frame bytes into non-data spans and parsed JSON payload."""
    other_spans: list[tuple[int, int]] = []
    data_spans: list[tuple[int, int]] = []
    pos = 0
    frame_len = len(frame)
    while True:
        nl = frame.find(b"\n", pos)
        end = frame_len if nl == -1 else nl
        if frame.startswith(b"data:", pos, end):
            data_start = _skip_leading_ws_bytes(frame, pos + 5, end)
            data_spans.append((data_start, end))
        else:
            other_spans.append((pos, end))
        if nl == -1:
            break
        pos = nl + 1

    if not data_spans:
        return other_spans, False, None

    # Decode single-line data spans directly from a memoryview slice to avoid
    # an extra byte copy before JSON parsing.
    with memoryview(frame) as mv:
        if len(data_spans) == 1:
            start, end = data_spans[0]
            payload_str = codecs.utf_8_decode(mv[start:end], "replace")[0]
        else:
            payload_str = b"\n".join(mv[s:e] for s, e in data_spans).decode(
                "utf-8", errors="replace"
            )

    payload_str = payload_str.strip()
    if not payload_str:
        return other_spans, True, None
    try:
        parsed = json.loads(payload_str)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return other_spans, True, None
    # Return list and str alongside dict so _scrub_sse_payload decodes and
    # scrubs \uXXXX-escaped secrets in non-object JSON SSE data frames.
    if isinstance(parsed, (dict, list, str)):
        return other_spans, True, parsed
    return other_spans, True, None


def parse_sse_events(raw: bytes) -> list[dict[str, Any]]:
    """Parse all JSON-object SSE events from a complete buffered response."""
    buf = SseFrameBuffer()
    frames = buf.feed(raw)
    tail = buf.flush()
    if tail is not None:
        frames.append(tail)
    events: list[dict[str, Any]] = []
    for frame in frames:
        _, _, parsed = _parse_sse_frame_bytes(frame)
        if isinstance(parsed, dict):
            events.append(parsed)
    return events


def _decode_spans(
    frame: bytes, spans: list[tuple[int, int]]
) -> list[str]:
    """Decode non-data byte spans from an SSE frame."""
    return [frame[s:e].decode("utf-8", errors="replace") for s, e in spans]


def _scrub_sse_payload(
    frame: bytes,
    other_spans: list[tuple[int, int]],
    parsed: Any,
    scrubber: SecretScrubber,
    redact_payload: Callable[[Any], bool] | None,
) -> tuple[list[str] | None, Any, bool]:
    rebuilt_needed = False
    other_lines: list[str] | None = None
    # Run redact_payload before scrubbing other_spans so newly discovered
    # runtime tokens are registered before SSE comments/headers are scrubbed.
    if redact_payload is not None and redact_payload(parsed):
        rebuilt_needed = True
    if other_spans:
        other_lines = _decode_spans(frame, other_spans)
        scrubbed_other = [scrubber.scrub_text(ln) for ln in other_lines]
        if any(s is not orig for s, orig in zip(scrubbed_other, other_lines)):
            other_lines = scrubbed_other
            rebuilt_needed = True
    scrubbed_parsed = scrubber.scrub_obj(parsed)
    if scrubbed_parsed is not parsed:
        parsed = scrubbed_parsed
        rebuilt_needed = True
    return other_lines, parsed, rebuilt_needed


def process_sse_frame(
    frame: bytes,
    is_execute_code: bool,
    scrubber: SecretScrubber | None = None,
    redact_payload: Callable[[Any], bool] | None = None,
) -> tuple[bytes, dict[str, Any] | None, bool]:
    """Decode one SSE frame, scrub secrets, and truncate execute_code output."""
    other_spans, has_data, parsed = _parse_sse_frame_bytes(frame)
    # Identity (`is not`) checks below rely on scrub.py returning unchanged
    # inputs by reference so clean SSE frames skip re-encoding.
    if not has_data or parsed is None:
        if scrubber is not None:
            text = frame.decode("utf-8", errors="replace")
            scrubbed = scrubber.scrub_text(text)
            if scrubbed is not text:
                return scrubbed.encode("utf-8"), None, False
        return frame, None, False

    rebuilt_needed = False
    other_lines: list[str] | None = None
    if scrubber is not None:
        other_lines, parsed, rebuilt_needed = _scrub_sse_payload(
            frame, other_spans, parsed, scrubber, redact_payload
        )
    elif redact_payload is not None and redact_payload(parsed):
        rebuilt_needed = True

    did_trunc = False
    if is_execute_code and isinstance(parsed, dict) and "result" in parsed:
        parsed, did_trunc = truncate_execute_code_message(parsed)
        if did_trunc:
            rebuilt_needed = True

    # Restrict parsed_msg to dict because callers only track JSON-RPC objects.
    parsed_msg = parsed if isinstance(parsed, dict) else None
    if rebuilt_needed:
        if other_lines is None:
            other_lines = _decode_spans(frame, other_spans)
        rebuilt = other_lines + [
            f"data: {json.dumps(parsed, ensure_ascii=False)}"
        ]
        return "\n".join(rebuilt).encode("utf-8"), parsed_msg, did_trunc
    return frame, parsed_msg, False


class SseFrameBuffer:
    """Incremental O(n) SSE frame splitter with CRLF/CR normalization."""

    def __init__(self, max_frame_bytes: int = MAX_SSE_FRAME_BYTES) -> None:
        self._buf = bytearray()
        self._pending_cr = False
        self._scan_pos = 0
        self._max_frame_bytes = max_frame_bytes

    def feed(self, chunk: bytes) -> list[bytes]:
        """Feed decoded body bytes and return any complete SSE frames."""
        if not chunk:
            return []
        # Carry a trailing CR in _pending_cr so CRLF split across chunks
        # normalizes to a single LF instead of two newlines.
        data = (b"\r" + chunk) if self._pending_cr else chunk
        self._pending_cr = data.endswith(b"\r")
        if self._pending_cr:
            data = data[:-1]
        norm = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        prev_len = len(self._buf)
        self._buf.extend(norm)
        frames: list[bytes] = []
        start = 0
        # Start scanning 1 byte before the new data so "\n\n" split across
        # chunks is found while keeping total boundary scanning O(n).
        search_from = (
            max(self._scan_pos, prev_len - 1) if prev_len > 0 else 0
        )
        while True:
            idx = self._buf.find(b"\n\n", search_from)
            if idx == -1:
                break
            if idx - start > self._max_frame_bytes:
                self._buf.clear()
                self._scan_pos = 0
                raise ValueError(
                    f"SSE frame exceeds {self._max_frame_bytes} byte limit"
                )
            frames.append(bytes(self._buf[start:idx]))
            start = idx + 2
            search_from = start
        if start:
            del self._buf[:start]
        if len(self._buf) > self._max_frame_bytes:
            self._buf.clear()
            self._scan_pos = 0
            raise ValueError(
                f"SSE frame exceeds {self._max_frame_bytes} byte limit"
            )
        self._scan_pos = max(0, len(self._buf) - 1)
        return frames

    def flush(self) -> bytes | None:
        """Flush any trailing CR and return remaining non-empty frame bytes."""
        if self._pending_cr:
            self._buf.append(ord("\n"))
            self._pending_cr = False
        if len(self._buf) > self._max_frame_bytes:
            self._buf.clear()
            self._scan_pos = 0
            raise ValueError(
                f"SSE frame exceeds {self._max_frame_bytes} byte limit"
            )
        rem = bytes(self._buf)
        self._buf.clear()
        self._scan_pos = 0
        return rem if rem.strip() else None
