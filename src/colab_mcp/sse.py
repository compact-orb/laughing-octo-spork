"""Pure, socket-free SSE frame parsing and execute_code output truncation."""

from __future__ import annotations

import json
from typing import Any

from .scrub import SecretScrubber

OUTPUT_CAP_BYTES = 65536
MAX_SSE_FRAME_BYTES = 4 * 1024 * 1024
_EXECUTE_TEXT_FIELDS = ("stdout", "stderr", "result")


def truncate_text(text: str, cap: int = OUTPUT_CAP_BYTES) -> tuple[str, bool]:
    """Truncate UTF-8 text to head + marker + tail within cap bytes."""
    raw = text.encode("utf-8")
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
    head = raw[:head_len].decode("utf-8", errors="replace")
    tail = raw[-tail_len:].decode("utf-8", errors="replace") if tail_len else ""
    actual_omitted = max(0, len(raw) - head_len - tail_len)
    marker = f"\n...[truncated {actual_omitted} bytes]...\n"
    result = head + marker + tail
    while len(result.encode("utf-8")) > cap and tail_len > 0:
        tail_len = max(0, tail_len - 16)
        tail = (
            raw[-tail_len:].decode("utf-8", errors="replace")
            if tail_len
            else ""
        )
        result = head + marker + tail
    return result, True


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
    except json.JSONDecodeError:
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


def extract_sse_data(frame_text: str) -> tuple[list[str], list[str]]:
    """Split an SSE frame into (non_data_lines, data_payload_lines)."""
    other_lines: list[str] = []
    data_lines: list[str] = []
    for line in frame_text.split("\n"):
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        else:
            other_lines.append(line)
    return other_lines, data_lines


def decode_sse_json(data_lines: list[str]) -> dict[str, Any] | None:
    """Decode joined SSE data lines as a JSON object, or None."""
    payload_str = "\n".join(data_lines).strip()
    if not payload_str:
        return None
    try:
        parsed = json.loads(payload_str)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def parse_sse_events(raw: bytes) -> list[dict[str, Any]]:
    """Parse all JSON-object SSE events from a complete buffered response."""
    buf = SseFrameBuffer()
    frames = buf.feed(raw)
    tail = buf.flush()
    if tail is not None:
        frames.append(tail)
    events: list[dict[str, Any]] = []
    for frame in frames:
        _, data_lines = extract_sse_data(
            frame.decode("utf-8", errors="replace")
        )
        parsed = decode_sse_json(data_lines)
        if parsed is not None:
            events.append(parsed)
    return events


def process_sse_frame(
    frame: bytes,
    is_execute_code: bool,
    scrubber: SecretScrubber | None = None,
) -> tuple[bytes, dict[str, Any] | None, bool]:
    """Decode one SSE frame, scrub secrets, and truncate execute_code output."""
    text = frame.decode("utf-8", errors="replace")
    other_lines, data_lines = extract_sse_data(text)
    # Identity (`is not`) checks below rely on scrub.py returning unchanged
    # inputs by reference so clean SSE frames skip re-encoding.
    if not data_lines:
        if scrubber is not None:
            scrubbed = scrubber.scrub_text(text)
            if scrubbed is not text:
                return scrubbed.encode("utf-8"), None, False
        return frame, None, False
    parsed = decode_sse_json(data_lines)
    if parsed is None:
        if scrubber is not None:
            scrubbed = scrubber.scrub_text(text)
            if scrubbed is not text:
                return scrubbed.encode("utf-8"), None, False
        return frame, None, False

    rebuilt_needed = False
    if scrubber is not None:
        scrubbed_other = [scrubber.scrub_text(ln) for ln in other_lines]
        if any(
            s is not orig for s, orig in zip(scrubbed_other, other_lines)
        ):
            other_lines = scrubbed_other
            rebuilt_needed = True
        scrubbed_parsed = scrubber.scrub_obj(parsed)
        if scrubbed_parsed is not parsed:
            parsed = scrubbed_parsed
            rebuilt_needed = True

    did_trunc = False
    if is_execute_code and "result" in parsed:
        parsed, did_trunc = truncate_execute_code_message(parsed)
        if did_trunc:
            rebuilt_needed = True

    if rebuilt_needed:
        rebuilt = other_lines + [
            f"data: {json.dumps(parsed, ensure_ascii=False)}"
        ]
        return "\n".join(rebuilt).encode("utf-8"), parsed, did_trunc
    return frame, parsed, False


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
        data = (b"\r" + chunk) if self._pending_cr else chunk
        self._pending_cr = data.endswith(b"\r")
        if self._pending_cr:
            data = data[:-1]
        norm = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        prev_len = len(self._buf)
        self._buf.extend(norm)
        frames: list[bytes] = []
        start = 0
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
