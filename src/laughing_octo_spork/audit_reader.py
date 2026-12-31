"""Read-only cursor codec and bounded reverse scanner for audit JSONL logs."""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
from typing import Any, BinaryIO, Callable, Iterator

READ_CHUNK_BYTES = 64 * 1024
SCAN_BUDGET_BYTES = 4 * 1024 * 1024
MAX_QUERY_LIMIT = 200
VALID_PHASES = ("started", "completed")
# Tolerate minor clock skew and out-of-order entries during pruning/bsearch.
_SEEK_SAFETY_MARGIN = dt.timedelta(seconds=5)
_UTC_MIN = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
_UTC_MAX = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
_MAX_BSEARCH_ITERS = 64
_POS_CURSOR_TAG = "pos"

_EntryKey = tuple[dt.datetime, str, int]
_DecodedCursor = tuple[dt.datetime | None, str, str, str | None, int | None]
_LineIterFn = Callable[
    ["_FileSnapshot", int, "_ScanState"], Iterator[tuple[int, bytes]]
]


@dataclasses.dataclass(frozen=True)
class _QueryParams:
    since_dt: dt.datetime | None
    until_dt: dt.datetime | None
    tool: str | None
    request_id: str | None
    limit: int
    cursor_key: _EntryKey | None
    cursor_file_id: str | None = None
    cursor_offset: int | None = None


@dataclasses.dataclass(frozen=True)
class _FileSnapshot:
    fh: BinaryIO
    end_pos: int
    file_id: str


@dataclasses.dataclass(frozen=True)
class _Anchor:
    entry: dict[str, Any]
    file_id: str
    byte_offset: int


@dataclasses.dataclass
class _ScanState:
    remaining_bytes: int
    read_error: bool = False
    corrupt_seen: bool = False
    exhausted_budget: bool = False
    has_more: bool = False
    reached_since_cutoff: bool = False
    last_scanned: _Anchor | None = None
    last_returned: _Anchor | None = None
    resume_pos: tuple[str, int] | None = None


class InvalidCursorError(Exception):
    """Raised when read_audit_log receives invalid filter or cursor args."""


def _parse_rfc3339(raw: str, label: str) -> dt.datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidCursorError(
            f"{label} must be an RFC 3339 timestamp "
            "(e.g. 2026-12-29T00:00:00Z)"
        )
    norm = raw.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(norm)
    except ValueError as exc:
        raise InvalidCursorError(
            f"invalid {label} timestamp: expected RFC 3339 format "
            "(e.g. 2026-12-29T00:00:00Z)"
        ) from exc
    if parsed.tzinfo is None:
        raise InvalidCursorError(
            f"{label} timestamp must include timezone "
            "(e.g. 2026-12-29T00:00:00Z)"
        )
    try:
        return parsed.astimezone(dt.timezone.utc)
    except OverflowError as exc:
        raise InvalidCursorError(
            f"invalid {label} timestamp: expected RFC 3339 format "
            "(e.g. 2026-12-29T00:00:00Z)"
        ) from exc


def _shift_utc_clamped(ts: dt.datetime, delta: dt.timedelta) -> dt.datetime:
    try:
        return ts + delta
    except OverflowError:
        return _UTC_MAX if delta >= dt.timedelta(0) else _UTC_MIN


def _encode_cursor(
    ts: str,
    request_id: str,
    phase: str,
    file_id: str | None = None,
    byte_offset: int | None = None,
) -> str:
    payload_obj: list[Any]
    if file_id is not None and byte_offset is not None:
        payload_obj = [ts, request_id, phase, file_id, byte_offset]
    else:
        payload_obj = [ts, request_id, phase]
    payload = json.dumps(payload_obj, separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")


def _encode_pos_cursor(file_id: str, byte_offset: int) -> str:
    payload = json.dumps(
        [_POS_CURSOR_TAG, file_id, byte_offset], separators=(",", ":")
    )
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")


def _decode_cursor_json(raw: str) -> list[Any]:
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidCursorError(
            "cursor must be a non-empty string; pass next_cursor from a "
            "previous read_audit_log response"
        )
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
        data = json.loads(decoded.decode("utf-8"))
    except (
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
    ) as exc:
        raise InvalidCursorError(
            "invalid cursor encoding; pass next_cursor from a previous "
            "read_audit_log response"
        ) from exc
    if not isinstance(data, list) or len(data) not in (3, 5):
        raise InvalidCursorError(
            "invalid cursor payload; pass next_cursor from a previous "
            "read_audit_log response"
        )
    return data


def _validate_cursor_position(raw_fid: Any, raw_off: Any) -> tuple[str, int]:
    if (
        not isinstance(raw_fid, str)
        or not raw_fid
        or isinstance(raw_off, bool)
        or not isinstance(raw_off, int)
        or raw_off < 0
    ):
        raise InvalidCursorError(
            "invalid cursor position; pass next_cursor from a previous "
            "read_audit_log response"
        )
    return raw_fid, raw_off


def _decode_cursor(raw: str) -> _DecodedCursor:
    data = _decode_cursor_json(raw)
    if len(data) == 3 and data[0] == _POS_CURSOR_TAG:
        file_id, byte_offset = _validate_cursor_position(data[1], data[2])
        return (None, "", "", file_id, byte_offset)
    if (
        not all(isinstance(x, str) for x in data[:3])
        or data[2] not in VALID_PHASES
    ):
        raise InvalidCursorError(
            "invalid cursor payload; pass next_cursor from a previous "
            "read_audit_log response"
        )
    file_id_opt: str | None = None
    byte_offset_opt: int | None = None
    if len(data) == 5:
        file_id_opt, byte_offset_opt = _validate_cursor_position(
            data[3], data[4]
        )
    return (
        _parse_rfc3339(data[0], "cursor ts"),
        data[1],
        data[2],
        file_id_opt,
        byte_offset_opt,
    )


def _phase_rank(phase: str) -> int:
    # Rank completed above started to break same-microsecond cursor ties.
    return 1 if phase == "completed" else 0


def _entry_key(entry: dict[str, Any]) -> _EntryKey:
    ts = _parse_rfc3339(str(entry.get("ts", "")), "entry ts")
    rid = str(entry.get("request_id", ""))
    rank = _phase_rank(str(entry.get("phase", "")))
    return (ts, rid, rank)


def _parse_query_params(
    since: str | None,
    until: str | None,
    tool: str | None,
    request_id: str | None,
    limit: int,
    cursor: str | None,
) -> _QueryParams:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise InvalidCursorError("limit must be an integer")
    if not (1 <= limit <= MAX_QUERY_LIMIT):
        raise InvalidCursorError(f"limit must be 1..{MAX_QUERY_LIMIT}")
    since_dt = _parse_rfc3339(since, "since") if since is not None else None
    until_dt = _parse_rfc3339(until, "until") if until is not None else None
    cursor_key: _EntryKey | None = None
    cursor_file_id: str | None = None
    cursor_offset: int | None = None
    if cursor is not None:
        c_ts, c_rid, c_phase, cursor_file_id, cursor_offset = _decode_cursor(
            cursor
        )
        if c_ts is not None:
            cursor_key = (c_ts, c_rid, _phase_rank(c_phase))
    return _QueryParams(
        since_dt=since_dt,
        until_dt=until_dt,
        tool=tool,
        request_id=request_id,
        limit=limit,
        cursor_key=cursor_key,
        cursor_file_id=cursor_file_id,
        cursor_offset=cursor_offset,
    )


def _decode_entry(raw_line: bytes) -> tuple[dict[str, Any], _EntryKey] | None:
    try:
        entry = json.loads(raw_line.decode("utf-8"))
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ):
        return None
    if not isinstance(entry, dict):
        return None
    if entry.get("phase") not in VALID_PHASES:
        return None
    try:
        ekey = _entry_key(entry)
    except InvalidCursorError:
        return None
    return entry, ekey


def _matches_filters(
    entry: dict[str, Any], ekey: _EntryKey, params: _QueryParams
) -> bool:
    if params.since_dt is not None and ekey[0] < params.since_dt:
        return False
    if params.until_dt is not None and ekey[0] > params.until_dt:
        return False
    if params.tool is not None and entry.get("tool") != params.tool:
        return False
    if (
        params.request_id is not None
        and entry.get("request_id") != params.request_id
    ):
        return False
    return True


def _build_next_cursor(state: _ScanState) -> str | None:
    anchor: _Anchor | None = None
    if state.has_more and state.last_returned is not None:
        anchor = state.last_returned
    elif state.exhausted_budget:
        if state.last_scanned is not None:
            anchor = state.last_scanned
        elif state.resume_pos is not None:
            return _encode_pos_cursor(state.resume_pos[0], state.resume_pos[1])
    if anchor is None:
        return None
    return _encode_cursor(
        str(anchor.entry["ts"]),
        str(anchor.entry.get("request_id", "")),
        str(anchor.entry["phase"]),
        file_id=anchor.file_id,
        byte_offset=anchor.byte_offset,
    )


def _read_line_at(
    fh: BinaryIO, offset: int, end_pos: int
) -> tuple[dict[str, Any], _EntryKey] | None:
    if offset < 0 or offset >= end_pos:
        return None
    if offset > 0:
        fh.seek(offset - 1)
        if fh.read(1) != b"\n":
            return None
    else:
        fh.seek(0)
    buf = fh.read(min(end_pos - offset, READ_CHUNK_BYTES))
    nl = buf.find(b"\n")
    if nl != -1:
        raw_line = buf[:nl]
    elif offset + len(buf) == end_pos:
        raw_line = buf
    else:
        return None
    if not raw_line:
        return None
    return _decode_entry(raw_line)


def _find_next_line_start(fh: BinaryIO, pos: int, end_pos: int) -> int | None:
    if pos == 0:
        return 0
    fh.seek(pos)
    scan_pos = pos
    while scan_pos < end_pos:
        chunk = fh.read(min(READ_CHUNK_BYTES, end_pos - scan_pos))
        if not chunk:
            return None
        nl = chunk.find(b"\n")
        if nl != -1:
            line_start = scan_pos + nl + 1
            return line_start if line_start < end_pos else None
        scan_pos += len(chunk)
    return None


def _read_line_at_or_after(
    fh: BinaryIO, pos: int, end_pos: int
) -> tuple[int, int, bytes] | None:
    if pos < 0 or pos >= end_pos:
        return None
    line_start = _find_next_line_start(fh, pos, end_pos)
    if line_start is None:
        return None
    fh.seek(line_start)
    buf = fh.read(min(end_pos - line_start, READ_CHUNK_BYTES))
    if not buf:
        return None
    nl = buf.find(b"\n")
    if nl != -1:
        return line_start, line_start + nl + 1, buf[:nl]
    if line_start + len(buf) == end_pos:
        return line_start, end_pos, buf
    return None


def _probe_file_bounds(
    snap: _FileSnapshot, state: _ScanState
) -> tuple[dt.datetime, dt.datetime] | None:
    if snap.end_pos <= 0:
        return None
    snap.fh.seek(0)
    head = snap.fh.read(min(snap.end_pos, READ_CHUNK_BYTES))
    nl = head.find(b"\n")
    first_raw = head[:nl] if nl != -1 else head
    if not first_raw:
        return None
    first_dec = _decode_entry(first_raw)
    if first_dec is None:
        state.corrupt_seen = True
        return None

    tail_start = max(0, snap.end_pos - READ_CHUNK_BYTES)
    snap.fh.seek(tail_start)
    tail = snap.fh.read(snap.end_pos - tail_start).rstrip(b"\n")
    if not tail:
        return None
    last_nl = tail.rfind(b"\n")
    last_raw = tail[last_nl + 1:] if last_nl != -1 else tail
    last_dec = _decode_entry(last_raw)
    if last_dec is None:
        state.corrupt_seen = True
        return None

    first_ts = first_dec[1][0]
    last_ts = last_dec[1][0]
    if first_ts > last_ts:
        return None
    return first_ts, last_ts


def _bsearch_upper_offset(
    fh: BinaryIO,
    end_pos: int,
    first_ts: dt.datetime,
    last_ts: dt.datetime,
    target_dt: dt.datetime,
    state: _ScanState,
) -> int:
    lo = 0
    hi = end_pos
    prev_lo_ts = first_ts
    prev_hi_ts = last_ts
    for _ in range(_MAX_BSEARCH_ITERS):
        if lo >= hi:
            break
        probed = _read_line_at_or_after(fh, (lo + hi) // 2, end_pos)
        if probed is None or probed[0] >= hi:
            break
        line_start, line_end, raw_line = probed
        if not raw_line:
            return end_pos
        decoded = _decode_entry(raw_line)
        if decoded is None:
            state.corrupt_seen = True
            return end_pos
        mid_ts = decoded[1][0]
        if mid_ts < prev_lo_ts or mid_ts > prev_hi_ts:
            return end_pos
        if mid_ts <= target_dt:
            lo, prev_lo_ts = line_end, mid_ts
        else:
            hi, prev_hi_ts = line_start, mid_ts
    return hi


def _upper_bound_dt(params: _QueryParams) -> dt.datetime | None:
    if params.cursor_key is not None and params.until_dt is not None:
        return min(params.cursor_key[0], params.until_dt)
    if params.cursor_key is not None:
        return params.cursor_key[0]
    return params.until_dt


def _split_reverse_chunk(
    pos: int, chunk: bytes, rem: bytes
) -> tuple[bytes, list[tuple[int, bytes]]]:
    parts = (chunk + rem).split(b"\n")
    offset = pos + len(parts[0]) + 1
    lines: list[tuple[int, bytes]] = []
    for part in parts[1:]:
        if part:
            lines.append((offset, part))
        offset += len(part) + 1
    lines.reverse()
    return parts[0], lines


def _record_budget_exhausted(
    snap: _FileSnapshot,
    init_pos: int,
    pos: int,
    rem: bytes,
    state: _ScanState,
) -> None:
    state.exhausted_budget = True
    next_off = pos + len(rem)
    # Rewind next_off to pos on oversized newline-free corrupt lines so
    # pagination always makes forward progress instead of stalling.
    if next_off >= init_pos or len(rem) > READ_CHUNK_BYTES:
        state.corrupt_seen = True
        next_off = pos
    state.resume_pos = (snap.file_id, next_off)


def iter_lines_reverse(
    snap: _FileSnapshot, start_pos: int, state: _ScanState
) -> Iterator[tuple[int, bytes]]:
    """Yield (byte_offset, raw_line) backward within state.remaining_bytes."""
    try:
        init_pos = min(start_pos, snap.end_pos)
        pos = init_pos
        rem = b""
        while pos > 0 and state.remaining_bytes > 0:
            to_read = min(READ_CHUNK_BYTES, pos, state.remaining_bytes)
            pos -= to_read
            state.remaining_bytes -= to_read
            snap.fh.seek(pos)
            rem, lines = _split_reverse_chunk(pos, snap.fh.read(to_read), rem)
            for line_offset, line in lines:
                yield line_offset, line
        if rem and pos == 0:
            yield 0, rem
        if pos > 0 and state.remaining_bytes <= 0:
            _record_budget_exhausted(snap, init_pos, pos, rem, state)
    except OSError:
        state.read_error = True


def _scan_file(
    snap: _FileSnapshot,
    start_pos: int,
    params: _QueryParams,
    state: _ScanState,
    entries: list[dict[str, Any]],
    iter_lines: _LineIterFn = iter_lines_reverse,
    *,
    filter_cursor_key: bool = True,
) -> None:
    since_cutoff = (
        _shift_utc_clamped(params.since_dt, -_SEEK_SAFETY_MARGIN)
        if params.since_dt is not None
        else None
    )
    for line_offset, raw_line in iter_lines(snap, start_pos, state):
        decoded = _decode_entry(raw_line)
        if decoded is None:
            state.corrupt_seen = True
            continue
        entry, ekey = decoded
        if since_cutoff is not None and ekey[0] < since_cutoff:
            state.reached_since_cutoff = True
            return
        # Only filter by cursor_key when falling back without a verified byte
        # offset; positioned cursors disable this to keep duplicate
        # (ts, request_id, phase) keys and out-of-order timestamps.
        if (
            filter_cursor_key
            and params.cursor_key is not None
            and ekey >= params.cursor_key
        ):
            continue
        anchor = _Anchor(
            entry=entry, file_id=snap.file_id, byte_offset=line_offset
        )
        state.last_scanned = anchor
        if not _matches_filters(entry, ekey, params):
            continue
        if len(entries) >= params.limit:
            state.has_more = True
            return
        entries.append(entry)
        state.last_returned = anchor


def _locate_cursor_start(
    snapshots: list[_FileSnapshot],
    params: _QueryParams,
    state: _ScanState,
) -> tuple[int, int] | None:
    if params.cursor_file_id is None or params.cursor_offset is None:
        return None
    for idx, snap in enumerate(snapshots):
        if snap.file_id != params.cursor_file_id:
            continue
        if params.cursor_key is None:
            return idx, min(params.cursor_offset, snap.end_pos)
        try:
            decoded = _read_line_at(
                snap.fh, params.cursor_offset, snap.end_pos
            )
        except OSError:
            state.read_error = True
            return None
        if decoded is not None and decoded[1] == params.cursor_key:
            return idx, params.cursor_offset
        return None
    return None


def _bounds_overlap(
    first_ts: dt.datetime,
    last_ts: dt.datetime,
    upper_dt: dt.datetime | None,
    lower_dt: dt.datetime | None,
) -> bool:
    if (
        upper_dt is not None
        and first_ts > _shift_utc_clamped(upper_dt, _SEEK_SAFETY_MARGIN)
    ):
        return False
    if (
        lower_dt is not None
        and last_ts < _shift_utc_clamped(lower_dt, -_SEEK_SAFETY_MARGIN)
    ):
        return False
    return True


def _resolve_fallback_start(
    snap: _FileSnapshot,
    max_end: int,
    upper_dt: dt.datetime | None,
    lower_dt: dt.datetime | None,
    state: _ScanState,
) -> int | None:
    if max_end <= 0:
        return None
    if upper_dt is None and lower_dt is None:
        return max_end
    bounded_snap = _FileSnapshot(
        fh=snap.fh, end_pos=max_end, file_id=snap.file_id
    )
    try:
        bounds = _probe_file_bounds(bounded_snap, state)
    except OSError:
        state.read_error = True
        return None
    if bounds is None:
        return max_end
    first_ts, last_ts = bounds
    if not _bounds_overlap(first_ts, last_ts, upper_dt, lower_dt):
        return None
    if upper_dt is None:
        return max_end
    upper_target = _shift_utc_clamped(upper_dt, _SEEK_SAFETY_MARGIN)
    if last_ts <= upper_target:
        return max_end
    try:
        return _bsearch_upper_offset(
            snap.fh,
            max_end,
            first_ts,
            last_ts,
            upper_target,
            state,
        )
    except OSError:
        state.read_error = True
        return None


def _resolve_snapshot_start(
    snap: _FileSnapshot,
    idx: int,
    start_idx: int,
    cursor_pos: tuple[int, int] | None,
    params: _QueryParams,
    upper_dt: dt.datetime | None,
    state: _ScanState,
) -> int | None:
    if cursor_pos is not None and idx == start_idx:
        anchor_off = cursor_pos[1]
        if anchor_off <= 0:
            return None
        need_until = params.until_dt is not None and (
            params.cursor_key is None
            or params.until_dt < params.cursor_key[0]
        )
        if need_until:
            return _resolve_fallback_start(
                snap, anchor_off, params.until_dt, params.since_dt, state
            )
        return anchor_off
    return _resolve_fallback_start(
        snap, snap.end_pos, upper_dt, params.since_dt, state
    )


def _should_stop_after_file(
    snap: _FileSnapshot, idx: int, total: int, state: _ScanState
) -> bool:
    if state.has_more or state.reached_since_cutoff:
        return True
    if state.remaining_bytes > 0:
        return False
    if idx + 1 < total:
        state.exhausted_budget = True
        if state.resume_pos is None:
            state.resume_pos = (snap.file_id, 0)
    return True


def query_snapshots(
    snapshots: list[_FileSnapshot],
    params: _QueryParams,
    state: _ScanState,
    ever_write_failed: bool,
    iter_lines: _LineIterFn = iter_lines_reverse,
) -> dict[str, Any]:
    """Scan open rotated file snapshots backward and return paginated result."""
    entries: list[dict[str, Any]] = []
    cursor_pos = _locate_cursor_start(snapshots, params, state)
    upper_dt = _upper_bound_dt(params)
    start_idx = cursor_pos[0] if cursor_pos is not None else 0

    for idx in range(start_idx, len(snapshots)):
        snap = snapshots[idx]
        start_pos = _resolve_snapshot_start(
            snap, idx, start_idx, cursor_pos, params, upper_dt, state
        )
        if start_pos is None:
            continue
        # Positioned cursors already start strictly before the verified byte
        # offset; disable key filtering to preserve entries sharing the same
        # (ts, request_id, phase) tuple or out-of-order timestamps.
        _scan_file(
            snap,
            start_pos,
            params,
            state,
            entries,
            iter_lines,
            filter_cursor_key=(cursor_pos is None),
        )
        if _should_stop_after_file(snap, idx, len(snapshots), state):
            break

    return {
        "entries": entries,
        "next_cursor": _build_next_cursor(state),
        "audit_degraded": (
            ever_write_failed or state.corrupt_seen or state.read_error
        ),
    }
