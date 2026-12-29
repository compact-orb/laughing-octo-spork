"""Append-only rotated JSONL audit logger and chunked backward reader."""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import logging
import logging.handlers
import os
import threading
from typing import Any, BinaryIO, Iterator

from .scrub import SecretScrubber

SCHEMA_VERSION = 1
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_BACKUP_COUNT = 4
RECORD_CAP_BYTES = 8192
READ_CHUNK_BYTES = 64 * 1024
SCAN_BUDGET_BYTES = 4 * 1024 * 1024
MAX_QUERY_LIMIT = 200
VALID_PHASES = ("started", "completed")
VALID_STATUSES = ("pending", "ok", "error")
# Tolerate minor clock skew and out-of-order entries during pruning/bsearch.
_SEEK_SAFETY_MARGIN = dt.timedelta(seconds=5)
_MAX_BSEARCH_ITERS = 64
_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "ts",
        "request_id",
        "tool",
        "phase",
        "status",
        "truncated",
        "summary",
        "duration_ms",
        "runtime_id",
        "execution_id",
        "error_class",
        "upstream_status",
        "bytes_in",
        "bytes_out",
    }
)
_FIXED_KEYS = frozenset(
    {"schema_version", "ts", "phase", "status", "truncated", "summary"}
)

_EntryKey = tuple[dt.datetime, str, int]
_DecodedCursor = tuple[dt.datetime, str, str, str | None, int | None]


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
    last_scanned: _Anchor | None = None
    last_returned: _Anchor | None = None


class AuditWriteError(Exception):
    """Raised when an audit event cannot be written to disk."""


class InvalidCursorError(Exception):
    """Raised when read_audit_log receives invalid filter or cursor args."""


def utc_now_rfc3339() -> str:
    """Return current UTC time in microsecond RFC 3339 format."""
    now = dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _file_identity(st: os.stat_result) -> str:
    raw = f"{st.st_dev}:{st.st_ino}".encode("ascii")
    return hashlib.sha256(raw).hexdigest()[:32]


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
    return parsed.astimezone(dt.timezone.utc)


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


def _decode_cursor(raw: str) -> _DecodedCursor:
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidCursorError(
            "cursor must be a non-empty string; pass next_cursor from a "
            "previous read_audit_log response"
        )
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
        data = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidCursorError(
            "invalid cursor encoding; pass next_cursor from a previous "
            "read_audit_log response"
        ) from exc
    if not isinstance(data, list) or len(data) not in (3, 5):
        raise InvalidCursorError(
            "invalid cursor payload; pass next_cursor from a previous "
            "read_audit_log response"
        )
    if (
        not all(isinstance(x, str) for x in data[:3])
        or data[2] not in VALID_PHASES
    ):
        raise InvalidCursorError(
            "invalid cursor payload; pass next_cursor from a previous "
            "read_audit_log response"
        )
    file_id: str | None = None
    byte_offset: int | None = None
    if len(data) == 5:
        raw_fid, raw_off = data[3], data[4]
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
        file_id = raw_fid
        byte_offset = raw_off
    return (
        _parse_rfc3339(data[0], "cursor ts"),
        data[1],
        data[2],
        file_id,
        byte_offset,
    )


def _phase_rank(phase: str) -> int:
    # Rank completed above started to break same-microsecond cursor ties.
    return 1 if phase == "completed" else 0


def _entry_key(entry: dict[str, Any]) -> tuple[dt.datetime, str, int]:
    ts = _parse_rfc3339(str(entry.get("ts", "")), "entry ts")
    rid = str(entry.get("request_id", ""))
    rank = _phase_rank(str(entry.get("phase", "")))
    return (ts, rid, rank)


def _truncate_str(value: str, max_chars: int) -> str:
    if len(value) <= max_chars:
        return value
    return value[:max_chars] + "...[truncated]"


def _dumps_compact(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def _truncate_fields(record: dict[str, Any], max_chars: int) -> None:
    for k, v in list(record.items()):
        if k not in _FIXED_KEYS and isinstance(v, str):
            record[k] = _truncate_str(v, max_chars)


def _serialize_bounded(record: dict[str, Any]) -> str:
    line = _dumps_compact(record)
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    bounded = dict(record)
    bounded["truncated"] = True
    summary = bounded.get("summary")
    if isinstance(summary, dict):
        bounded["summary"] = {
            k: _truncate_str(v, 256) if isinstance(v, str) else v
            for k, v in summary.items()
        }
    line = _dumps_compact(bounded)
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    bounded["summary"] = {"note": "summary omitted (exceeded 8 KiB cap)"}
    line = _dumps_compact(bounded)
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    _truncate_fields(bounded, 256)
    line = _dumps_compact(bounded)
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    for k in list(bounded):
        if k not in _ENVELOPE_KEYS:
            del bounded[k]
    line = _dumps_compact(bounded)
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    for cap in (128, 64, 32, 16):
        _truncate_fields(bounded, cap)
        line = _dumps_compact(bounded)
        if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
            return line
    return line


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
    except (UnicodeDecodeError, json.JSONDecodeError):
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
        anchor = state.last_scanned
    if anchor is None:
        return None
    return _encode_cursor(
        str(anchor.entry["ts"]),
        str(anchor.entry["request_id"]),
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


def _read_line_at_or_after(
    fh: BinaryIO, pos: int, end_pos: int
) -> tuple[int, int, bytes] | None:
    if pos < 0 or pos >= end_pos:
        return None
    line_start = pos
    if pos > 0:
        fh.seek(pos)
        scan_pos = pos
        found = False
        while scan_pos < end_pos:
            chunk = fh.read(min(READ_CHUNK_BYTES, end_pos - scan_pos))
            if not chunk:
                return None
            nl = chunk.find(b"\n")
            if nl != -1:
                line_start = scan_pos + nl + 1
                found = True
                break
            scan_pos += len(chunk)
        if not found or line_start >= end_pos:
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
        mid = (lo + hi) // 2
        probed = _read_line_at_or_after(fh, mid, end_pos)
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
            lo = line_end
            prev_lo_ts = mid_ts
        else:
            hi = line_start
            prev_hi_ts = mid_ts
    return hi


def _upper_bound_dt(params: _QueryParams) -> dt.datetime | None:
    if params.cursor_key is not None and params.until_dt is not None:
        return min(params.cursor_key[0], params.until_dt)
    if params.cursor_key is not None:
        return params.cursor_key[0]
    return params.until_dt


class _StrictRotatingHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler that propagates I/O errors instead of swallowing."""

    def handleError(self, record: logging.LogRecord) -> None:
        raise


class AuditLogger:
    """Thread-safe rotated JSONL writer and bounded backward reader."""

    def __init__(
        self,
        state_dir: str,
        scrubber: SecretScrubber,
        max_bytes: int = DEFAULT_MAX_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        scan_budget_bytes: int = SCAN_BUDGET_BYTES,
    ) -> None:
        self._state_dir = state_dir
        self._log_path = os.path.join(state_dir, "audit.jsonl")
        self._scrubber = scrubber
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._scan_budget_bytes = scan_budget_bytes
        self._lock = threading.Lock()
        # Recoverable live write-health flag used by /healthz and is_writable.
        self._degraded = False
        # Sticky write-loss latch until process restart for read_audit_log.
        self._ever_write_failed = False
        self._last_ts: dt.datetime | None = None
        self._last_ts_seeded = False
        self._closed = False
        self._handler: _StrictRotatingHandler | None = None

    @property
    def degraded(self) -> bool:
        with self._lock:
            return self._degraded

    def _ensure_handler_locked(self) -> _StrictRotatingHandler:
        if self._handler is None:
            os.makedirs(self._state_dir, exist_ok=True)
            handler = _StrictRotatingHandler(
                self._log_path,
                mode="a",
                maxBytes=self._max_bytes,
                backupCount=self._backup_count,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._handler = handler
        return self._handler

    def _close_handler_locked(self) -> None:
        if self._handler is not None:
            try:
                self._handler.close()
            except OSError:
                pass
            self._handler = None

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._close_handler_locked()

    def is_writable(self) -> bool:
        with self._lock:
            if self._degraded:
                return False
        if not os.path.isdir(self._state_dir):
            return False
        if not os.access(self._state_dir, os.W_OK | os.X_OK):
            return False
        if os.path.lexists(self._log_path):
            return (
                os.path.isfile(self._log_path)
                and os.access(self._log_path, os.W_OK)
            )
        return True

    def _seed_last_ts_locked(self) -> None:
        try:
            with open(self._log_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                end_pos = fh.tell()
                start_pos = max(0, end_pos - READ_CHUNK_BYTES)
                fh.seek(start_pos)
                data = fh.read(end_pos - start_pos)
        except FileNotFoundError:
            self._last_ts_seeded = True
            return
        except OSError:
            return
        self._last_ts_seeded = True
        for raw_line in reversed(data.split(b"\n")):
            if not raw_line:
                continue
            decoded = _decode_entry(raw_line)
            if decoded is not None:
                self._last_ts = decoded[1][0]
                return

    def _next_monotonic_ts_locked(self) -> tuple[dt.datetime, str]:
        now = dt.datetime.now(dt.timezone.utc)
        if self._last_ts is not None and now <= self._last_ts:
            now = self._last_ts + dt.timedelta(microseconds=1)
        return now, now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def write_event(self, record: dict[str, Any]) -> None:
        phase = record.get("phase")
        status = record.get("status")
        if phase not in VALID_PHASES:
            raise ValueError(f"invalid audit phase: {phase}")
        if status not in VALID_STATUSES:
            raise ValueError(f"invalid audit status: {status}")

        has_explicit_ts = "ts" in record
        enriched: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
        enriched.update(record)
        enriched.setdefault("truncated", False)
        scrubbed = self._scrubber.scrub_obj(enriched)

        with self._lock:
            if self._closed:
                raise AuditWriteError("audit logger is closed")
            if not self._last_ts_seeded:
                self._seed_last_ts_locked()
            candidate_ts: dt.datetime | None = None
            if not has_explicit_ts:
                candidate_ts, ts_str = self._next_monotonic_ts_locked()
                scrubbed["ts"] = ts_str
            else:
                try:
                    candidate_ts = _parse_rfc3339(
                        str(scrubbed.get("ts", "")), "entry ts"
                    )
                except InvalidCursorError:
                    candidate_ts = None
            line = _serialize_bounded(scrubbed)
            try:
                handler = self._ensure_handler_locked()
                msg_rec = logging.LogRecord(
                    name="colab_mcp.audit",
                    level=logging.INFO,
                    pathname="",
                    lineno=0,
                    msg=line,
                    args=(),
                    exc_info=None,
                )
                handler.emit(msg_rec)
                handler.flush()
                # Live write health recovers on success, while
                # _ever_write_failed stays latched until process restart.
                self._degraded = False
                if candidate_ts is not None and (
                    self._last_ts is None or candidate_ts > self._last_ts
                ):
                    self._last_ts = candidate_ts
            except Exception as exc:
                self._degraded = True
                self._ever_write_failed = True
                self._close_handler_locked()
                raise AuditWriteError(f"audit write failed: {exc}") from exc

    def _rotated_paths(self) -> list[str]:
        return [self._log_path] + [
            f"{self._log_path}.{i}" for i in range(1, self._backup_count + 1)
        ]

    def _iter_lines_reverse(
        self, snap: _FileSnapshot, start_pos: int, state: _ScanState
    ) -> Iterator[tuple[int, bytes]]:
        # Shared per-query byte cap (self._scan_budget_bytes, default 4 MiB)
        # across rotated files to bound scan I/O.
        try:
            pos = min(start_pos, snap.end_pos)
            rem = b""
            while pos > 0 and state.remaining_bytes > 0:
                to_read = min(
                    READ_CHUNK_BYTES, pos, state.remaining_bytes
                )
                pos -= to_read
                state.remaining_bytes -= to_read
                snap.fh.seek(pos)
                chunk = snap.fh.read(to_read)
                data = chunk + rem
                parts = data.split(b"\n")
                rem = parts[0]
                offset = pos + len(parts[0]) + 1
                lines_with_offsets: list[tuple[int, bytes]] = []
                for part in parts[1:]:
                    if part:
                        lines_with_offsets.append((offset, part))
                    offset += len(part) + 1
                for line_offset, line in reversed(lines_with_offsets):
                    yield line_offset, line
            if rem and pos == 0:
                yield 0, rem
            if pos > 0 and state.remaining_bytes <= 0:
                state.exhausted_budget = True
        except OSError:
            state.read_error = True

    def _scan_file(
        self,
        snap: _FileSnapshot,
        start_pos: int,
        params: _QueryParams,
        state: _ScanState,
        entries: list[dict[str, Any]],
    ) -> None:
        for line_offset, raw_line in self._iter_lines_reverse(
            snap, start_pos, state
        ):
            decoded = _decode_entry(raw_line)
            if decoded is None:
                state.corrupt_seen = True
                continue
            entry, ekey = decoded
            if params.cursor_key is not None and ekey >= params.cursor_key:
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
        self,
        snapshots: list[_FileSnapshot],
        params: _QueryParams,
        state: _ScanState,
    ) -> tuple[int, int] | None:
        if (
            params.cursor_key is None
            or params.cursor_file_id is None
            or params.cursor_offset is None
        ):
            return None
        for idx, snap in enumerate(snapshots):
            if snap.file_id != params.cursor_file_id:
                continue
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

    def _resolve_fallback_start(
        self,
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
        if (
            upper_dt is not None
            and first_ts > upper_dt + _SEEK_SAFETY_MARGIN
        ):
            return None
        if (
            lower_dt is not None
            and last_ts < lower_dt - _SEEK_SAFETY_MARGIN
        ):
            return None
        if upper_dt is None:
            return max_end
        target_dt = upper_dt + _SEEK_SAFETY_MARGIN
        if last_ts <= target_dt:
            return max_end
        try:
            return _bsearch_upper_offset(
                snap.fh, max_end, first_ts, last_ts, target_dt, state
            )
        except OSError:
            state.read_error = True
            return None

    def query(
        self,
        since: str | None = None,
        until: str | None = None,
        tool: str | None = None,
        request_id: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        params = _parse_query_params(
            since, until, tool, request_id, limit, cursor
        )
        files = self._rotated_paths()
        entries: list[dict[str, Any]] = []
        state = _ScanState(remaining_bytes=self._scan_budget_bytes)
        snapshots: list[_FileSnapshot] = []

        with contextlib.ExitStack() as stack:
            with self._lock:
                ever_write_failed = self._ever_write_failed
                for fpath in files:
                    try:
                        fh = open(fpath, "rb")
                    except FileNotFoundError:
                        continue
                    except OSError:
                        state.read_error = True
                        continue
                    stack.enter_context(fh)
                    try:
                        st = os.fstat(fh.fileno())
                    except OSError:
                        state.read_error = True
                        continue
                    snapshots.append(
                        _FileSnapshot(
                            fh=fh,
                            end_pos=st.st_size,
                            file_id=_file_identity(st),
                        )
                    )

            cursor_pos = self._locate_cursor_start(snapshots, params, state)
            upper_dt = _upper_bound_dt(params)
            start_idx = cursor_pos[0] if cursor_pos is not None else 0

            for idx in range(start_idx, len(snapshots)):
                snap = snapshots[idx]
                if cursor_pos is not None and idx == start_idx:
                    anchor_off = cursor_pos[1]
                    if (
                        params.until_dt is not None
                        and params.cursor_key is not None
                        and params.until_dt < params.cursor_key[0]
                    ):
                        start_pos = self._resolve_fallback_start(
                            snap,
                            anchor_off,
                            params.until_dt,
                            params.since_dt,
                            state,
                        )
                    else:
                        start_pos = anchor_off if anchor_off > 0 else None
                elif cursor_pos is not None:
                    start_pos = self._resolve_fallback_start(
                        snap, snap.end_pos, None, params.since_dt, state
                    )
                else:
                    start_pos = self._resolve_fallback_start(
                        snap, snap.end_pos, upper_dt, params.since_dt, state
                    )

                if start_pos is None:
                    continue
                self._scan_file(snap, start_pos, params, state, entries)
                if state.has_more:
                    break
                if state.remaining_bytes <= 0:
                    if idx + 1 < len(snapshots):
                        state.exhausted_budget = True
                    break

        return {
            "entries": entries,
            "next_cursor": _build_next_cursor(state),
            "audit_degraded": (
                ever_write_failed or state.corrupt_seen or state.read_error
            ),
        }
