"""Append-only rotated JSONL audit logger and chunked backward reader."""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
import logging
import logging.handlers
import os
import threading
from typing import Any, Iterator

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


@dataclasses.dataclass(frozen=True)
class _QueryParams:
    since_dt: dt.datetime | None
    until_dt: dt.datetime | None
    tool: str | None
    request_id: str | None
    limit: int
    cursor_key: _EntryKey | None


@dataclasses.dataclass
class _ScanState:
    remaining_bytes: int
    read_error: bool = False
    corrupt_seen: bool = False
    exhausted_budget: bool = False
    has_more: bool = False
    last_scanned: dict[str, Any] | None = None


class AuditWriteError(Exception):
    """Raised when an audit event cannot be written to disk."""


class InvalidCursorError(Exception):
    """Raised when read_audit_log receives invalid filter or cursor args."""


def utc_now_rfc3339() -> str:
    """Return current UTC time in microsecond RFC 3339 format."""
    now = dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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


def _encode_cursor(ts: str, request_id: str, phase: str) -> str:
    payload = json.dumps([ts, request_id, phase], separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")


def _decode_cursor(raw: str) -> tuple[dt.datetime, str, str]:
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
    if (
        not isinstance(data, list)
        or len(data) != 3
        or not all(isinstance(x, str) for x in data)
        or data[2] not in VALID_PHASES
    ):
        raise InvalidCursorError(
            "invalid cursor payload; pass next_cursor from a previous "
            "read_audit_log response"
        )
    return _parse_rfc3339(data[0], "cursor ts"), data[1], data[2]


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
    if cursor is not None:
        c_ts, c_rid, c_phase = _decode_cursor(cursor)
        cursor_key = (c_ts, c_rid, _phase_rank(c_phase))
    return _QueryParams(
        since_dt=since_dt,
        until_dt=until_dt,
        tool=tool,
        request_id=request_id,
        limit=limit,
        cursor_key=cursor_key,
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


def _build_next_cursor(
    entries: list[dict[str, Any]], state: _ScanState
) -> str | None:
    anchor: dict[str, Any] | None = None
    if state.has_more and entries:
        anchor = entries[-1]
    elif state.exhausted_budget:
        anchor = state.last_scanned
    if anchor is None:
        return None
    return _encode_cursor(
        str(anchor["ts"]),
        str(anchor["request_id"]),
        str(anchor["phase"]),
    )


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
        self._degraded = False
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

    def write_event(self, record: dict[str, Any]) -> None:
        phase = record.get("phase")
        status = record.get("status")
        if phase not in VALID_PHASES:
            raise ValueError(f"invalid audit phase: {phase}")
        if status not in VALID_STATUSES:
            raise ValueError(f"invalid audit status: {status}")

        enriched: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
        enriched.update(record)
        enriched.setdefault("ts", utc_now_rfc3339())
        enriched.setdefault("truncated", False)
        scrubbed = self._scrubber.scrub_obj(enriched)
        line = _serialize_bounded(scrubbed)

        with self._lock:
            if self._closed:
                raise AuditWriteError("audit logger is closed")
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
                self._degraded = False
            except Exception as exc:
                # Sticky until restart so read_audit_log surfaces prior loss.
                self._degraded = True
                self._close_handler_locked()
                raise AuditWriteError(f"audit write failed: {exc}") from exc

    def _rotated_paths(self) -> list[str]:
        return [self._log_path] + [
            f"{self._log_path}.{i}" for i in range(1, self._backup_count + 1)
        ]

    def _iter_lines_reverse(
        self, path: str, state: _ScanState
    ) -> Iterator[bytes]:
        # budget is a shared 4 MiB cap across rotated files to bound scan I/O.
        try:
            fh = open(path, "rb")
        except FileNotFoundError:
            return
        except OSError:
            state.read_error = True
            return
        with fh:
            try:
                fh.seek(0, os.SEEK_END)
                pos = fh.tell()
                rem = b""
                while pos > 0 and state.remaining_bytes > 0:
                    to_read = min(
                        READ_CHUNK_BYTES, pos, state.remaining_bytes
                    )
                    pos -= to_read
                    state.remaining_bytes -= to_read
                    fh.seek(pos)
                    chunk = fh.read(to_read)
                    data = chunk + rem
                    parts = data.split(b"\n")
                    rem = parts[0]
                    for line in reversed(parts[1:]):
                        if line:
                            yield line
                if rem and pos == 0:
                    yield rem
            except OSError:
                state.read_error = True

    def _scan_file(
        self,
        fpath: str,
        params: _QueryParams,
        state: _ScanState,
        entries: list[dict[str, Any]],
    ) -> None:
        for raw_line in self._iter_lines_reverse(fpath, state):
            decoded = _decode_entry(raw_line)
            if decoded is None:
                state.corrupt_seen = True
                continue
            entry, ekey = decoded
            if params.cursor_key is not None and ekey >= params.cursor_key:
                continue
            state.last_scanned = entry
            if not _matches_filters(entry, ekey, params):
                continue
            if len(entries) >= params.limit:
                state.has_more = True
                return
            entries.append(entry)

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

        with self._lock:
            degraded_latch = self._degraded
            for fpath in files:
                self._scan_file(fpath, params, state, entries)
                if state.has_more:
                    break
                if state.remaining_bytes <= 0:
                    state.exhausted_budget = True
                    break

        return {
            "entries": entries,
            "next_cursor": _build_next_cursor(entries, state),
            "audit_degraded": (
                degraded_latch or state.corrupt_seen or state.read_error
            ),
        }
