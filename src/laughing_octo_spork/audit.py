"""Append-only rotated JSONL audit logger."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import logging
import logging.handlers
import os
import threading
from typing import Any, Iterator

from .audit_reader import (
    InvalidCursorError,
    MAX_QUERY_LIMIT,
    READ_CHUNK_BYTES,
    SCAN_BUDGET_BYTES,
    VALID_PHASES,
    _FileSnapshot,
    _ScanState,
    _decode_cursor,
    _decode_entry,
    _encode_cursor,
    _parse_query_params,
    _parse_rfc3339,
    _shift_utc_clamped,
    iter_lines_reverse,
    query_snapshots,
)
from .scrub import SecretScrubber

__all__ = [
    "AuditLogger",
    "AuditWriteError",
    "DEFAULT_BACKUP_COUNT",
    "DEFAULT_MAX_BYTES",
    "InvalidCursorError",
    "MAX_QUERY_LIMIT",
    "READ_CHUNK_BYTES",
    "RECORD_CAP_BYTES",
    "SCAN_BUDGET_BYTES",
    "SCHEMA_VERSION",
    "VALID_PHASES",
    "VALID_STATUSES",
    "_decode_cursor",
    "_encode_cursor",
    "utc_now_rfc3339",
]

SCHEMA_VERSION = 1
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_BACKUP_COUNT = 4
RECORD_CAP_BYTES = 8192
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


class AuditWriteError(Exception):
    """Raised when an audit event cannot be written to disk."""


def utc_now_rfc3339() -> str:
    """Return current UTC time in microsecond RFC 3339 format."""
    now = dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _file_identity(st: os.stat_result) -> str:
    raw = f"{st.st_dev}:{st.st_ino}".encode("ascii")
    return hashlib.sha256(raw).hexdigest()[:32]


def _truncate_str(value: str, max_chars: int) -> str:
    if len(value) <= max_chars:
        return value
    return value[:max_chars] + "...[truncated]"


def _dumps_compact(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def _fits_record_cap(record: dict[str, Any]) -> str | None:
    line = _dumps_compact(record)
    return line if len(line.encode("utf-8")) <= RECORD_CAP_BYTES else None


def _truncate_fields(record: dict[str, Any], max_chars: int) -> None:
    for k, v in list(record.items()):
        if k not in _FIXED_KEYS and isinstance(v, str):
            record[k] = _truncate_str(v, max_chars)


def _truncate_summary(bounded: dict[str, Any]) -> None:
    summary = bounded.get("summary")
    if isinstance(summary, dict):
        bounded["summary"] = {
            k: _truncate_str(v, 256) if isinstance(v, str) else v
            for k, v in summary.items()
        }


def _drop_extra_keys(bounded: dict[str, Any]) -> None:
    for k in list(bounded):
        if k not in _ENVELOPE_KEYS:
            del bounded[k]


def _serialize_bounded(record: dict[str, Any]) -> str:
    fitted = _fits_record_cap(record)
    if fitted is not None:
        return fitted
    bounded = dict(record)
    bounded["truncated"] = True
    _truncate_summary(bounded)
    fitted = _fits_record_cap(bounded)
    if fitted is not None:
        return fitted
    bounded["summary"] = {"note": "summary omitted (exceeded 8 KiB cap)"}
    fitted = _fits_record_cap(bounded)
    if fitted is not None:
        return fitted
    _truncate_fields(bounded, 256)
    fitted = _fits_record_cap(bounded)
    if fitted is not None:
        return fitted
    _drop_extra_keys(bounded)
    fitted = _fits_record_cap(bounded)
    if fitted is not None:
        return fitted
    for cap in (128, 64, 32, 16):
        _truncate_fields(bounded, cap)
        fitted = _fits_record_cap(bounded)
        if fitted is not None:
            return fitted
    return _dumps_compact(bounded)


def _validate_record(record: dict[str, Any]) -> None:
    phase = record.get("phase")
    status = record.get("status")
    if phase not in VALID_PHASES:
        raise ValueError(f"invalid audit phase: {phase}")
    if status not in VALID_STATUSES:
        raise ValueError(f"invalid audit status: {status}")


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
            if self._closed or self._degraded:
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
            now = _shift_utc_clamped(
                self._last_ts, dt.timedelta(microseconds=1)
            )
        return now, now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _resolve_write_ts_locked(
        self, scrubbed: dict[str, Any], has_explicit_ts: bool
    ) -> dt.datetime | None:
        if not has_explicit_ts:
            candidate_ts, ts_str = self._next_monotonic_ts_locked()
            scrubbed["ts"] = ts_str
            return candidate_ts
        try:
            return _parse_rfc3339(str(scrubbed.get("ts", "")), "entry ts")
        except InvalidCursorError:
            return None

    def _emit_line_locked(
        self, line: str, candidate_ts: dt.datetime | None
    ) -> None:
        handler = self._ensure_handler_locked()
        msg_rec = logging.LogRecord(
            name="laughing_octo_spork.audit",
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

    def write_event(self, record: dict[str, Any]) -> None:
        _validate_record(record)
        has_explicit_ts = "ts" in record
        enriched: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
        enriched.update(record)
        enriched.setdefault("truncated", False)
        scrubbed = self._scrubber.scrub_obj(enriched)

        with self._lock:
            if self._closed:
                raise AuditWriteError("audit logger is closed")
            try:
                if not self._last_ts_seeded:
                    self._seed_last_ts_locked()
                candidate_ts = self._resolve_write_ts_locked(
                    scrubbed, has_explicit_ts
                )
                line = _serialize_bounded(scrubbed)
                self._emit_line_locked(line, candidate_ts)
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
        return iter_lines_reverse(snap, start_pos, state)

    def _open_snapshots_locked(
        self,
        stack: contextlib.ExitStack,
        files: list[str],
        state: _ScanState,
    ) -> tuple[bool, list[_FileSnapshot]]:
        snapshots: list[_FileSnapshot] = []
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
        return ever_write_failed, snapshots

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
        state = _ScanState(remaining_bytes=self._scan_budget_bytes)
        with contextlib.ExitStack() as stack:
            with self._lock:
                ever_write_failed, snapshots = self._open_snapshots_locked(
                    stack, files, state
                )
            return query_snapshots(
                snapshots,
                params,
                state,
                ever_write_failed,
                iter_lines=self._iter_lines_reverse,
            )
