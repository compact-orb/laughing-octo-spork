"""Append-only rotated JSONL audit logger and chunked backward reader."""

from __future__ import annotations

import base64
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


def _serialize_bounded(record: dict[str, Any]) -> str:
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    bounded = dict(record)
    bounded["truncated"] = True
    summary = bounded.get("summary")
    if isinstance(summary, dict):
        new_summary: dict[str, Any] = {}
        for k, v in summary.items():
            if isinstance(v, str) and len(v) > 256:
                new_summary[k] = v[:256] + "...[truncated]"
            else:
                new_summary[k] = v
        bounded["summary"] = new_summary
    line = json.dumps(bounded, ensure_ascii=False, separators=(",", ":"))
    if len(line.encode("utf-8")) <= RECORD_CAP_BYTES:
        return line
    bounded["summary"] = {"note": "summary omitted (exceeded 8 KiB cap)"}
    return json.dumps(bounded, ensure_ascii=False, separators=(",", ":"))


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

    def close(self) -> None:
        with self._lock:
            if self._handler is not None:
                try:
                    self._handler.close()
                except OSError:
                    pass
                self._handler = None

    def is_writable(self) -> bool:
        if not os.path.isdir(self._state_dir):
            return False
        if not os.access(self._state_dir, os.W_OK | os.X_OK):
            return False
        if os.path.exists(self._log_path):
            return os.access(self._log_path, os.W_OK)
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
            except Exception as exc:
                # Sticky until restart so read_audit_log surfaces prior loss.
                self._degraded = True
                self.close_unlocked()
                raise AuditWriteError(f"audit write failed: {exc}") from exc

    def close_unlocked(self) -> None:
        if self._handler is not None:
            try:
                self._handler.close()
            except OSError:
                pass
            self._handler = None

    def _iter_lines_reverse(
        self, path: str, budget: list[int]
    ) -> Iterator[bytes]:
        # budget is a shared 4 MiB cap across rotated files to bound scan I/O.
        try:
            fh = open(path, "rb")
        except OSError:
            return
        with fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            rem = b""
            while pos > 0 and budget[0] > 0:
                to_read = min(READ_CHUNK_BYTES, pos, budget[0])
                pos -= to_read
                budget[0] -= to_read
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

    def query(
        self,
        since: str | None = None,
        until: str | None = None,
        tool: str | None = None,
        request_id: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise InvalidCursorError("limit must be an integer")
        if not (1 <= limit <= MAX_QUERY_LIMIT):
            raise InvalidCursorError(f"limit must be 1..{MAX_QUERY_LIMIT}")

        since_dt = _parse_rfc3339(since, "since") if since is not None else None
        until_dt = _parse_rfc3339(until, "until") if until is not None else None
        cursor_key: tuple[dt.datetime, str, int] | None = None
        if cursor is not None:
            c_ts, c_rid, c_phase = _decode_cursor(cursor)
            cursor_key = (c_ts, c_rid, _phase_rank(c_phase))

        files = [self._log_path] + [
            f"{self._log_path}.{i}" for i in range(1, self._backup_count + 1)
        ]
        entries: list[dict[str, Any]] = []
        corrupt_seen = False
        budget = [self._scan_budget_bytes]
        exhausted_budget = False
        has_more = False

        with self._lock:
            degraded_latch = self._degraded

        for fpath in files:
            if not os.path.isfile(fpath):
                continue
            for raw_line in self._iter_lines_reverse(fpath, budget):
                try:
                    entry = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    corrupt_seen = True
                    continue
                if not isinstance(entry, dict):
                    corrupt_seen = True
                    continue
                try:
                    ekey = _entry_key(entry)
                except InvalidCursorError:
                    corrupt_seen = True
                    continue
                if cursor_key is not None and ekey >= cursor_key:
                    continue
                if since_dt is not None and ekey[0] < since_dt:
                    continue
                if until_dt is not None and ekey[0] > until_dt:
                    continue
                if tool is not None and entry.get("tool") != tool:
                    continue
                if (
                    request_id is not None
                    and entry.get("request_id") != request_id
                ):
                    continue
                if len(entries) >= limit:
                    has_more = True
                    break
                entries.append(entry)
            if has_more:
                break
            if budget[0] <= 0:
                exhausted_budget = True
                break

        next_cursor: str | None = None
        if (has_more or exhausted_budget) and entries:
            last = entries[-1]
            next_cursor = _encode_cursor(
                str(last["ts"]),
                str(last["request_id"]),
                str(last["phase"]),
            )
        return {
            "entries": entries,
            "next_cursor": next_cursor,
            "audit_degraded": degraded_latch or corrupt_seen,
        }
