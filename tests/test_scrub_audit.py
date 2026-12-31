"""Unit tests for laughing_octo_spork.scrub and laughing_octo_spork.audit."""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.parse
from typing import Any
from unittest import mock

from laughing_octo_spork import audit_reader
from laughing_octo_spork.audit import (
    AuditLogger,
    AuditWriteError,
    InvalidCursorError,
    RECORD_CAP_BYTES,
    SCHEMA_VERSION,
    _decode_cursor,
    _encode_cursor,
)
from laughing_octo_spork.config import (
    AppConfig,
    S3Config,
    ColabAdcConfig,
    GcpSaConfig,
    GitHubAppConfig,
)
from laughing_octo_spork.dispatch import BrokerApp
from laughing_octo_spork.scrub import _CI_CUE_CHUNK_CHARS, SecretScrubber
from laughing_octo_spork.sse import process_sse_frame
from tests.helpers import overdeep_json_bytes


class TestScrubAndAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.scrubber = SecretScrubber()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_exact_value_ttl_and_url_encoded(self) -> None:
        now = [100.0]
        sc = SecretScrubber(max_entries=2, ttl_s=10.0, clock=lambda: now[0])
        raw = "opaque/secret+value=="
        enc = urllib.parse.quote(raw, safe="")
        sc.register_secret(raw)
        self.assertEqual(
            sc.scrub_text(f"a={raw}&b={enc}"), "a=[REDACTED]&b=[REDACTED]"
        )
        now[0] = 111.0
        self.assertIn(raw, sc.scrub_text(raw))

    def test_regex_patterns_preserve_aws_param_names(self) -> None:
        text = (
            "ya29.abc-123 ghs_xyz987 ghp_abc123 github_pat_foo999 "
            "Bearer secretbearer "
            "X-Colab-Runtime-Proxy-Token: proxy-tok-123 "
            "https://x?X-Amz-Signature=deadbeef&X-Amz-Credential=ak%2Fscope"
            "&X-Amz-Security-Token=tok&AWSAccessKeyId=AK123\n"
            "Authorization: AWS4-HMAC-SHA256 Credential=abc, Signature=def\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMII\n"
            "-----END RSA PRIVATE KEY-----"
        )
        out = self.scrubber.scrub_text(text)
        for leak in (
            "ya29.abc-123",
            "ghs_xyz987",
            "ghp_abc123",
            "github_pat_foo999",
            "secretbearer",
            "proxy-tok-123",
            "deadbeef",
            "ak%2Fscope",
            "AK123",
            "Credential=abc",
            "MII",
        ):
            self.assertNotIn(leak, out)
        self.assertIn("X-Amz-Signature=[REDACTED]", out)
        self.assertIn("X-Amz-Credential=[REDACTED]", out)
        self.assertIn("X-Amz-Security-Token=[REDACTED]", out)
        self.assertIn("AWSAccessKeyId=[REDACTED]", out)

    def test_schema_version_and_8kib_truncation(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            audit.write_event(
                {
                    "request_id": "req-1",
                    "tool": "execute_code",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {"blob": "x" * 20000},
                }
            )
            res = audit.query(limit=10)
            self.assertEqual(len(res["entries"]), 1)
            entry = res["entries"][0]
            self.assertEqual(entry["schema_version"], SCHEMA_VERSION)
            self.assertTrue(entry["truncated"])
            raw = json.dumps(entry).encode("utf-8")
            self.assertLessEqual(len(raw), RECORD_CAP_BYTES)
        finally:
            audit.close()

    def test_rotation_same_second_cursor_and_scan_cap(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=600,
            backup_count=4,
            scan_budget_bytes=1200,
        )
        try:
            ts = "2026-12-29T09:15:00.000001Z"
            for i in range(6):
                for phase, st in (("started", "pending"), ("completed", "ok")):
                    audit.write_event(
                        {
                            "ts": ts,
                            "request_id": f"r-{i:02d}",
                            "tool": "execute_code",
                            "phase": phase,
                            "status": st,
                            "summary": {"idx": i, "pad": "a" * 80},
                        }
                    )
            self.assertTrue(
                os.path.exists(os.path.join(self._tmp.name, "audit.jsonl.1"))
            )
            page1 = audit.query(limit=2)
            self.assertEqual(len(page1["entries"]), 2)
            self.assertIsNotNone(page1["next_cursor"])
            page2 = audit.query(limit=2, cursor=page1["next_cursor"])
            ids1 = [(e["request_id"], e["phase"]) for e in page1["entries"]]
            ids2 = [(e["request_id"], e["phase"]) for e in page2["entries"]]
            self.assertEqual(set(ids1) & set(ids2), set())
        finally:
            audit.close()

    def test_invalid_cursor_and_corrupt_line_degraded(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            with self.assertRaises(InvalidCursorError) as c_ctx:
                audit.query(cursor="!!!not-base64!!!")
            self.assertIn("next_cursor", str(c_ctx.exception))
            with self.assertRaises(InvalidCursorError):
                audit.query(limit=201)
            with self.assertRaises(InvalidCursorError) as t_ctx:
                audit.query(since="not-a-date")
            self.assertIn("2026-12-29T00:00:00Z", str(t_ctx.exception))
            with self.assertRaises(InvalidCursorError) as tz_ctx:
                audit.query(until="2026-12-29T00:00:00")
            self.assertIn("2026-12-29T00:00:00Z", str(tz_ctx.exception))
            audit.write_event(
                {
                    "request_id": "ok-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            with open(
                os.path.join(self._tmp.name, "audit.jsonl"),
                "a",
                encoding="utf-8",
            ) as fh:
                fh.write("{broken-json\n")
            res = audit.query(limit=10)
            self.assertTrue(res["audit_degraded"])
            self.assertEqual(len(res["entries"]), 1)
        finally:
            audit.close()

    def test_overdeep_cursor_and_audit_line_degraded(self) -> None:
        over_body = overdeep_json_bytes()
        self.assertLess(len(over_body), audit_reader.SCAN_BUDGET_BYTES)
        # Python 3.14 C-stack recursion limit requires >64 KiB JSON nesting.
        chunk_cap = max(audit_reader.READ_CHUNK_BYTES, len(over_body) + 1024)
        over_cursor = base64.urlsafe_b64encode(over_body).decode("ascii")

        with (
            mock.patch(
                "laughing_octo_spork.audit_reader.READ_CHUNK_BYTES",
                chunk_cap,
            ),
            mock.patch(
                "laughing_octo_spork.audit.READ_CHUNK_BYTES",
                chunk_cap,
            ),
        ):
            audit = AuditLogger(self._tmp.name, self.scrubber)
            try:
                with self.assertRaises(InvalidCursorError) as c_ctx:
                    audit.query(cursor=over_cursor)
                self.assertIn("next_cursor", str(c_ctx.exception))

                audit.write_event(
                    {
                        "request_id": "ok-1",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
                log_path = os.path.join(self._tmp.name, "audit.jsonl")
                with open(log_path, "ab") as fh:
                    fh.write(over_body + b"\n")

                res = audit.query(limit=10)
                self.assertTrue(res["audit_degraded"])
                self.assertEqual(
                    [e["request_id"] for e in res["entries"]], ["ok-1"]
                )

                bounded = audit.query(
                    since="2000-01-01T00:00:00Z",
                    until="2099-01-01T00:00:00Z",
                    limit=10,
                )
                self.assertTrue(bounded["audit_degraded"])
                self.assertEqual(
                    [e["request_id"] for e in bounded["entries"]], ["ok-1"]
                )
            finally:
                audit.close()

            # Verify _seed_last_ts_locked tolerates an over-deep tail line on
            # restart and preserves monotonicity for subsequent writes.
            restarted = AuditLogger(self._tmp.name, self.scrubber)
            try:
                restarted.write_event(
                    {
                        "request_id": "ok-2",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
                res2 = restarted.query(limit=10)
                self.assertTrue(res2["audit_degraded"])
                self.assertEqual(
                    [e["request_id"] for e in res2["entries"]],
                    ["ok-2", "ok-1"],
                )
            finally:
                restarted.close()

    def test_oversized_int_cursor_and_audit_line_degraded(self) -> None:
        oversized = ('{"big": ' + ("9" * 4301) + "}").encode("utf-8")
        self.assertIsNone(audit_reader._decode_entry(oversized))
        bad_cursor = base64.urlsafe_b64encode(oversized).decode("ascii")

        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            with self.assertRaises(InvalidCursorError) as c_ctx:
                audit.query(cursor=bad_cursor)
            self.assertIn("next_cursor", str(c_ctx.exception))

            audit.write_event(
                {
                    "request_id": "ok-bigint-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            log_path = os.path.join(self._tmp.name, "audit.jsonl")
            with open(log_path, "ab") as fh:
                fh.write(oversized + b"\n")

            res = audit.query(limit=10)
            self.assertTrue(res["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in res["entries"]], ["ok-bigint-1"]
            )
        finally:
            audit.close()

        # Verify _seed_last_ts_locked tolerates an oversized-int tail line on
        # restart and preserves subsequent writes and queries.
        restarted = AuditLogger(self._tmp.name, self.scrubber)
        try:
            restarted.write_event(
                {
                    "request_id": "ok-bigint-2",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            res2 = restarted.query(limit=10)
            self.assertTrue(res2["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in res2["entries"]],
                ["ok-bigint-2", "ok-bigint-1"],
            )
        finally:
            restarted.close()

    def test_concurrent_write_rotate_safety(self) -> None:  # noqa: C901
        audit = AuditLogger(
            self._tmp.name, self.scrubber, max_bytes=1024, backup_count=4
        )
        errors: list[Exception] = []
        stop_readers = threading.Event()
        queries_run = [0]

        def _worker(tid: int) -> None:
            try:
                for i in range(15):
                    audit.write_event(
                        {
                            "request_id": f"t{tid}-{i}",
                            "tool": "s3_list",
                            "phase": "completed",
                            "status": "ok",
                            "summary": {"p": "z" * 120},
                        }
                    )
            except Exception as exc:
                errors.append(exc)

        def _reader() -> None:
            try:
                while not stop_readers.is_set():
                    res = audit.query(limit=200)
                    queries_run[0] += 1
                    if res["audit_degraded"]:
                        raise AssertionError("unexpected audit_degraded")
                    keys = [
                        (e["ts"], e["request_id"], e["phase"])
                        for e in res["entries"]
                    ]
                    if len(keys) != len(set(keys)):
                        raise AssertionError("duplicate entries in query")
            except Exception as exc:
                errors.append(exc)

        try:
            writers = [
                threading.Thread(target=_worker, args=(t,)) for t in range(4)
            ]
            readers = [threading.Thread(target=_reader) for _ in range(2)]
            for th in readers:
                th.start()
            for th in writers:
                th.start()
            for th in writers:
                th.join()
            stop_readers.set()
            for th in readers:
                th.join()
            self.assertEqual(errors, [])
            self.assertGreater(queries_run[0], 0)
            res = audit.query(limit=200)
            self.assertFalse(res["audit_degraded"])
            keys = [
                (e["ts"], e["request_id"], e["phase"])
                for e in res["entries"]
            ]
            self.assertEqual(len(keys), len(set(keys)))
        finally:
            audit.close()

    def test_scan_budget_zero_match_and_partial_match_cursors(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=100_000,
            backup_count=4,
            scan_budget_bytes=900,
        )
        try:
            for i in range(2):
                audit.write_event(
                    {
                        "ts": f"2026-12-29T09:00:0{i}.000001Z",
                        "request_id": f"match-old-{i}",
                        "tool": "target_tool",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "m" * 100},
                    }
                )
            for i in range(8):
                audit.write_event(
                    {
                        "ts": f"2026-12-29T09:01:0{i}.000001Z",
                        "request_id": f"noise-{i}",
                        "tool": "other_tool",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "n" * 120},
                    }
                )

            # Zero-match budget exhaustion anchors next_cursor to last_scanned.
            page1 = audit.query(tool="target_tool", limit=5)
            self.assertEqual(page1["entries"], [])
            self.assertIsNotNone(page1["next_cursor"])
            _, c_rid, c_phase, c_fid, c_off = _decode_cursor(
                str(page1["next_cursor"])
            )
            self.assertTrue(c_rid.startswith("noise-"))
            self.assertEqual(c_phase, "completed")
            self.assertIsNotNone(c_fid)
            self.assertIsNotNone(c_off)

            # Consecutive budget-capped pages advance via positioned cursor
            # until the older matching entries are returned.
            collected: list[str] = []
            cur: str | None = page1["next_cursor"]
            pages = 0
            while cur is not None:
                pages += 1
                self.assertLess(pages, 20)
                nxt = audit.query(tool="target_tool", limit=5, cursor=cur)
                collected.extend(e["request_id"] for e in nxt["entries"])
                cur = nxt["next_cursor"]
            self.assertEqual(collected, ["match-old-1", "match-old-0"])

            # Partial-match budget exhaustion anchors cursor to last_scanned
            # rather than entries[-1].
            audit.write_event(
                {
                    "ts": "2026-12-29T09:02:00.000001Z",
                    "request_id": "match-new-0",
                    "tool": "target_tool",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {"pad": "p" * 80},
                }
            )
            partial = audit.query(tool="target_tool", limit=5)
            self.assertEqual(
                [e["request_id"] for e in partial["entries"]],
                ["match-new-0"],
            )
            self.assertIsNotNone(partial["next_cursor"])
            _, p_rid, _, _, _ = _decode_cursor(str(partial["next_cursor"]))
            self.assertNotEqual(p_rid, "match-new-0")
            self.assertTrue(p_rid.startswith("noise-"))
        finally:
            audit.close()

    def test_is_writable_and_degraded_recovery(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            self.assertFalse(hasattr(audit, "close_unlocked"))
            self.assertTrue(audit.is_writable())
            self.assertFalse(audit.degraded)

            # Directory collision fails is_writable and latches degraded.
            os.mkdir(log_path)
            self.assertFalse(audit.is_writable())
            with self.assertRaises(AuditWriteError):
                audit.write_event(
                    {
                        "request_id": "dir-fail",
                        "tool": "s3_list",
                        "phase": "started",
                        "status": "pending",
                    }
                )
            self.assertTrue(audit.degraded)
            os.rmdir(log_path)

            # Still not writable while degraded even after directory is gone.
            self.assertFalse(audit.is_writable())

            # Subsequent successful write clears live degraded state, while
            # read_audit_log retains sticky audit_degraded until restart.
            audit.write_event(
                {
                    "request_id": "recover-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            self.assertFalse(audit.degraded)
            self.assertTrue(audit.is_writable())
            qres = audit.query(limit=10)
            self.assertTrue(qres["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in qres["entries"]], ["recover-1"]
            )
            audit.close()

            # Broken symlink fails is_writable.
            os.unlink(log_path)
            os.symlink(os.path.join(self._tmp.name, "missing-target"), log_path)
            self.assertFalse(audit.is_writable())
        finally:
            if os.path.isdir(log_path):
                os.rmdir(log_path)
            elif os.path.islink(log_path):
                os.unlink(log_path)
            audit.close()

    def test_unreadable_audit_file_sets_degraded(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            audit.write_event(
                {
                    "request_id": "perm-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            audit.close()
            os.chmod(log_path, 0o000)
            res = audit.query(limit=10)
            self.assertEqual(res["entries"], [])
            self.assertTrue(res["audit_degraded"])
        finally:
            if os.path.exists(log_path):
                os.chmod(log_path, 0o600)
            audit.close()

    def test_oversized_non_summary_fields_respect_8kib_cap(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            audit.write_event(
                {
                    "request_id": "r" * 9004,
                    "tool": "execute_code",
                    "phase": "completed",
                    "status": "error",
                    "error_class": "e" * 5000,
                    "summary": {"note": "small"},
                }
            )
            with open(log_path, "rb") as fh:
                lines = [ln.rstrip(b"\n") for ln in fh if ln.strip()]
            self.assertEqual(len(lines), 1)
            self.assertLessEqual(len(lines[0]), RECORD_CAP_BYTES)
            entry = json.loads(lines[0].decode("utf-8"))
            self.assertTrue(entry["truncated"])
            for key in (
                "schema_version",
                "ts",
                "request_id",
                "tool",
                "phase",
                "status",
                "truncated",
                "summary",
            ):
                self.assertIn(key, entry)
        finally:
            audit.close()

    def test_pagination_beyond_budget_and_live_rotation(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=10_000,
            backup_count=2,
            scan_budget_bytes=2000,
        )
        try:
            base = dt.datetime(2026, 12, 29, 9, 0, 0, tzinfo=dt.timezone.utc)
            for i in range(40):
                ts = (base + dt.timedelta(seconds=i)).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": f"ev-{i:02d}",
                        "tool": "execute_code",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "x" * 240},
                    }
                )
            self.assertTrue(
                os.path.exists(os.path.join(self._tmp.name, "audit.jsonl.1"))
            )
            seen: list[str] = []
            cur: str | None = None
            while True:
                page = audit.query(limit=5, cursor=cur)
                self.assertFalse(page["audit_degraded"])
                seen.extend(e["request_id"] for e in page["entries"])
                cur = page["next_cursor"]
                if cur is None:
                    break
            expected = [f"ev-{i:02d}" for i in reversed(range(40))]
            self.assertEqual(seen, expected)

            # Live rotation mid-pagination resolves rotated file by identity.
            p1 = audit.query(limit=5)
            self.assertIsNotNone(p1["next_cursor"])
            p1_ids = [e["request_id"] for e in p1["entries"]]
            for i in range(40, 80):
                ts = (base + dt.timedelta(seconds=i)).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": f"ev-{i:02d}",
                        "tool": "execute_code",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "y" * 240},
                    }
                )
            p2 = audit.query(limit=5, cursor=p1["next_cursor"])
            p2_ids = [e["request_id"] for e in p2["entries"]]
            self.assertGreater(len(p2_ids), 0)
            self.assertEqual(set(p1_ids) & set(p2_ids), set())
            last_p1 = int(p1_ids[-1].split("-")[1])
            self.assertEqual(
                p2_ids,
                [f"ev-{last_p1 - 1 - k:02d}" for k in range(len(p2_ids))],
            )
        finally:
            audit.close()

    def test_legacy_evicted_and_invalid_cursors_and_time_pruning(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=4000,
            backup_count=4,
            scan_budget_bytes=1200,
        )
        try:
            base = dt.datetime(2026, 12, 29, 8, 0, 0, tzinfo=dt.timezone.utc)
            for i in range(30):
                ts = (base + dt.timedelta(seconds=i * 10)).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": f"t-{i:02d}",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "k" * 180},
                    }
                )
            # Legacy 3-element cursor fallback via binary search.
            ts_mid = (base + dt.timedelta(seconds=150)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            legacy_cur = _encode_cursor(ts_mid, "t-15", "completed")
            legacy_ids: list[str] = []
            cur_l: str | None = legacy_cur
            while cur_l is not None and len(legacy_ids) < 5:
                res = audit.query(limit=5 - len(legacy_ids), cursor=cur_l)
                legacy_ids.extend(e["request_id"] for e in res["entries"])
                cur_l = res["next_cursor"]
            self.assertEqual(
                legacy_ids,
                ["t-14", "t-13", "t-12", "t-11", "t-10"],
            )

            # Evicted file_id and mismatched offset fall back cleanly.
            evicted_cur = _encode_cursor(
                ts_mid, "t-15", "completed", file_id="deadbeef" * 4,
                byte_offset=999999,
            )
            evicted_ids: list[str] = []
            cur_e: str | None = evicted_cur
            while cur_e is not None and len(evicted_ids) < 3:
                res_ev = audit.query(limit=3 - len(evicted_ids), cursor=cur_e)
                evicted_ids.extend(e["request_id"] for e in res_ev["entries"])
                cur_e = res_ev["next_cursor"]
            self.assertEqual(evicted_ids, ["t-14", "t-13", "t-12"])

            # since/until pruning returns exact window.
            since_s = (base + dt.timedelta(seconds=50)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            until_s = (base + dt.timedelta(seconds=80)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            win_ids: list[str] = []
            cur_w: str | None = None
            while True:
                window = audit.query(
                    since=since_s, until=until_s, limit=10, cursor=cur_w
                )
                win_ids.extend(e["request_id"] for e in window["entries"])
                cur_w = window["next_cursor"]
                if cur_w is None:
                    break
            self.assertEqual(win_ids, ["t-08", "t-07", "t-06", "t-05"])

            # Invalid/tampered/negative-offset cursors raise InvalidCursorError.
            bad_payloads: list[Any] = [
                [ts_mid, "t-15", "completed", "abc", -1],
                [ts_mid, "t-15", "completed", "abc", True],
                [ts_mid, "t-15", "completed", "", 0],
                [ts_mid, "t-15", "completed", "abc"],
                [ts_mid, "t-15", "completed", 123, 0],
            ]
            for payload in bad_payloads:
                tok = base64.urlsafe_b64encode(
                    json.dumps(payload).encode("utf-8")
                ).decode("ascii")
                with self.assertRaises(InvalidCursorError):
                    audit.query(cursor=tok)
        finally:
            audit.close()

    def test_non_blocking_write_and_is_writable_during_slow_query(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        in_scan = threading.Event()
        release_scan = threading.Event()
        orig_iter = audit._iter_lines_reverse

        def _slow_iter(*args: Any, **kwargs: Any) -> Any:
            for item in orig_iter(*args, **kwargs):
                in_scan.set()
                release_scan.wait(timeout=5)
                yield item

        try:
            audit.write_event(
                {
                    "request_id": "seed-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            query_out: list[dict[str, Any]] = []
            with mock.patch.object(
                audit, "_iter_lines_reverse", side_effect=_slow_iter
            ):
                th = threading.Thread(
                    target=lambda: query_out.append(audit.query(limit=10))
                )
                th.start()
                self.assertTrue(in_scan.wait(timeout=5))
                # Must not block on self._lock while query is scanning.
                self.assertTrue(audit.is_writable())
                self.assertFalse(audit.degraded)
                audit.write_event(
                    {
                        "request_id": "concurrent-2",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
                release_scan.set()
                th.join(timeout=5)
            self.assertEqual(len(query_out), 1)
            self.assertEqual(
                [e["request_id"] for e in query_out[0]["entries"]],
                ["seed-1"],
            )
        finally:
            release_scan.set()
            audit.close()

    def test_monotonic_timestamps_concurrent_clock_step_and_restart(
        self,
    ) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            errors: list[Exception] = []

            def _writer(tid: int) -> None:
                try:
                    for i in range(15):
                        audit.write_event(
                            {
                                "request_id": f"m-{tid}-{i}",
                                "tool": "s3_list",
                                "phase": "completed",
                                "status": "ok",
                            }
                        )
                except Exception as exc:
                    errors.append(exc)

            threads = [
                threading.Thread(target=_writer, args=(t,)) for t in range(4)
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            self.assertEqual(errors, [])

            # Full cursor pagination must return all 60 records.
            all_ids: list[str] = []
            cur: str | None = None
            while True:
                page = audit.query(limit=7, cursor=cur)
                all_ids.extend(e["request_id"] for e in page["entries"])
                cur = page["next_cursor"]
                if cur is None:
                    break
            self.assertEqual(len(all_ids), 60)
            self.assertEqual(len(set(all_ids)), 60)

            # Backward wall-clock step stays strictly monotonic.
            real_fromisoformat = dt.datetime.fromisoformat
            t_future = dt.datetime(
                2030, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc
            )
            t_past = dt.datetime(
                2025, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc
            )
            with mock.patch("laughing_octo_spork.audit.dt.datetime") as mock_dt:
                mock_dt.now.side_effect = [t_future, t_past, t_past]
                mock_dt.fromisoformat.side_effect = real_fromisoformat
                audit.write_event(
                    {
                        "request_id": "clk-0",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
                audit.write_event(
                    {
                        "request_id": "clk-1",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
            audit.close()

            # New AuditLogger instance seeds _last_ts from tail of audit.jsonl.
            restarted = AuditLogger(self._tmp.name, self.scrubber)
            try:
                with mock.patch(
                    "laughing_octo_spork.audit.dt.datetime"
                ) as mock_dt:
                    mock_dt.now.return_value = t_past
                    mock_dt.fromisoformat.side_effect = real_fromisoformat
                    restarted.write_event(
                        {
                            "request_id": "clk-2",
                            "tool": "s3_list",
                            "phase": "completed",
                            "status": "ok",
                        }
                    )
                res = restarted.query(limit=3)
                rids = [e["request_id"] for e in res["entries"]]
                self.assertEqual(rids, ["clk-2", "clk-1", "clk-0"])
                ts_vals = [e["ts"] for e in res["entries"]]
                self.assertGreater(ts_vals[0], ts_vals[1])
                self.assertGreater(ts_vals[1], ts_vals[2])
            finally:
                restarted.close()
        finally:
            audit.close()

    def test_corrupt_and_non_monotonic_fallback_sets_degraded(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            # Non-monotonic manual timestamps + corrupt mid-file line.
            lines = [
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ts": "2026-12-29T10:00:00.000000Z",
                        "request_id": "n-0",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                ),
                "{corrupt-json-line",
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ts": "2026-12-29T10:00:20.000000Z",
                        "request_id": "n-2",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                ),
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ts": "2026-12-29T10:00:10.000000Z",
                        "request_id": "n-1",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                ),
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ts": "2026-12-29T10:00:30.000000Z",
                        "request_id": "n-3",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                ),
            ]
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            res = audit.query(until="2026-12-29T10:00:15.000000Z", limit=10)
            self.assertTrue(res["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in res["entries"]], ["n-1", "n-0"]
            )
        finally:
            audit.close()

    def test_write_event_after_close_raises_and_keeps_handler_none(
        self,
    ) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        audit.write_event(
            {
                "request_id": "before-close",
                "tool": "s3_list",
                "phase": "completed",
                "status": "ok",
            }
        )
        audit.close()
        self.assertIsNone(audit._handler)
        with self.assertRaises(AuditWriteError):
            audit.write_event(
                {
                    "request_id": "after-close",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
        self.assertIsNone(audit._handler)

    def test_is_writable_false_after_close_and_healthz_503(self) -> None:
        cfg = AppConfig(
            host="127.0.0.1",
            port=8003,
            credentials_dir=self._tmp.name,
            state_dir=self._tmp.name,
            colab_adc=ColabAdcConfig(
                client_id="cid",
                client_secret="csec",
                refresh_token="rtok",
                quota_project_id="proj-1",
            ),
            gcp_sa=None,
            github_app=None,
            s3=None,
        )
        app = BrokerApp(cfg, scrubber=self.scrubber)
        try:
            self.assertTrue(app.audit.is_writable())
            code, body = app.healthz()
            self.assertEqual(code, 200)
            self.assertTrue(body["ok"])
            self.assertTrue(body["audit_log_writable"])

            app.audit.close()
            self.assertFalse(app.audit.is_writable())
            code2, body2 = app.healthz()
            self.assertEqual(code2, 503)
            self.assertFalse(body2["ok"])
            self.assertFalse(body2["audit_log_writable"])
        finally:
            app.audit.close()

        # Verify broken symlink check on an open AuditLogger.
        open_audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            if os.path.lexists(log_path):
                os.unlink(log_path)
            os.symlink(os.path.join(self._tmp.name, "no-such-file"), log_path)
            self.assertFalse(open_audit.is_writable())
        finally:
            if os.path.islink(log_path):
                os.unlink(log_path)
            open_audit.close()

    def test_cursor_and_until_across_rotated_files_uses_bsearch(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=2000,
            backup_count=4,
            scan_budget_bytes=2000,
        )
        try:
            base = dt.datetime(2026, 12, 29, 8, 0, 0, tzinfo=dt.timezone.utc)
            for i in range(40):
                ts = (base + dt.timedelta(seconds=i * 30)).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": f"rot-{i:02d}",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "r" * 180},
                    }
                )
            self.assertTrue(
                os.path.exists(os.path.join(self._tmp.name, "audit.jsonl.1"))
            )
            self.assertTrue(
                os.path.exists(os.path.join(self._tmp.name, "audit.jsonl.2"))
            )

            # Anchor cursor in audit.jsonl (active file).
            page1 = audit.query(limit=1)
            cur = str(page1["next_cursor"])
            self.assertEqual(page1["entries"][0]["request_id"], "rot-39")

            # Pick an until timestamp inside audit.jsonl.1 (older rotated file).
            with open(
                os.path.join(self._tmp.name, "audit.jsonl.1"), "rb"
            ) as fh:
                rot1_entries = [
                    json.loads(ln.decode("utf-8"))
                    for ln in fh.read().splitlines()
                    if ln
                ]
            mid_entry = rot1_entries[len(rot1_entries) // 2]
            until_ts = str(mid_entry["ts"])
            since_ts = str(rot1_entries[0]["ts"])

            bsearch_calls = 0
            orig_bsearch = audit_reader._bsearch_upper_offset

            def _spy_bsearch(*args: Any, **kwargs: Any) -> int:
                nonlocal bsearch_calls
                bsearch_calls += 1
                return orig_bsearch(*args, **kwargs)

            with mock.patch.object(
                audit_reader, "_bsearch_upper_offset", side_effect=_spy_bsearch
            ):
                res = audit.query(
                    since=since_ts, until=until_ts, limit=50, cursor=cur
                )
            self.assertGreaterEqual(bsearch_calls, 1)
            got_ids = [e["request_id"] for e in res["entries"]]
            expected_ids = [
                e["request_id"]
                for e in reversed(rot1_entries)
                if e["ts"] <= until_ts
            ]
            self.assertEqual(got_ids, expected_ids)
            self.assertIsNone(res["next_cursor"])
        finally:
            audit.close()

    def test_corrupt_budget_exhaustion_with_and_without_newlines(self) -> None:
        for mode in ("with_newlines", "without_newlines", "exact_budget"):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as tmpdir:
                    budget = 1024
                    audit = AuditLogger(
                        tmpdir,
                        self.scrubber,
                        max_bytes=100_000,
                        backup_count=2,
                        scan_budget_bytes=budget,
                    )
                    try:
                        # Write valid entries in rotated backup audit.jsonl.1.
                        rot1 = os.path.join(tmpdir, "audit.jsonl.1")
                        valid_lines = [
                            json.dumps(
                                {
                                    "schema_version": SCHEMA_VERSION,
                                    "ts": f"2026-12-29T07:00:0{i}.000000Z",
                                    "request_id": f"ok-old-{i}",
                                    "tool": "s3_list",
                                    "phase": "completed",
                                    "status": "ok",
                                }
                            )
                            for i in range(3)
                        ]
                        with open(rot1, "w", encoding="utf-8") as fh:
                            fh.write("\n".join(valid_lines) + "\n")

                        active = os.path.join(tmpdir, "audit.jsonl")
                        if mode == "with_newlines":
                            payload = b"{bad-json\n" * 260
                        elif mode == "without_newlines":
                            payload = b"X" * (budget * 2 + 300)
                        else:
                            payload = b"Y" * budget
                        with open(active, "wb") as fh:
                            fh.write(payload)

                        page1 = audit.query(limit=10)
                        self.assertEqual(page1["entries"], [])
                        self.assertTrue(page1["audit_degraded"])
                        self.assertIsNotNone(page1["next_cursor"])

                        collected: list[str] = []
                        cur: str | None = page1["next_cursor"]
                        pages = 0
                        while cur is not None:
                            pages += 1
                            self.assertLess(pages, 10)
                            nxt = audit.query(limit=10, cursor=cur)
                            collected.extend(
                                e["request_id"] for e in nxt["entries"]
                            )
                            cur = nxt["next_cursor"]
                        self.assertEqual(
                            collected, ["ok-old-2", "ok-old-1", "ok-old-0"]
                        )
                    finally:
                        audit.close()

        # Invalid position-only cursors raise InvalidCursorError.
        audit2 = AuditLogger(self._tmp.name, self.scrubber)
        try:
            for bad in (["pos", "", 0], ["pos", "abc", -1], ["pos", "a", True]):
                tok = base64.urlsafe_b64encode(
                    json.dumps(bad).encode("utf-8")
                ).decode("ascii")
                with self.assertRaises(InvalidCursorError):
                    audit2.query(cursor=tok)
        finally:
            audit2.close()

    def test_since_cutoff_stops_early_and_skips_older_rotated_files(
        self,
    ) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=2000,
            backup_count=4,
            scan_budget_bytes=1200,
        )
        try:
            base = dt.datetime(2026, 12, 29, 6, 0, 0, tzinfo=dt.timezone.utc)
            for i in range(45):
                ts = (base + dt.timedelta(seconds=i * 10)).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": f"sc-{i:02d}",
                        "tool": "execute_code",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "s" * 160},
                    }
                )
            self.assertTrue(
                os.path.exists(os.path.join(self._tmp.name, "audit.jsonl.1"))
            )
            # Only the last 2 entries match since.
            since_s = (base + dt.timedelta(seconds=430)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            scanned_files: list[str] = []
            orig_iter = audit._iter_lines_reverse

            def _spy_iter(
                snap: Any, start_pos: int, state: Any
            ) -> Any:
                scanned_files.append(snap.file_id)
                return orig_iter(snap, start_pos, state)

            with mock.patch.object(
                audit, "_iter_lines_reverse", side_effect=_spy_iter
            ):
                res = audit.query(since=since_s, limit=50)
            self.assertEqual(
                [e["request_id"] for e in res["entries"]], ["sc-44", "sc-43"]
            )
            self.assertIsNone(res["next_cursor"])
            self.assertFalse(res["audit_degraded"])
            # Must stop in active file without scanning rotated backups.
            self.assertEqual(len(scanned_files), 1)
        finally:
            audit.close()

    def test_since_cutoff_safety_margin_and_multipage_since(self) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            max_bytes=100_000,
            backup_count=2,
            scan_budget_bytes=900,
        )
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            # Out-of-order entry within 5s safety margin must not stop scan.
            rows = [
                ("2026-12-29T10:00:00.000000Z", "too-old", "target"),
                ("2026-12-29T10:01:02.000000Z", "in-window-before", "target"),
                ("2026-12-29T10:00:57.000000Z", "within-margin", "target"),
                ("2026-12-29T10:01:05.000000Z", "in-window-after", "target"),
            ]
            with open(log_path, "w", encoding="utf-8") as fh:
                for ts, rid, tool in rows:
                    fh.write(
                        json.dumps(
                            {
                                "schema_version": SCHEMA_VERSION,
                                "ts": ts,
                                "request_id": rid,
                                "tool": tool,
                                "phase": "completed",
                                "status": "ok",
                            }
                        )
                        + "\n"
                    )
            res = audit.query(since="2026-12-29T10:01:00.000000Z", limit=10)
            self.assertEqual(
                [e["request_id"] for e in res["entries"]],
                ["in-window-after", "in-window-before"],
            )
            self.assertIsNone(res["next_cursor"])

            # Multi-page since query exceeding scan_budget_bytes with noise.
            for i in range(8):
                audit.write_event(
                    {
                        "ts": f"2026-12-29T10:02:0{i}.000000Z",
                        "request_id": f"noise-since-{i}",
                        "tool": "other_tool",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"pad": "n" * 140},
                    }
                )
            found: list[str] = []
            cur: str | None = None
            pages = 0
            while True:
                pages += 1
                self.assertLess(pages, 15)
                page = audit.query(
                    since="2026-12-29T10:01:00.000000Z",
                    tool="target",
                    limit=1,
                    cursor=cur,
                )
                found.extend(e["request_id"] for e in page["entries"])
                cur = page["next_cursor"]
                if cur is None:
                    break
            self.assertEqual(found, ["in-window-after", "in-window-before"])
            self.assertGreater(pages, 1)
        finally:
            audit.close()

    def test_audit_writer_and_reader_edge_branches(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            # Validation errors in write_event.
            with self.assertRaises(ValueError):
                audit.write_event({"phase": "bad", "status": "ok"})
            with self.assertRaises(ValueError):
                audit.write_event({"phase": "completed", "status": "bad"})
            # Invalid limit type.
            with self.assertRaises(InvalidCursorError):
                audit.query(limit=True)
            # Explicit non-RFC3339 ts still writes without crashing.
            audit.write_event(
                {
                    "ts": "not-rfc3339",
                    "request_id": "bad-ts",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            # Trigger all _serialize_bounded cascade stages (extra keys + caps).
            huge_rec: dict[str, Any] = {
                "request_id": "r" * 4000,
                "tool": "t" * 4000,
                "phase": "completed",
                "status": "ok",
                "error_class": "e" * 4000,
                "runtime_id": "u" * 4000,
                "execution_id": "x" * 4000,
                "summary": {f"k{i}": "v" * 200 for i in range(60)},
                "extra_unlisted": "z" * 4000,
            }
            audit.write_event(huge_rec)
            # Trigger stage 2 (summary omitted) directly.
            audit.write_event(
                {
                    "request_id": "stage2",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {f"k{i}": "v" * 200 for i in range(60)},
                }
            )
            with open(log_path, "rb") as fh:
                for raw in fh.read().splitlines():
                    self.assertLessEqual(len(raw), RECORD_CAP_BYTES)

            # Corrupt head, corrupt tail, non-dict JSON, and bsearch OSError.
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("[1,2,3]\n")
                fh.write(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "ts": "2026-12-29T10:00:00Z",
                            "phase": "invalid",
                        }
                    )
                    + "\n"
                )
            res = audit.query(until="2026-12-29T10:05:00Z", limit=10)
            self.assertTrue(res["audit_degraded"])
            self.assertEqual(res["entries"], [])

            # Inverted timestamps (first_ts > last_ts) fall back cleanly.
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "ts": "2026-12-29T12:00:00Z",
                            "request_id": "hi",
                            "tool": "s3_list",
                            "phase": "completed",
                            "status": "ok",
                        }
                    )
                    + "\n"
                    + json.dumps(
                        {
                            "schema_version": 1,
                            "ts": "2026-12-29T11:00:00Z",
                            "request_id": "lo",
                            "tool": "s3_list",
                            "phase": "completed",
                            "status": "ok",
                        }
                    )
                    + "\n"
                )
            inv = audit.query(until="2026-12-29T11:30:00Z", limit=10)
            self.assertEqual([e["request_id"] for e in inv["entries"]], ["lo"])
        finally:
            audit.close()

    def test_bounded_cascade_extra_keys_and_reader_error_paths(self) -> None:
        from laughing_octo_spork.audit import (
            _serialize_bounded,
            utc_now_rfc3339,
        )

        self.assertTrue(utc_now_rfc3339().endswith("Z"))

        # Stage 4: non-str extra key survives _truncate_fields(256), dropped.
        stage4_rec: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "ts": "2026-12-29T10:00:00Z",
            "request_id": "s4",
            "tool": "s3_list",
            "phase": "completed",
            "status": "ok",
            "truncated": False,
            "summary": {},
            "extra_blob": [1] * 5000,
        }
        s4_out = json.loads(_serialize_bounded(stage4_rec))
        self.assertTrue(s4_out["truncated"])
        self.assertNotIn("extra_blob", s4_out)

        # Stage 5: multi-byte UTF-8 envelope fields exceed 8 KiB at 256 chars.
        stage5_rec: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "ts": "2026-12-29T10:00:00Z",
            "request_id": "\U0001f525" * 400,
            "tool": "\U0001f525" * 400,
            "phase": "completed",
            "status": "ok",
            "truncated": False,
            "summary": {},
            "error_class": "\U0001f525" * 400,
            "runtime_id": "\U0001f525" * 400,
            "execution_id": "\U0001f525" * 400,
            "upstream_status": "\U0001f525" * 400,
            "bytes_in": "\U0001f525" * 400,
            "bytes_out": "\U0001f525" * 400,
            "duration_ms": "\U0001f525" * 400,
        }
        s5_line = _serialize_bounded(stage5_rec)
        self.assertLessEqual(len(s5_line.encode("utf-8")), RECORD_CAP_BYTES)

        # Cursor and timestamp validation branches.
        with self.assertRaises(InvalidCursorError):
            audit_reader._parse_rfc3339("", "since")
        with self.assertRaises(InvalidCursorError):
            _decode_cursor("   ")
        bad_phase = base64.urlsafe_b64encode(
            json.dumps(["2026-12-29T10:00:00Z", "r1", "bogus"]).encode("utf-8")
        ).decode("ascii")
        with self.assertRaises(InvalidCursorError):
            _decode_cursor(bad_phase)

        # _decode_entry with valid phase but bad timestamp.
        self.assertIsNone(
            audit_reader._decode_entry(
                b'{"phase":"completed","ts":"not-a-ts","request_id":"r"}'
            )
        )

        # Direct _read_line_at, _probe_file_bounds, _bsearch_upper_offset,
        # _resolve_fallback_start, and _locate_cursor_start edge cases.
        log_path = os.path.join(self._tmp.name, "edge.jsonl")
        valid_line = (
            b'{"schema_version":1,"ts":"2026-12-29T10:00:00Z",'
            b'"request_id":"r0","tool":"t","phase":"completed","status":"ok"}'
        )
        with open(log_path, "wb") as fh:
            fh.write(valid_line)
        with open(log_path, "rb") as fh:
            end_pos = len(valid_line)
            self.assertIsNone(audit_reader._read_line_at(fh, -1, end_pos))
            self.assertIsNone(audit_reader._read_line_at(fh, 5, end_pos))
            dec = audit_reader._read_line_at(fh, 0, end_pos)
            self.assertIsNotNone(dec)

        # Binary search hitting corrupt mid-line and OSError paths.
        bsearch_path = os.path.join(self._tmp.name, "bsearch.jsonl")
        rows = [
            json.dumps(
                {
                    "schema_version": 1,
                    "ts": "2026-12-29T10:00:00Z",
                    "request_id": "b0",
                    "phase": "completed",
                }
            ),
            "{corrupt-mid-line",
            json.dumps(
                {
                    "schema_version": 1,
                    "ts": "2026-12-29T10:05:00Z",
                    "request_id": "b2",
                    "phase": "completed",
                }
            ),
        ]
        with open(bsearch_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
        with open(bsearch_path, "rb") as fh:
            st = os.fstat(fh.fileno())
            snap = audit_reader._FileSnapshot(
                fh=fh, end_pos=st.st_size, file_id="fid1"
            )
            state = audit_reader._ScanState(remaining_bytes=10_000)
            target = audit_reader._parse_rfc3339(
                "2026-12-29T10:02:00Z", "until"
            )
            off = audit_reader._resolve_fallback_start(
                snap, snap.end_pos, target, None, state
            )
            self.assertEqual(off, snap.end_pos)
            self.assertTrue(state.corrupt_seen)

            # Empty max_end returns None.
            self.assertIsNone(
                audit_reader._resolve_fallback_start(
                    snap, 0, target, None, state
                )
            )

            # OSError during _probe_file_bounds, _bsearch_upper_offset,
            # and _locate_cursor_start sets read_error.
            with mock.patch.object(
                audit_reader, "_probe_file_bounds", side_effect=OSError("io")
            ):
                s_err = audit_reader._ScanState(remaining_bytes=10_000)
                self.assertIsNone(
                    audit_reader._resolve_fallback_start(
                        snap, snap.end_pos, target, None, s_err
                    )
                )
                self.assertTrue(s_err.read_error)

            with mock.patch.object(
                audit_reader,
                "_bsearch_upper_offset",
                side_effect=OSError("io"),
            ):
                s_err2 = audit_reader._ScanState(remaining_bytes=10_000)
                self.assertIsNone(
                    audit_reader._resolve_fallback_start(
                        snap, snap.end_pos, target, None, s_err2
                    )
                )
                self.assertTrue(s_err2.read_error)

            params_cur = audit_reader._QueryParams(
                since_dt=None,
                until_dt=None,
                tool=None,
                request_id=None,
                limit=10,
                cursor_key=(target, "b0", 1),
                cursor_file_id="fid1",
                cursor_offset=0,
            )
            with mock.patch.object(
                audit_reader, "_read_line_at", side_effect=OSError("io")
            ):
                s_err3 = audit_reader._ScanState(remaining_bytes=10_000)
                self.assertIsNone(
                    audit_reader._locate_cursor_start(
                        [snap], params_cur, s_err3
                    )
                )
                self.assertTrue(s_err3.read_error)
            # Mismatched key at valid offset returns None.
            s_mis = audit_reader._ScanState(remaining_bytes=10_000)
            self.assertIsNone(
                audit_reader._locate_cursor_start([snap], params_cur, s_mis)
            )

    def test_scrubber_parity_unicode_casefold_ttl_and_min_len(self) -> None:
        now = [100.0]
        sc = SecretScrubber(max_entries=8, ttl_s=10.0, clock=lambda: now[0])
        sc.register_secret("super-secret-token-123")
        # Short string (< min_secret_len) skips exact loop and keeps identity.
        short = "ok"
        self.assertIs(sc.scrub_text(short), short)
        self.assertEqual(
            sc.scrub_text("tok=super-secret-token-123"), "tok=[REDACTED]"
        )

        # TTL expiration invalidates cached snapshot precisely at now >= exp.
        now[0] = 109.9
        self.assertEqual(
            sc.scrub_text("super-secret-token-123"), "[REDACTED]"
        )
        now[0] = 110.0
        self.assertEqual(
            sc.scrub_text("super-secret-token-123"), "super-secret-token-123"
        )

        # Mixed-case headers and AWS query params.
        mixed = (
            "bEaReR tok123\n"
            "aUtHoRiZaTiOn: aWs4-HmAc-ShA256 Credential=abc\n"
            "x-CoLaB-rUnTiMe-PrOxY-tOkEn=ptok\n"
            "https://s3?AWSAccessKeyId=AKIA123&X-Amz-Signature=sig999"
        )
        scrubbed = sc.scrub_text(mixed)
        for leak in ("tok123", "Credential=abc", "ptok", "AKIA123", "sig999"):
            self.assertNotIn(leak, scrubbed)
        self.assertIn("AWSAccessKeyId=[REDACTED]", scrubbed)
        self.assertIn("X-Amz-Signature=[REDACTED]", scrubbed)

        # Unicode case-folding edge cases (\u017f long s, \u212a Kelvin sign).
        uni_aws = "Authorization: AW\u017f4-HMAC-\u017fHA256 Credential=uni"
        self.assertNotIn("Credential=uni", sc.scrub_text(uni_aws))
        uni_tok = "X-Colab-Runtime-Proxy-To\u212aen: secret-uni-tok"
        self.assertNotIn("secret-uni-tok", sc.scrub_text(uni_tok))

        # Already-redacted string returns original string identity.
        already = "Bearer [REDACTED]"
        self.assertIs(sc.scrub_text(already), already)

    def test_scrub_obj_identity_tuple_and_single_lock(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("secret-value-999")

        class _CountingLock:
            def __init__(self, inner: threading.Lock) -> None:
                self._inner = inner
                self.acquires = 0

            def __enter__(self) -> bool:
                self.acquires += 1
                return self._inner.__enter__()

            def __exit__(self, *args: Any) -> None:
                self._inner.__exit__(*args)

        counter = _CountingLock(sc._lock)
        sc._lock = counter  # type: ignore[assignment]

        clean_payload: dict[str, Any] = {
            "a": "hello",
            "b": [1, "world", {"c": "Bearer [REDACTED]", "d": ["x", "y"]}],
            "e": {"nested": "clean"},
        }
        out_clean = sc.scrub_obj(clean_payload)
        self.assertIs(out_clean, clean_payload)
        self.assertIs(out_clean["b"], clean_payload["b"])
        self.assertIs(out_clean["e"], clean_payload["e"])
        self.assertEqual(counter.acquires, 1)

        # Dirty nested object allocates only along changed path & keeps sibling.
        dirty_payload: dict[str, Any] = {
            "keep": {"same": "clean"},
            "items": ["clean", "has secret-value-999 here"],
        }
        counter.acquires = 0
        out_dirty = sc.scrub_obj(dirty_payload)
        self.assertIsNot(out_dirty, dirty_payload)
        self.assertIs(out_dirty["keep"], dirty_payload["keep"])
        self.assertEqual(out_dirty["items"], ["clean", "has [REDACTED] here"])
        self.assertEqual(counter.acquires, 1)

        # Tuple converts to list for JSON compatibility.
        self.assertEqual(sc.scrub_obj(("a", "b")), ["a", "b"])

        # process_sse_frame preserves original frame bytes on clean JSON frame.
        clean_frame = b'event: message\ndata: {"result":{"stdout":"ok"}}'
        out_frame, parsed, did_trunc = process_sse_frame(
            clean_frame, is_execute_code=True, scrubber=sc
        )
        self.assertIs(out_frame, clean_frame)
        self.assertEqual(parsed, {"result": {"stdout": "ok"}})
        self.assertFalse(did_trunc)

        dirty_frame = b'data: {"result":{"stdout":"secret-value-999"}}'
        out_dirty_f, parsed_d, _ = process_sse_frame(
            dirty_frame, is_execute_code=True, scrubber=sc
        )
        self.assertNotIn(b"secret-value-999", out_dirty_f)
        self.assertEqual(parsed_d, {"result": {"stdout": "[REDACTED]"}})

    def test_ci_regex_cues_across_chunk_boundaries_and_unicode(self) -> None:
        sc = SecretScrubber()
        cases = [
            ("bEaReR tok-boundary", "tok-boundary", 3),
            (
                "Authorization: aWs4-HmAc-ShA256 Credential=bndry",
                "Credential=bndry",
                22,
            ),
            (
                "Authorization: AW\u017f4-HMAC-\u017fHA256 Credential=uni",
                "Credential=uni",
                22,
            ),
            (
                "x-CoLaB-rUnTiMe-PrOxY-tOkEn=ptok-bndry",
                "ptok-bndry",
                14,
            ),
            (
                "X-Colab-Runtime-Proxy-To\u212aen: uni-ptok",
                "uni-ptok",
                24,
            ),
        ]
        for snippet, leak, split_offset in cases:
            pad = "x" * (_CI_CUE_CHUNK_CHARS - split_offset)
            text = pad + snippet + " tail"
            scrubbed = sc.scrub_text(text)
            self.assertNotIn(leak, scrubbed, msg=snippet)
            self.assertIn("[REDACTED]", scrubbed, msg=snippet)

        # Clean multi-chunk ASCII and non-ASCII strings preserve identity.
        clean_ascii = "a" * (_CI_CUE_CHUNK_CHARS * 2 + 17)
        self.assertIs(sc.scrub_text(clean_ascii), clean_ascii)
        clean_uni = ("a" * (_CI_CUE_CHUNK_CHARS * 2)) + "\U0001f600"
        self.assertIs(sc.scrub_text(clean_uni), clean_uni)

    def test_scrub_text_large_non_ascii_bounded_memory(self) -> None:
        sc = SecretScrubber()
        clean_big = ("a" * (2 * 1024 * 1024 - 1)) + "\U0001f600"

        tracemalloc.start()
        try:
            out_clean = sc.scrub_text(clean_big)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIs(out_clean, clean_big)
        self.assertLess(peak, 1024 * 1024)

        dirty_big = clean_big + " Bearer secret-at-end"
        out_dirty = sc.scrub_text(dirty_big)
        self.assertNotIn("secret-at-end", out_dirty)
        self.assertTrue(out_dirty.endswith(" Bearer [REDACTED]"))

    def test_pem_linear_scanner_equivalence_and_perf(self) -> None:
        sc = SecretScrubber()
        b_rsa = "-----BEGIN RSA PRIVATE KEY-----"
        e_rsa = "-----END RSA PRIVATE KEY-----"
        b_gen = "-----BEGIN PRIVATE KEY-----"
        e_gen = "-----END PRIVATE KEY-----"

        # Single, multiple, empty-body, and nested BEGIN-before-END cases.
        cases = [
            (f"{b_rsa}\nBODY\n{e_rsa}", "[REDACTED]"),
            (f"a {b_gen}{e_gen} b", "a [REDACTED] b"),
            (
                f"x {b_rsa}1{e_rsa} y {b_gen}2{e_gen} z",
                "x [REDACTED] y [REDACTED] z",
            ),
            (
                f"pre {b_gen} mid {b_rsa} body {e_rsa} post",
                "pre [REDACTED] post",
            ),
        ]
        for raw, expected in cases:
            self.assertEqual(sc.scrub_text(raw), expected)

        # Unmatched, reversed, lowercase, and public-key headers keep identity.
        unchanged_cases = [
            f"{e_rsa}\nbody\n{b_rsa}",
            "-----BEGIN private key-----\nabc\n-----END private key-----",
            "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
            f"{b_rsa}\nabc\n-----END PUBLIC KEY-----",
            f"{b_gen}\nno end marker",
        ]
        for text in unchanged_cases:
            self.assertIs(sc.scrub_text(text), text)

        # Linear-time regression: 2,000 unmatched BEGIN markers must finish
        # well under 100 ms (quadratic _PEM_RE previously stalled >1,400 ms).
        unmatched_2k = f"{b_gen}\n" * 2000 + "-----END PUBLIC KEY-----"
        t0 = time.perf_counter()
        out_unmatched = sc.scrub_text(unmatched_2k)
        dt_unmatched = time.perf_counter() - t0
        self.assertIs(out_unmatched, unmatched_2k)
        self.assertLess(dt_unmatched, 0.1)

        mixed_1k = f"{b_gen}secret{e_gen} " + (f"{b_gen}\n" * 1000)
        t1 = time.perf_counter()
        out_mixed = sc.scrub_text(mixed_1k)
        dt_mixed = time.perf_counter() - t1
        self.assertEqual(
            out_mixed, "[REDACTED] " + (f"{b_gen}\n" * 1000)
        )
        self.assertLess(dt_mixed, 0.1)

    def test_ephemeral_secret_ring_does_not_evict_primary_secrets(self) -> None:
        now = [100.0]
        sc = SecretScrubber(max_entries=4, ttl_s=60.0, clock=lambda: now[0])
        rt_tok = "runtime-proxy-token-primary-001"
        jwt_tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.bare-rs256-sig"
        sc.register_secret(rt_tok)
        sc.register_secret(jwt_tok)

        # Flood ephemeral ring far past max_entries.
        for idx in range(80):
            sc.register_ephemeral_secret(f"s3-presign-sig-{idx:04d}-abcdef")

        # Primary tokens remain protected; newest ephemeral sig is scrubbed;
        # oldest ephemeral sig was evicted from its own bounded ring.
        self.assertEqual(sc.scrub_text(f"rt={rt_tok}"), "rt=[REDACTED]")
        self.assertEqual(sc.scrub_text(f"jwt={jwt_tok}"), "jwt=[REDACTED]")
        self.assertEqual(
            sc.scrub_text("sig=s3-presign-sig-0079-abcdef"),
            "sig=[REDACTED]",
        )
        self.assertIn(
            "s3-presign-sig-0000-abcdef",
            sc.scrub_text("sig=s3-presign-sig-0000-abcdef"),
        )

        # Both rings expire cleanly at TTL boundary.
        now[0] = 160.0
        self.assertEqual(sc.scrub_text(rt_tok), rt_tok)
        self.assertEqual(
            sc.scrub_text("s3-presign-sig-0079-abcdef"),
            "s3-presign-sig-0079-abcdef",
        )

    def test_scrub_obj_dict_keys_identity_collisions_sse_and_audit(
        self,
    ) -> None:
        sc = SecretScrubber()
        reg_tok = "inert-registered-secret-token-67890"
        regex_tok = "ya29.INERT-TEST-MARKER-12345"
        sc.register_secret(reg_tok)

        # Regex secret in dict key is scrubbed and allocates a new dict.
        single = {regex_tok: "ok"}
        out_single = sc.scrub_obj(single)
        self.assertEqual(out_single, {"[REDACTED]": "ok"})
        self.assertIsNot(out_single, single)

        # Sibling container keeps identity when only a later key is dirty.
        sibling = {"nested": "clean"}
        mixed: dict[Any, Any] = {
            "keep": sibling,
            42: "num-key",
            (1, 2): f"val-{reg_tok}",
            f"k-{reg_tok}": [{"inner": {regex_tok: "v"}}],
        }
        out_mixed = sc.scrub_obj(mixed)
        self.assertIsNot(out_mixed, mixed)
        self.assertIs(out_mixed["keep"], sibling)
        self.assertEqual(out_mixed[42], "num-key")
        self.assertEqual(out_mixed[(1, 2)], "val-[REDACTED]")
        self.assertEqual(
            out_mixed["k-[REDACTED]"], [{"inner": {"[REDACTED]": "v"}}]
        )

        # Colliding secret keys collapse deterministically without leaking.
        colliding = {regex_tok: "first", reg_tok: "second"}
        out_col = sc.scrub_obj(colliding)
        self.assertEqual(out_col, {"[REDACTED]": "second"})
        self.assertNotIn(regex_tok, json.dumps(out_col))
        self.assertNotIn(reg_tok, json.dumps(out_col))

        # Clean dict preserves exact identity.
        clean = {"a": {"b": [1, "ok"]}}
        self.assertIs(sc.scrub_obj(clean), clean)

        # SSE frame with secret only in a JSON object key is rebuilt.
        key_only_frame = (
            f'data: {{"result": {{"{regex_tok}": "ok"}}}}'
        ).encode("utf-8")
        out_frame, parsed, _ = process_sse_frame(
            key_only_frame, is_execute_code=False, scrubber=sc
        )
        self.assertIsNot(out_frame, key_only_frame)
        self.assertNotIn(regex_tok.encode("utf-8"), out_frame)
        self.assertEqual(parsed, {"result": {"[REDACTED]": "ok"}})

        # AuditLogger.write_event scrubs secrets in nested dict keys.
        audit = AuditLogger(self._tmp.name, sc)
        try:
            audit.write_event(
                {
                    "request_id": "req-key-audit",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {regex_tok: "ok", reg_tok: "ok-2"},
                }
            )
            with open(
                os.path.join(self._tmp.name, "audit.jsonl"),
                encoding="utf-8",
            ) as fh:
                audit_text = fh.read()
            self.assertNotIn(regex_tok, audit_text)
            self.assertNotIn(reg_tok, audit_text)
            self.assertIn("[REDACTED]", audit_text)
        finally:
            audit.close()

    def test_aws_query_param_backstop_is_case_insensitive(self) -> None:
        sc = SecretScrubber()
        sample = (
            "https://s3.example/k?x-amz-signature=sig123"
            "&X-AMZ-CREDENTIAL=cred456"
            "&x-amz-security-token=tok789"
            "&awsaccesskeyid=AKIA999"
        )
        out = sc.scrub_text(sample)
        for leaked in ("sig123", "cred456", "tok789", "AKIA999"):
            self.assertNotIn(leaked, out)
        self.assertIn("x-amz-signature=[REDACTED]", out)
        self.assertIn("awsaccesskeyid=[REDACTED]", out)

    def test_static_host_secrets_and_json_header_redaction(self) -> None:
        now = [100.0]
        sc = SecretScrubber(max_entries=2, ttl_s=10.0, clock=lambda: now[0])
        adc = ColabAdcConfig(
            client_id="cid-1",
            client_secret="GOCSPX-static-client-secret",
            refresh_token="1//0gStaticRefreshTokenValue",
            quota_project_id="qp-1",
        )
        s3_cfg = S3Config(
            endpoint_url="https://s3.example.com",
            region="us-east-1",
            bucket="my-zone",
            access_key_id="my-zone",
            secret_access_key="s3-static-secret-key-999",
        )
        gcp_pem = "-----BEGIN RSA PRIVATE KEY-----\nGCPKEY\n-----END RSA"
        gh_pem = "-----BEGIN RSA PRIVATE KEY-----\nGHKEY\n-----END RSA"
        cfg = AppConfig(
            host="127.0.0.1",
            port=8003,
            credentials_dir=self._tmp.name,
            state_dir=self._tmp.name,
            colab_adc=adc,
            gcp_sa=GcpSaConfig(
                project_id="p",
                client_email="sa@p.iam.gserviceaccount.com",
                private_key_pem=gcp_pem,
                token_uri="https://oauth2.googleapis.com/token",
            ),
            github_app=GitHubAppConfig(
                app_id="1",
                installation_id="2",
                private_key_pem=gh_pem,
            ),
            s3=s3_cfg,
        )
        app = BrokerApp(cfg, scrubber=sc)
        try:
            # Flood both TTL rings and advance clock well past TTL.
            for idx in range(10):
                sc.register_secret(f"primary-secret-{idx:04d}")
                sc.register_ephemeral_secret(f"ephem-secret-{idx:04d}")
            now[0] = 9999.0
            for val in (
                adc.client_secret,
                adc.refresh_token,
                urllib.parse.quote(adc.refresh_token, safe=""),
                s3_cfg.secret_access_key,
                gcp_pem,
                gh_pem,
            ):
                self.assertEqual(sc.scrub_text(f"err:{val}"), "err:[REDACTED]")

            # JSON-formatted SigV4 and proxy token headers are redacted.
            json_hdrs = (
                '{"Authorization": "AWS4-HMAC-SHA256 '
                'Credential=ak/scope, Signature=deadbeef1234", '
                '"X-Colab-Runtime-Proxy-Token": "rt_tok_json_999"}'
            )
            scrubbed_json = sc.scrub_text(json_hdrs)
            self.assertNotIn("deadbeef1234", scrubbed_json)
            self.assertNotIn("rt_tok_json_999", scrubbed_json)
            # Presigned query algorithm param stays intact.
            qs = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261229T000000Z"
            self.assertIn(
                "X-Amz-Algorithm=AWS4-HMAC-SHA256&", sc.scrub_text(qs)
            )
        finally:
            app.upstream.close()
            app.audit.close()

    def test_positioned_cursor_preserves_duplicate_key_entries(self) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            ts = "2026-12-29T09:15:00.000001Z"
            for seq in (1, 2):
                audit.write_event(
                    {
                        "ts": ts,
                        "request_id": "req-dup",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"seq": seq},
                    }
                )
            p1 = audit.query(limit=1)
            self.assertEqual(
                [e["summary"]["seq"] for e in p1["entries"]], [2]
            )
            self.assertIsNotNone(p1["next_cursor"])
            p2 = audit.query(limit=1, cursor=p1["next_cursor"])
            self.assertEqual(
                [e["summary"]["seq"] for e in p2["entries"]], [1]
            )
            self.assertIsNone(p2["next_cursor"])
        finally:
            audit.close()

    def test_scrub_obj_deep_nesting_above_recursion_limit(self) -> None:
        sc = SecretScrubber()
        secret = "deep-secret-token-987654"
        sc.register_secret(secret)
        depth = sys.getrecursionlimit() + 250

        # Build deep nested dicts iteratively (clean and dirty).
        clean_dict: dict[str, Any] = {"leaf": "clean-value"}
        dirty_dict: dict[str, Any] = {f"k-{secret}": f"v-{secret}"}
        for _ in range(depth):
            clean_dict = {"n": clean_dict}
            dirty_dict = {"n": dirty_dict}

        with mock.patch.object(
            sc, "_snapshot_secrets", wraps=sc._snapshot_secrets
        ) as snap_spy:
            out_clean_d = sc.scrub_obj(clean_dict)
            self.assertEqual(snap_spy.call_count, 1)
            out_dirty_d = sc.scrub_obj(dirty_dict)
            self.assertEqual(snap_spy.call_count, 2)

        # Clean deep dict preserves exact object identity.
        self.assertIs(out_clean_d, clean_dict)
        self.assertIsNot(out_dirty_d, dirty_dict)

        cur_out: Any = out_dirty_d
        cur_orig: Any = dirty_dict
        for _ in range(depth):
            self.assertIsNot(cur_out, cur_orig)
            cur_out = cur_out["n"]
            cur_orig = cur_orig["n"]
        self.assertEqual(cur_out, {"k-[REDACTED]": "v-[REDACTED]"})
        self.assertEqual(cur_orig, {f"k-{secret}": f"v-{secret}"})

        # Build deep nested lists iteratively (clean and dirty).
        clean_list: list[Any] = ["clean-item"]
        dirty_list: list[Any] = [f"item-{secret}"]
        for _ in range(depth):
            clean_list = [clean_list]
            dirty_list = [dirty_list]

        out_clean_l = sc.scrub_obj(clean_list)
        out_dirty_l = sc.scrub_obj(dirty_list)
        self.assertIs(out_clean_l, clean_list)
        self.assertIsNot(out_dirty_l, dirty_list)

        cur_l_out: Any = out_dirty_l
        cur_l_orig: Any = dirty_list
        for _ in range(depth):
            self.assertIsNot(cur_l_out, cur_l_orig)
            cur_l_out = cur_l_out[0]
            cur_l_orig = cur_l_orig[0]
        self.assertEqual(cur_l_out, ["item-[REDACTED]"])
        self.assertEqual(cur_l_orig, [f"item-{secret}"])

    def test_scrub_obj_cow_identity_tuples_and_colliding_keys(self) -> None:
        sc = SecretScrubber()
        secret = "collide-secret-123456"
        sc.register_secret(secret)

        # Copy-on-write preserves identity of clean primitives & subtrees.
        clean_sub_dict = {"ok": "hello", "num": 42}
        clean_sub_list = ["a", 1, None]
        clean_root = {"d": clean_sub_dict, "l": clean_sub_list, "s": "plain"}
        self.assertIs(sc.scrub_obj(clean_root), clean_root)
        self.assertIs(sc.scrub_obj("plain"), "plain")
        self.assertEqual(sc.scrub_obj(123), 123)

        mixed_root = {"clean": clean_sub_dict, "dirty": secret}
        scrubbed_mixed = sc.scrub_obj(mixed_root)
        self.assertIsNot(scrubbed_mixed, mixed_root)
        self.assertIs(scrubbed_mixed["clean"], clean_sub_dict)
        self.assertEqual(scrubbed_mixed["dirty"], "[REDACTED]")

        # Tuples convert to lists recursively (including empty tuples).
        self.assertEqual(sc.scrub_obj(()), [])
        tup_input: dict[str, Any] = {
            "t": ("ok", (secret, 1)),
            "clean": clean_sub_list,
        }
        tup_out = sc.scrub_obj(tup_input)
        self.assertEqual(
            tup_out,
            {"t": ["ok", ["[REDACTED]", 1]], "clean": clean_sub_list},
        )
        self.assertIsInstance(tup_out["t"], list)
        self.assertIsInstance(tup_out["t"][1], list)
        self.assertIs(tup_out["clean"], clean_sub_list)

        # Colliding scrubbed dict keys preserve insertion order & overwrite.
        colliding: dict[Any, Any] = {
            "[REDACTED]": "first",
            "keep": "mid",
            secret: {"nested": secret},
            10: f"int-key-{secret}",
            "tail": "end",
        }
        col_out = sc.scrub_obj(colliding)
        self.assertIsNot(col_out, colliding)
        self.assertEqual(
            list(col_out.keys()), ["[REDACTED]", "keep", 10, "tail"]
        )
        self.assertEqual(col_out["[REDACTED]"], {"nested": "[REDACTED]"})
        self.assertEqual(col_out["keep"], "mid")
        self.assertEqual(col_out[10], "int-key-[REDACTED]")
        self.assertEqual(col_out["tail"], "end")
        self.assertEqual(colliding["[REDACTED]"], "first")

    def test_boundary_timestamp_overflow_and_clamped_seek_margins(
        self,
    ) -> None:
        overflow_ts = (
            "0001-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-01:00",
        )
        for bad_ts in overflow_ts:
            with self.assertRaises(InvalidCursorError) as ctx:
                audit_reader._parse_rfc3339(bad_ts, "since")
            self.assertIn("2026-12-29T00:00:00Z", str(ctx.exception))

        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            for bad_ts in overflow_ts:
                with self.assertRaises(InvalidCursorError):
                    audit.query(since=bad_ts)
                with self.assertRaises(InvalidCursorError):
                    audit.query(until=bad_ts)
                bad_cur = _encode_cursor(bad_ts, "r-bad", "completed")
                with self.assertRaises(InvalidCursorError):
                    audit.query(cursor=bad_cur)

            audit.write_event(
                {
                    "ts": "2026-12-29T10:00:00.000001Z",
                    "request_id": "ok-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )

            # Valid UTC min/max query bounds clamp seek margins without crash.
            min_ts = "0001-01-01T00:00:00Z"
            max_ts = "9999-12-31T23:59:59Z"
            for kwargs in (
                {"since": min_ts},
                {"until": max_ts},
                {"since": min_ts, "until": max_ts},
            ):
                res = audit.query(limit=10, **kwargs)
                self.assertFalse(res["audit_degraded"])
                self.assertEqual(
                    [e["request_id"] for e in res["entries"]], ["ok-1"]
                )

            # Legacy cursor at UTC max also clamps seek margin cleanly.
            max_cur = _encode_cursor(max_ts, "r-max", "completed")
            res_cur = audit.query(limit=10, cursor=max_cur)
            self.assertFalse(res_cur["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in res_cur["entries"]], ["ok-1"]
            )

            # Corrupt audit lines with overflowing offset timestamps are
            # skipped safely and set audit_degraded.
            log_path = os.path.join(self._tmp.name, "audit.jsonl")
            with open(log_path, "a", encoding="utf-8") as fh:
                for idx, bad_ts in enumerate(overflow_ts):
                    fh.write(
                        json.dumps(
                            {
                                "schema_version": SCHEMA_VERSION,
                                "ts": bad_ts,
                                "request_id": f"overflow-{idx}",
                                "tool": "s3_list",
                                "phase": "completed",
                                "status": "ok",
                            }
                        )
                        + "\n"
                    )

            unbounded = audit.query(limit=10)
            self.assertTrue(unbounded["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in unbounded["entries"]], ["ok-1"]
            )

            bounded = audit.query(since=min_ts, until=max_ts, limit=10)
            self.assertTrue(bounded["audit_degraded"])
            self.assertEqual(
                [e["request_id"] for e in bounded["entries"]], ["ok-1"]
            )
        finally:
            audit.close()

    def test_pagination_and_budget_exhaustion_without_request_id(
        self,
    ) -> None:
        audit = AuditLogger(
            self._tmp.name,
            self.scrubber,
            scan_budget_bytes=400,
        )
        try:
            same_ts = "2026-12-29T10:00:00.000001Z"
            audit.write_event(
                {
                    "ts": same_ts,
                    "tool": "target_tool",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {"seq": 1, "pad": "a" * 80},
                }
            )
            audit.write_event(
                {
                    "ts": same_ts,
                    "tool": "target_tool",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {"seq": 2, "pad": "b" * 80},
                }
            )
            audit.write_event(
                {
                    "ts": "2026-12-29T10:00:01.000001Z",
                    "request_id": None,
                    "tool": "target_tool",
                    "phase": "completed",
                    "status": "ok",
                    "summary": {"seq": 3, "pad": "c" * 80},
                }
            )
            for idx in range(4):
                audit.write_event(
                    {
                        "ts": f"2026-12-29T10:00:0{idx + 2}.000001Z",
                        "tool": "noise_tool",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"noise": idx, "pad": "n" * 120},
                    }
                )

            # limit=1 pagination across records without request_id (and None).
            seqs: list[int] = []
            cur: str | None = None
            pages = 0
            while True:
                pages += 1
                self.assertLess(pages, 20)
                page = audit.query(limit=1, cursor=cur)
                self.assertFalse(page["audit_degraded"])
                for entry in page["entries"]:
                    if "seq" in entry["summary"]:
                        seqs.append(entry["summary"]["seq"])
                cur = page["next_cursor"]
                if cur is None:
                    break
            self.assertEqual(seqs, [3, 2, 1])

            # scan_budget_bytes exhaustion on noise records without request_id
            # yields a valid cursor with empty request_id and resumes cleanly.
            first = audit.query(tool="target_tool", limit=1)
            self.assertFalse(first["audit_degraded"])
            self.assertEqual(first["entries"], [])
            self.assertIsNotNone(first["next_cursor"])
            _, c_rid, c_phase, c_fid, c_off = _decode_cursor(
                str(first["next_cursor"])
            )
            self.assertEqual(c_rid, "")
            self.assertEqual(c_phase, "completed")
            self.assertIsNotNone(c_fid)
            self.assertIsNotNone(c_off)

            resumed_seqs: list[int] = []
            cur = first["next_cursor"]
            pages = 0
            while cur is not None:
                pages += 1
                self.assertLess(pages, 20)
                nxt = audit.query(tool="target_tool", limit=1, cursor=cur)
                self.assertFalse(nxt["audit_degraded"])
                resumed_seqs.extend(e["summary"]["seq"] for e in nxt["entries"])
                cur = nxt["next_cursor"]
            self.assertEqual(resumed_seqs, [3, 2, 1])
        finally:
            audit.close()

    def test_utc_max_timestamp_writes_restart_and_pagination(self) -> None:
        max_ts = "9999-12-31T23:59:59.999999Z"
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            audit.write_event(
                {
                    "ts": max_ts,
                    "request_id": "max-0",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            audit.write_event(
                {
                    "request_id": "max-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            self.assertFalse(audit.degraded)
            self.assertTrue(audit.is_writable())
        finally:
            audit.close()

        # Logger restart seeds _last_ts from UTC max tail entry and clamps.
        restarted = AuditLogger(self._tmp.name, self.scrubber)
        try:
            restarted.write_event(
                {
                    "request_id": "max-2",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            self.assertFalse(restarted.degraded)
            self.assertTrue(restarted.is_writable())

            seen: list[tuple[str, str]] = []
            cur: str | None = None
            pages = 0
            while True:
                pages += 1
                self.assertLess(pages, 10)
                page = restarted.query(limit=1, cursor=cur)
                self.assertFalse(page["audit_degraded"])
                for entry in page["entries"]:
                    seen.append((entry["request_id"], entry["ts"]))
                cur = page["next_cursor"]
                if cur is None:
                    break
            self.assertEqual(
                seen,
                [
                    ("max-2", max_ts),
                    ("max-1", max_ts),
                    ("max-0", max_ts),
                ],
            )
        finally:
            restarted.close()

    def test_write_preparation_errors_degrade_and_preserve_validation(
        self,
    ) -> None:
        audit = AuditLogger(self._tmp.name, self.scrubber)
        try:
            # Validation errors remain ValueError without degrading the logger.
            with self.assertRaises(ValueError):
                audit.write_event({"phase": "invalid", "status": "ok"})
            with self.assertRaises(ValueError):
                audit.write_event({"phase": "completed", "status": "bad"})
            self.assertFalse(audit.degraded)
            self.assertTrue(audit.is_writable())

            # Unexpected timestamp resolution error degrades the logger.
            with mock.patch.object(
                audit,
                "_resolve_write_ts_locked",
                side_effect=OverflowError("ts boom"),
            ):
                with self.assertRaises(AuditWriteError):
                    audit.write_event(
                        {
                            "request_id": "ts-err",
                            "tool": "s3_list",
                            "phase": "completed",
                            "status": "ok",
                        }
                    )
            self.assertTrue(audit.degraded)
            self.assertFalse(audit.is_writable())

            # Subsequent valid write recovers live health; query stays sticky.
            audit.write_event(
                {
                    "request_id": "rec-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            self.assertFalse(audit.degraded)
            self.assertTrue(audit.is_writable())
            self.assertTrue(audit.query(limit=5)["audit_degraded"])

            # Serialization failure degrades the logger and raises
            # AuditWriteError.
            with self.assertRaises(AuditWriteError):
                audit.write_event(
                    {
                        "request_id": "ser-err",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                        "summary": {"bad": object()},
                    }
                )
            self.assertTrue(audit.degraded)
            self.assertFalse(audit.is_writable())

            # Closed logger still raises AuditWriteError cleanly.
            audit.close()
            with self.assertRaises(AuditWriteError) as closed_ctx:
                audit.write_event(
                    {
                        "request_id": "after-close",
                        "tool": "s3_list",
                        "phase": "completed",
                        "status": "ok",
                    }
                )
            self.assertIn("closed", str(closed_ctx.exception))
        finally:
            audit.close()
