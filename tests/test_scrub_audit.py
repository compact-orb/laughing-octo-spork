"""Unit tests for colab_mcp.scrub and colab_mcp.audit."""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from typing import Any
from unittest import mock

from colab_mcp.audit import (
    AuditLogger,
    AuditWriteError,
    InvalidCursorError,
    RECORD_CAP_BYTES,
    SCHEMA_VERSION,
    _decode_cursor,
    _encode_cursor,
)
from colab_mcp.scrub import SecretScrubber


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
            with mock.patch("colab_mcp.audit.dt.datetime") as mock_dt:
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
                with mock.patch("colab_mcp.audit.dt.datetime") as mock_dt:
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
