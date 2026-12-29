"""Unit tests for colab_mcp.scrub and colab_mcp.audit."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.parse

from colab_mcp.audit import (
    AuditLogger,
    InvalidCursorError,
    RECORD_CAP_BYTES,
    SCHEMA_VERSION,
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

    def test_concurrent_write_rotate_safety(self) -> None:
        audit = AuditLogger(
            self._tmp.name, self.scrubber, max_bytes=1024, backup_count=4
        )
        errors: list[Exception] = []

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

        try:
            threads = [
                threading.Thread(target=_worker, args=(t,)) for t in range(4)
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            self.assertEqual(errors, [])
            res = audit.query(limit=200)
            self.assertFalse(res["audit_degraded"])
        finally:
            audit.close()
