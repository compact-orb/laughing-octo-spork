"""Unit tests for colab_mcp.server."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from typing import Any
from unittest import mock

from colab_mcp.audit import AuditLogger, AuditWriteError
from colab_mcp.config import (
    AppConfig,
    BunnyS3Config,
    ColabAdcConfig,
    GitHubAppConfig,
)
from colab_mcp.scrub import SecretScrubber
from colab_mcp.server import (
    BoundedThreadingHTTPServer,
    BrokerApp,
    McpRequestHandler,
    RateLimiter,
)
from colab_mcp.upstream_colab import UpstreamColabClient
from tests.helpers import FakeUpstreamServer, make_rsa_keypair_pem


def _cfg(
    state_dir: str,
    with_bunny: bool = False,
    with_github: bool = False,
) -> AppConfig:
    priv, _ = make_rsa_keypair_pem()
    return AppConfig(
        host="127.0.0.1",
        port=0,
        credentials_dir=state_dir,
        state_dir=state_dir,
        colab_adc=ColabAdcConfig("cid", "csec", "rtok", "qp"),
        gcp_sa=None,
        github_app=(
            GitHubAppConfig("1", "2", priv) if with_github else None
        ),
        bunny_s3=(
            BunnyS3Config("sg", "bkt", "ak", "sk") if with_bunny else None
        ),
    )


def _http_req(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs: dict[str, str] = {}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        rhdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rhdrs, resp.read().decode("utf-8")
    finally:
        conn.close()


class TestServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _start_server(
        self, app: BrokerApp
    ) -> tuple[BoundedThreadingHTTPServer, threading.Thread, int]:
        srv = BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), McpRequestHandler, app
        )
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        return srv, th, int(port)

    def test_http_endpoints_and_jsonrpc_errors(self) -> None:
        app = BrokerApp(_cfg(self._tmp.name))
        srv, th, port = self._start_server(app)
        try:
            st, _, raw = _http_req(port, "GET", "/healthz")
            self.assertEqual(st, 200)
            hz = json.loads(raw)
            self.assertTrue(hz["ok"])
            self.assertEqual(hz["providers"]["gcp"], "unconfigured")

            st, hdrs, _ = _http_req(port, "GET", "/mcp")
            self.assertEqual(st, 405)
            self.assertEqual(hdrs["allow"], "POST, DELETE")

            st, _, _ = _http_req(port, "DELETE", "/mcp")
            self.assertEqual(st, 204)

            st, _, raw = _http_req(port, "POST", "/mcp", b"{bad")
            self.assertEqual(json.loads(raw)["error"]["code"], -32700)

            st, _, _ = _http_req(
                port,
                "POST",
                "/mcp",
                json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}
                ).encode("utf-8"),
            )
            self.assertEqual(st, 202)

            st, _, raw = _http_req(
                port,
                "POST",
                "/mcp",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "s3_presign", "arguments": {}},
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(json.loads(raw)["error"]["code"], -32602)

            st, _, raw = _http_req(
                port,
                "POST",
                "/mcp",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "s3_presign",
                            "arguments": {"key": "a", "method": "GET"},
                        },
                    }
                ).encode("utf-8"),
            )
            err = json.loads(raw)["result"]["structuredContent"]
            self.assertEqual(err["error_class"], "auth_error")
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.audit.close()

    def test_healthz_503_when_audit_dir_missing(self) -> None:
        missing = os.path.join(self._tmp.name, "does-not-exist")
        app = BrokerApp(_cfg(missing))
        status, body = app.healthz()
        self.assertEqual(status, 503)
        self.assertFalse(body["ok"])
        self.assertFalse(body["audit_log_writable"])
        self.assertFalse(body["audit_degraded"])
        app.audit.close()

    def test_healthz_reflects_degraded_audit_and_recovers(self) -> None:
        app = BrokerApp(_cfg(self._tmp.name))
        srv, th, port = self._start_server(app)
        log_path = os.path.join(self._tmp.name, "audit.jsonl")
        try:
            st, _, raw = _http_req(port, "GET", "/healthz")
            self.assertEqual(st, 200)
            hz = json.loads(raw)
            self.assertTrue(hz["ok"])
            self.assertTrue(hz["audit_log_writable"])
            self.assertFalse(hz["audit_degraded"])

            os.mkdir(log_path)
            with self.assertRaises(AuditWriteError):
                app.audit.write_event(
                    {
                        "request_id": "fail-1",
                        "tool": "s3_list",
                        "phase": "started",
                        "status": "pending",
                    }
                )
            self.assertTrue(app.audit.degraded)

            st, _, raw = _http_req(port, "GET", "/healthz")
            self.assertEqual(st, 503)
            hz = json.loads(raw)
            self.assertFalse(hz["ok"])
            self.assertFalse(hz["audit_log_writable"])
            self.assertTrue(hz["audit_degraded"])

            os.rmdir(log_path)
            # Still degraded until a subsequent write succeeds.
            st, _, raw = _http_req(port, "GET", "/healthz")
            self.assertEqual(st, 503)
            self.assertTrue(json.loads(raw)["audit_degraded"])

            app.audit.write_event(
                {
                    "request_id": "ok-1",
                    "tool": "s3_list",
                    "phase": "completed",
                    "status": "ok",
                }
            )
            self.assertFalse(app.audit.degraded)

            st, _, raw = _http_req(port, "GET", "/healthz")
            self.assertEqual(st, 200)
            hz = json.loads(raw)
            self.assertTrue(hz["ok"])
            self.assertTrue(hz["audit_log_writable"])
            self.assertFalse(hz["audit_degraded"])
        finally:
            if os.path.isdir(log_path):
                os.rmdir(log_path)
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.audit.close()

    def test_lane_isolation_and_delete_runtime_unblocked(self) -> None:
        release = threading.Event()
        entered = threading.Event()
        count_lock = threading.Lock()
        exec_count = [0]

        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})

            def _mcp(req: Any, raw: bytes) -> None:
                data = json.loads(raw.decode("utf-8"))
                tname = data["params"]["name"]
                if tname == "execute_code":
                    with count_lock:
                        exec_count[0] += 1
                        if exec_count[0] == 2:
                            entered.set()
                    release.wait(timeout=5)
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": data["id"], "result": {"ok": True}}
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            up.add_route("POST", "/mcp", _mcp)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app)
            try:
                def _run_exec(i: int) -> None:
                    app.handle_tool_call(
                        i, "execute_code", {"code": "pass"},
                        f"exec-{i}", None, 10,
                    )

                t1 = threading.Thread(target=_run_exec, args=(1,))
                t2 = threading.Thread(target=_run_exec, args=(2,))
                t1.start()
                t2.start()
                self.assertTrue(entered.wait(timeout=5))

                # 3rd execute_code fails fast with quota_exceeded.
                resp3, _ = app.handle_tool_call(
                    3, "execute_code", {"code": "pass"}, "exec-3", None, 10
                )
                assert resp3 is not None
                self.assertEqual(
                    resp3["result"]["structuredContent"]["error_class"],
                    "quota_exceeded",
                )
                # /healthz, read_audit_log, and delete_runtime stay responsive.
                st, _, _ = _http_req(port, "GET", "/healthz")
                self.assertEqual(st, 200)
                resp_log, _ = app.handle_tool_call(
                    4, "read_audit_log", {"limit": 5}, "log-1", None, 10
                )
                assert resp_log is not None
                self.assertFalse(resp_log["result"].get("isError", False))
                resp_del, _ = app.handle_tool_call(
                    5, "delete_runtime", {"name": "runtimes/r1"},
                    "del-1", None, 10,
                )
                assert resp_del is not None
                self.assertFalse(resp_del["result"].get("isError", False))

                release.set()
                t1.join(timeout=5)
                t2.join(timeout=5)
            finally:
                release.set()
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                app.audit.close()

    def test_preflight_fail_closed_and_teardown_exemption(self) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})
            up.add_json_route(
                "POST", "/mcp", 200,
                {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}},
            )
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name, with_bunny=True)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            audit = AuditLogger(self._tmp.name, sc)
            app = BrokerApp(cfg, scrubber=sc, audit=audit, upstream=upstream)
            try:
                with mock.patch.object(
                    audit,
                    "write_event",
                    side_effect=AuditWriteError("disk full"),
                ):
                    r_presign, _ = app.handle_tool_call(
                        1, "s3_presign", {"key": "k", "method": "GET"},
                        "p-1", None, 10,
                    )
                    assert r_presign is not None
                    self.assertEqual(
                        r_presign["result"]["structuredContent"]["error_class"],
                        "audit_write_failed",
                    )
                    r_del, _ = app.handle_tool_call(
                        2, "delete_runtime", {"name": "runtimes/x"},
                        "d-1", None, 10,
                    )
                    assert r_del is not None
                    self.assertTrue(r_del["result"]["audit_degraded"])
            finally:
                audit.close()

    def test_combined_rate_limit_and_post_call_degraded(self) -> None:
        rl = RateLimiter(limits={"token_inject": 2}, window_s=60.0)
        self.assertTrue(rl.allow("token_inject"))
        self.assertTrue(rl.allow("token_inject"))
        self.assertFalse(rl.allow("token_inject"))

        sc = SecretScrubber()
        cfg = _cfg(self._tmp.name, with_bunny=True)
        audit = AuditLogger(self._tmp.name, sc)
        calls = [0]
        real_write = audit.write_event

        def _fail_second(rec: dict[str, Any]) -> None:
            calls[0] += 1
            if calls[0] == 2:
                raise AuditWriteError("post-call io error")
            real_write(rec)

        app = BrokerApp(cfg, scrubber=sc, audit=audit)
        try:
            with mock.patch.object(
                audit, "write_event", side_effect=_fail_second
            ):
                resp, _ = app.handle_tool_call(
                    1, "s3_presign", {"key": "f", "method": "PUT"},
                    "ps-1", None, 10,
                )
            assert resp is not None
            payload = resp["result"]["structuredContent"]
            self.assertTrue(payload["audit_degraded"])
            self.assertIn("https://sg-s3.storage.bunnycdn.com/", payload["url"])
        finally:
            audit.close()
