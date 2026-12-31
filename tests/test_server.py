"""Unit tests for laughing_octo_spork.server, dispatch, and tools."""

from __future__ import annotations

import base64
import contextlib
import http.client
import http.server
import io
import json
import os
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest import mock

import laughing_octo_spork
from laughing_octo_spork import dispatch
from laughing_octo_spork.audit import AuditLogger, AuditWriteError
from laughing_octo_spork.config import (
    AppConfig,
    BrokerError,
    S3Config,
    ColabAdcConfig,
    ConfigError,
    GcpSaConfig,
    GitHubAppConfig,
)
from laughing_octo_spork.providers import github, s3
from laughing_octo_spork.scrub import SecretScrubber
from laughing_octo_spork.server import (
    CUSTOM_TOOLS,
    MAX_POST_BODY_BYTES,
    RATE_LIMITS,
    BoundedThreadingHTTPServer,
    BrokerApp,
    McpRequestHandler,
    ProviderAdapters,
    RateLimiter,
    _validate_tool_schema,
    main,
    resolve_address_family,
)
from laughing_octo_spork.upstream_colab import UpstreamColabClient
from tests.helpers import (
    FakeUpstreamServer,
    cached_rsa_keypair_pem,
    overdeep_json_bytes,
)


def _cfg(
    state_dir: str,
    with_s3: bool = False,
    with_github: bool = False,
    with_gcp: bool = False,
) -> AppConfig:
    priv = cached_rsa_keypair_pem()[0] if (with_github or with_gcp) else ""
    return AppConfig(
        host="127.0.0.1",
        port=0,
        credentials_dir=state_dir,
        state_dir=state_dir,
        colab_adc=ColabAdcConfig("cid", "csec", "rtok", "qp"),
        gcp_sa=(
            GcpSaConfig(
                "sandbox-1",
                "sa@sandbox-1.iam.gserviceaccount.com",
                priv,
                "https://oauth2.googleapis.com/token",
            )
            if with_gcp
            else None
        ),
        github_app=(
            GitHubAppConfig("1", "2", priv) if with_github else None
        ),
        s3=(
            S3Config("https://s3.example.com", "us-east-1", "bkt", "ak", "sk")
            if with_s3
            else None
        ),
    )


def _http_req(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    host: str = "127.0.0.1",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    hdrs: dict[str, str] = dict(headers or {})
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        rhdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rhdrs, resp.read().decode("utf-8")
    finally:
        conn.close()


def _read_subprocess_port(
    proc: subprocess.Popen[bytes], timeout_s: float = 5.0
) -> int:
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    buf = bytearray()
    eof = False
    deadline = time.monotonic() + timeout_s
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while b"\n" not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not sel.select(timeout=remaining):
                break
            chunk = os.read(fd, 64)
            if not chunk:
                eof = True
                break
            buf.extend(chunk)
    line = buf.partition(b"\n")[0].decode("utf-8", "replace").strip()
    if line.isdigit():
        return int(line)
    if eof and proc.poll() is None:
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    stderr_text = ""
    if proc.stderr is not None and proc.poll() is not None:
        stderr_text = proc.stderr.read().decode("utf-8", "replace")
    raise AssertionError(
        "subprocess did not report bound port "
        f"(stdout={bytes(buf)!r}, rc={proc.poll()}, stderr={stderr_text!r})"
    )


class TestServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _start_server(
        self,
        app: BrokerApp,
        host: str = "127.0.0.1",
        max_pending: int = 16,
        shutdown_grace_s: float = 5.0,
    ) -> tuple[BoundedThreadingHTTPServer, threading.Thread, int]:
        srv = BoundedThreadingHTTPServer(
            (host, 0),
            McpRequestHandler,
            app,
            max_pending=max_pending,
            shutdown_grace_s=shutdown_grace_s,
        )
        port = srv.server_address[1]
        th = threading.Thread(
            target=srv.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        th.start()
        return srv, th, int(port)

    def test_custom_tool_schemas_and_validation(self) -> None:
        by_name = {t["name"]: t for t in CUSTOM_TOOLS}
        self.assertEqual(
            set(by_name),
            {
                "inject_gcp_token",
                "inject_github_token",
                "s3_list",
                "s3_presign",
                "read_audit_log",
            },
        )
        prop_count = 0
        for tool in CUSTOM_TOOLS:
            self.assertTrue(tool["description"].strip())
            props = tool["inputSchema"]["properties"]
            for pname, pspec in props.items():
                prop_count += 1
                self.assertTrue(
                    isinstance(pspec.get("description"), str)
                    and pspec["description"].strip(),
                    f"missing description on {tool['name']}.{pname}",
                )
        self.assertEqual(prop_count, 16)
        self.assertEqual(
            by_name["s3_list"]["inputSchema"]["properties"]["prefix"][
                "default"
            ],
            "",
        )
        self.assertEqual(
            by_name["s3_list"]["inputSchema"]["properties"]["limit"][
                "default"
            ],
            50,
        )
        self.assertEqual(
            by_name["s3_presign"]["inputSchema"]["properties"][
                "expires_seconds"
            ]["default"],
            900,
        )
        self.assertEqual(
            by_name["read_audit_log"]["inputSchema"]["properties"]["limit"][
                "default"
            ],
            50,
        )
        self.assertEqual(
            by_name["inject_github_token"]["inputSchema"]["properties"][
                "permissions"
            ]["default"],
            github.DEFAULT_PERMISSIONS,
        )
        for tool_name in ("inject_gcp_token", "inject_github_token"):
            rt_desc = by_name[tool_name]["inputSchema"]["properties"][
                "runtime_id"
            ]["description"]
            self.assertIn("runtimes/{id}", rt_desc)
            self.assertIn("list_runtimes", rt_desc)
            self.assertIn("get_runtime", rt_desc)
            self.assertIn("create_runtime", rt_desc)
        repos_desc = by_name["inject_github_token"]["inputSchema"][
            "properties"
        ]["repositories"]["description"]
        self.assertIn("bare repository names", repos_desc)
        self.assertIn("owner/", repos_desc)

        # Direct schema validator checks (type, enum, extra, min/max).
        self.assertIsNotNone(_validate_tool_schema("s3_list", "not-dict"))
        self.assertIsNotNone(_validate_tool_schema("s3_list", {"extra": 1}))
        self.assertIsNotNone(_validate_tool_schema("s3_list", {"limit": True}))
        self.assertIsNotNone(_validate_tool_schema("s3_list", {"limit": 0}))
        self.assertIsNotNone(_validate_tool_schema("s3_list", {"limit": 101}))
        self.assertIsNotNone(
            _validate_tool_schema(
                "s3_presign",
                {"key": "a", "method": "POST"},
            )
        )
        self.assertIsNotNone(
            _validate_tool_schema(
                "s3_presign",
                {"key": "a", "method": "GET", "expires_seconds": 3601},
            )
        )
        self.assertIsNotNone(
            _validate_tool_schema(
                "inject_github_token",
                {"runtime_id": "r1", "repositories": [123]},
            )
        )
        self.assertIsNone(
            _validate_tool_schema(
                "s3_presign",
                {"key": "a", "method": "GET", "expires_seconds": 60},
            )
        )
        self.assertIsNone(
            _validate_tool_schema(
                "s3_presign",
                {"key": "a", "method": "DELETE"},
            )
        )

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

            for notif in (
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "method": "notifications/cancelled"},
                {"jsonrpc": "2.0", "method": "custom/notice"},
            ):
                st, _, _ = _http_req(
                    port, "POST", "/mcp", json.dumps(notif).encode("utf-8")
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
            self.assertIn("s3.json", err["message"])
            self.assertNotIn(self._tmp.name, err["message"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.audit.close()

    def test_dispatch_jsonrpc_lifecycle_and_tools_list(self) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": {"tools": [{"name": "create_runtime"}]},
                },
                extra_headers={"Mcp-Session-Id": "sess-list-1"},
            )
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            try:
                st, body, _ = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    "r-init",
                )
                self.assertEqual(st, 200)
                assert body is not None
                self.assertEqual(
                    body["result"]["serverInfo"]["name"], "laughing-octo-spork"
                )

                st, body, _ = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "ping"}, "r-ping"
                )
                self.assertEqual(st, 200)
                assert body is not None
                self.assertEqual(body["result"], {})

                st, body, hdrs = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    "r-list",
                )
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("Mcp-Session-Id"), "sess-list-1")
                assert body is not None
                names = [t["name"] for t in body["result"]["tools"]]
                self.assertIn("create_runtime", names)
                self.assertIn("inject_gcp_token", names)

                # Unknown method lists supported methods.
                st, body, _ = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 4, "method": "bogus/op"}, "r-unk"
                )
                assert body is not None
                self.assertEqual(body["error"]["code"], -32601)
                self.assertIn("tools/call", body["error"]["message"])

                # Full control lane on tools/list returns JSON-RPC error -32603.
                for _ in range(4):
                    app.control_sem.acquire(blocking=False)
                try:
                    st, body, _ = app.dispatch_jsonrpc(
                        {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                        "r-full",
                    )
                    assert body is not None
                    self.assertIn("error", body)
                    self.assertEqual(body["error"]["code"], -32603)
                finally:
                    for _ in range(4):
                        app.control_sem.release()

                # Upstream BrokerError on tools/list returns -32603.
                up.add_json_route("POST", "/mcp", 500, {"err": "boom"})
                st, body, _ = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/list"},
                    "r-err",
                )
                assert body is not None
                self.assertEqual(body["error"]["code"], -32603)
            finally:
                app.audit.close()

    def test_execute_code_oneof_target_and_precheck_audit_pairing(self) -> None:
        app = BrokerApp(_cfg(self._tmp.name))
        try:
            resp, _ = app.handle_tool_call(
                1,
                "execute_code",
                {"session": "s1", "runtime": "r1", "code": "1+1"},
                "req-oneof",
                None,
                10,
            )
            assert resp is not None
            err = resp["result"]["structuredContent"]
            self.assertEqual(err["error_class"], "policy_rejected")
            # Pre-preflight rejection must write zero audit records.
            self.assertEqual(app.audit.query(limit=10)["entries"], [])
        finally:
            app.audit.close()

    def test_token_injection_and_s3_list_end_to_end(self) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.a"})
            up.add_json_route(
                "POST",
                "/gcp-token",
                200,
                {"access_token": "ya29.RAW-GCP-SECRET", "expires_in": 3600},
            )
            up.add_json_route(
                "POST",
                "/app/installations/2/access_tokens",
                201,
                {
                    "token": "ghs_RAW-GH-SECRET",
                    "expires_at": "2026-12-29T10:00:00Z",
                    "permissions": github.DEFAULT_PERMISSIONS,
                },
            )
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "structuredContent": {
                            "connectionInfo": {
                                "url": up.url,
                                "token": "rt-proxy-tok",
                            }
                        }
                    },
                },
            )
            up.add_json_route(
                "PUT", "/api/contents/content/.laughing-octo-spork", 201, {}
            )
            up.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                201,
                {},
            )
            up.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/github-token",
                201,
                {},
            )

            xml_ok = (
                b"<ListBucketResult><Contents><Key>k1</Key>"
                b"<Size>5</Size></Contents></ListBucketResult>"
            )
            up.add_raw_route("GET", "/bkt", 200, xml_ok, "application/xml")
            sc = SecretScrubber()
            cfg = _cfg(
                self._tmp.name, with_s3=True, with_github=True, with_gcp=True
            )
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(
                cfg,
                scrubber=sc,
                upstream=upstream,
                gcp_token_uri_override=f"{up.url}/gcp-token",
                github_api_base=up.url,
                s3_endpoint_override=up.url,
            )
            try:
                r_gcp, _ = app.handle_tool_call(
                    1,
                    "inject_gcp_token",
                    {"runtime_id": "runtimes/1"},
                    "req-gcp",
                    None,
                    10,
                )
                assert r_gcp is not None
                p_gcp = r_gcp["result"]["structuredContent"]
                self.assertFalse(p_gcp["mode_verified"])
                self.assertNotIn("ya29.RAW-GCP-SECRET", json.dumps(r_gcp))

                r_gh, _ = app.handle_tool_call(
                    2,
                    "inject_github_token",
                    {"runtime_id": "runtimes/1"},
                    "req-gh",
                    None,
                    10,
                )
                assert r_gh is not None
                p_gh = r_gh["result"]["structuredContent"]
                self.assertFalse(p_gh["mode_verified"])
                self.assertNotIn("ghs_RAW-GH-SECRET", json.dumps(r_gh))

                r_s3, _ = app.handle_tool_call(
                    3, "s3_list", {"prefix": "k"}, "req-s3", None, 10
                )
                assert r_s3 is not None
                self.assertEqual(
                    r_s3["result"]["structuredContent"]["objects"][0]["key"],
                    "k1",
                )

                with open(
                    os.path.join(self._tmp.name, "audit.jsonl"),
                    encoding="utf-8",
                ) as fh:
                    audit_text = fh.read()
                self.assertNotIn("ya29.RAW-GCP-SECRET", audit_text)
                self.assertNotIn("ghs_RAW-GH-SECRET", audit_text)
            finally:
                app.audit.close()

    def test_unexpected_exception_and_scrubbed_handle_error(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("top-secret-val")
        cfg = _cfg(self._tmp.name, with_s3=True)

        def _boom(*_a: Any, **_kw: Any) -> dict[str, Any]:
            raise RuntimeError("crash with top-secret-val")

        app = BrokerApp(
            cfg,
            scrubber=sc,
            providers=ProviderAdapters(s3_list_objects=_boom),
        )
        try:
            resp, _ = app.handle_tool_call(
                1, "s3_list", {}, "req-boom", None, 10
            )
            assert resp is not None
            err = resp["result"]["structuredContent"]
            self.assertEqual(err["error_class"], "internal_error")
            self.assertNotIn("top-secret-val", err["message"])
            entries = app.audit.query(request_id="req-boom", limit=10)[
                "entries"
            ]
            phases = {e["phase"] for e in entries}
            self.assertEqual(phases, {"started", "completed"})

            srv = BoundedThreadingHTTPServer(
                ("127.0.0.1", 0), McpRequestHandler, app
            )
            try:
                buf = io.StringIO()
                with mock.patch("sys.stderr", buf):
                    try:
                        raise RuntimeError("leak top-secret-val")
                    except RuntimeError:
                        srv.handle_error(mock.MagicMock(), ("127.0.0.1", 1))
                out = buf.getvalue()
                self.assertIn("laughing-octo-spork request error:", out)
                self.assertNotIn("top-secret-val", out)
            finally:
                srv.server_close()
        finally:
            app.audit.close()

    def test_sse_live_streaming_midstream_error_and_early_disconnect(
        self,
    ) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})

            def _midstream_stall(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Mcp-Session-Id", "sess-sse-99")
                req.send_header("Connection", "close")
                req.end_headers()
                ev = b'data: {"jsonrpc":"2.0","method":"progress"}\n\n'
                req.wfile.write(
                    f"{len(ev):x}\r\n".encode("ascii") + ev + b"\r\n"
                )
                req.wfile.flush()
                up.shutdown_event.wait(timeout=5.0)

            up.add_route("POST", "/mcp", _midstream_stall)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
                timeout_s=0.15,
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app)
            try:
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 42,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_code",
                            "arguments": {"code": "1+1"},
                        },
                    }
                ).encode("utf-8")
                st, hdrs, raw = _http_req(port, "POST", "/mcp", body)
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("mcp-session-id"), "sess-sse-99")
                self.assertIn("text/event-stream", hdrs.get("content-type", ""))
                self.assertIn("upstream_timeout", raw)

                # Early disconnect before first SSE frame returns (None, hdrs).
                c_local, c_remote = socket.socketpair()
                try:
                    c_remote.close()
                    res_opt, _ = app.handle_tool_call(
                        43,
                        "execute_code",
                        {"code": "1+1"},
                        "req-early",
                        None,
                        10,
                        client_sock=c_local,
                        on_sse_start=lambda _: None,
                        on_sse_event=lambda _: None,
                    )
                    self.assertIsNone(res_opt)
                finally:
                    c_local.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                app.audit.close()

    def test_cooperative_shutdown_drain_and_queue_cap(self) -> None:
        stream_entered = threading.Event()
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})

            def _idle_sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.flush()
                stream_entered.set()
                up.shutdown_event.wait(timeout=5.0)

            up.add_route("POST", "/mcp", _idle_sse)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
                timeout_s=30.0,
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app, shutdown_grace_s=3.0)
            req_done = threading.Event()

            def _call() -> None:
                try:
                    _http_req(
                        port,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 9,
                                "method": "tools/call",
                                "params": {
                                    "name": "execute_code",
                                    "arguments": {"code": "sleep"},
                                },
                            }
                        ).encode("utf-8"),
                        headers={"X-Request-ID": "req-sd-e2e"},
                    )
                except OSError:
                    pass
                finally:
                    req_done.set()

            client_th = threading.Thread(target=_call)
            client_th.start()
            try:
                self.assertTrue(stream_entered.wait(timeout=3.0))
                t0 = time.monotonic()
                srv.shutdown()
                srv.server_close()
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 2.0)
                client_th.join(timeout=3.0)
                entries = app.audit.query(request_id="req-sd-e2e", limit=10)[
                    "entries"
                ]
                completed = [e for e in entries if e["phase"] == "completed"]
                self.assertEqual(len(completed), 1)
                self.assertEqual(completed[0]["error_class"], "server_shutdown")
            finally:
                srv.server_close()
                th.join(timeout=5)
                client_th.join(timeout=5)
                app.audit.close()

    def test_ipv6_address_family_and_loopback_bind(self) -> None:
        self.assertEqual(resolve_address_family("", 8003), socket.AF_INET)
        self.assertEqual(
            resolve_address_family("127.0.0.1", 8003), socket.AF_INET
        )
        self.assertEqual(resolve_address_family("::1", 8003), socket.AF_INET6)

        if not socket.has_ipv6:
            self.skipTest("IPv6 not supported")
        app = BrokerApp(_cfg(self._tmp.name))
        try:
            try:
                srv, th, port = self._start_server(app, host="::1")
            except OSError as exc:
                self.skipTest(f"IPv6 loopback unavailable: {exc}")
            try:
                self.assertEqual(srv.address_family, socket.AF_INET6)
                st, _, raw = _http_req(port, "GET", "/healthz", host="::1")
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
        finally:
            app.audit.close()

    def test_http_post_body_cap_and_chunked_post(self) -> None:
        app = BrokerApp(_cfg(self._tmp.name))
        srv, th, port = self._start_server(app)
        try:
            # Oversized Content-Length -> HTTP 413
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                req_hdr = (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Content-Length: {MAX_POST_BODY_BYTES + 1}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req_hdr)
                resp_raw = sock.recv(4096)
                self.assertIn(b"413", resp_raw.split(b"\r\n", 1)[0])
            finally:
                sock.close()

            # Chunked POST body -> HTTP 200
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": 77, "method": "ping"}
            ).encode("utf-8")
            chunked_req = (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"Connection: close\r\n\r\n"
                f"{len(payload):x}\r\n"
            ).encode("ascii") + payload + b"\r\n0\r\n\r\n"
            sock2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                sock2.sendall(chunked_req)
                chunks: list[bytes] = []
                while True:
                    d = sock2.recv(4096)
                    if not d:
                        break
                    chunks.append(d)
                full = b"".join(chunks)
                self.assertIn(b"200", full.split(b"\r\n", 1)[0])
                body = json.loads(full.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                self.assertEqual(body["id"], 77)
            finally:
                sock2.close()
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.audit.close()

    def test_main_exit_codes_and_signal_shutdown(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch(
                "laughing_octo_spork.server.load_config",
                side_effect=ConfigError("bad cfg"),
            ),
            mock.patch("sys.stderr", buf),
        ):
            self.assertEqual(main(), 1)
        self.assertIn("laughing-octo-spork config error:", buf.getvalue())

        cfg = _cfg(self._tmp.name)
        buf2 = io.StringIO()
        with (
            mock.patch(
                "laughing_octo_spork.server.load_config", return_value=cfg
            ),
            mock.patch(
                "laughing_octo_spork.server.BoundedThreadingHTTPServer",
                side_effect=OSError("address in use"),
            ),
            mock.patch("sys.stderr", buf2),
        ):
            self.assertEqual(main(), 1)
        self.assertIn("127.0.0.1:0", buf2.getvalue())

        handlers: dict[int, Any] = {}

        def _capture_sig(signum: int, fn: Any) -> None:
            handlers[signum] = fn

        def _trigger_sig() -> None:
            deadline = time.monotonic() + 2.0
            while (
                signal.SIGTERM not in handlers and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            if signal.SIGTERM in handlers:
                handlers[signal.SIGTERM](signal.SIGTERM, None)

        th = threading.Thread(target=_trigger_sig, daemon=True)
        th.start()
        with (
            mock.patch(
                "laughing_octo_spork.server.load_config", return_value=cfg
            ),
            mock.patch("signal.signal", side_effect=_capture_sig),
        ):
            rc = main()
        th.join(timeout=2)
        self.assertEqual(rc, 0)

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

            # read_audit_log stays audit_degraded: true until process restart.
            req_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "read_audit_log",
                        "arguments": {"limit": 10},
                    },
                }
            ).encode("utf-8")
            st, _, raw = _http_req(port, "POST", "/mcp", req_body)
            self.assertEqual(st, 200)
            audit_res = json.loads(raw)["result"]["structuredContent"]
            self.assertTrue(audit_res["audit_degraded"])
            self.assertIn(
                "ok-1", [e["request_id"] for e in audit_res["entries"]]
            )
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
            t1: threading.Thread | None = None
            t2: threading.Thread | None = None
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

                resp3, _ = app.handle_tool_call(
                    3, "execute_code", {"code": "pass"}, "exec-3", None, 10
                )
                assert resp3 is not None
                self.assertEqual(
                    resp3["result"]["structuredContent"]["error_class"],
                    "quota_exceeded",
                )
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
            finally:
                release.set()
                if t1 is not None:
                    t1.join(timeout=5)
                if t2 is not None:
                    t2.join(timeout=5)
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
            cfg = _cfg(self._tmp.name, with_s3=True)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            audit = AuditLogger(self._tmp.name, sc)
            app = BrokerApp(cfg, scrubber=sc, audit=audit, upstream=upstream)
            try:
                stderr_buf = io.StringIO()
                with (
                    contextlib.redirect_stderr(stderr_buf),
                    mock.patch.object(
                        audit,
                        "write_event",
                        side_effect=AuditWriteError("disk full"),
                    ),
                ):
                    r_presign, _ = app.handle_tool_call(
                        1, "s3_presign", {"key": "k", "method": "GET"},
                        "p-1", None, 10,
                    )
                    assert r_presign is not None
                    sc_err = r_presign["result"]["structuredContent"]
                    self.assertEqual(
                        sc_err["error_class"], "audit_write_failed"
                    )
                    self.assertIn("s3_presign", sc_err["message"])
                    r_del, _ = app.handle_tool_call(
                        2, "delete_runtime", {"name": "runtimes/x"},
                        "d-1", None, 10,
                    )
                    assert r_del is not None
                    self.assertTrue(r_del["result"]["audit_degraded"])
                err_text = stderr_buf.getvalue()
                self.assertIn(
                    "laughing-octo-spork audit preflight error (s3_presign): "
                    "disk full",
                    err_text,
                )
                self.assertIn(
                    "laughing-octo-spork audit preflight error "
                    "(delete_runtime): disk full",
                    err_text,
                )
                self.assertIn(
                    "laughing-octo-spork audit complete error "
                    "(delete_runtime): disk full",
                    err_text,
                )
            finally:
                audit.close()

    def test_combined_rate_limit_and_post_call_degraded(self) -> None:
        rl = RateLimiter(limits={"token_inject": 2}, window_s=60.0)
        self.assertEqual(rl.limit_for("token_inject"), 2)
        self.assertEqual(rl.window_s, 60.0)
        self.assertTrue(rl.allow("token_inject"))
        self.assertTrue(rl.allow("token_inject"))
        self.assertFalse(rl.allow("token_inject"))

        sc = SecretScrubber()
        cfg = _cfg(self._tmp.name, with_s3=True)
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
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stderr(stderr_buf),
                mock.patch.object(
                    audit, "write_event", side_effect=_fail_second
                ),
            ):
                resp, _ = app.handle_tool_call(
                    1, "s3_presign", {"key": "f", "method": "PUT"},
                    "ps-1", None, 10,
                )
            self.assertIn(
                "laughing-octo-spork audit complete error (s3_presign): "
                "post-call io error",
                stderr_buf.getvalue(),
            )
            assert resp is not None
            payload = resp["result"]["structuredContent"]
            self.assertTrue(payload["audit_degraded"])
            self.assertIn("https://s3.example.com/bkt/", payload["url"])
        finally:
            audit.close()

    def test_runtime_lookup_failure_precedence_and_write_failure_audits_fp(
        self,
    ) -> None:
        sc = SecretScrubber()
        cfg = _cfg(self._tmp.name, with_gcp=True, with_github=True)
        upstream = mock.MagicMock()
        upstream.get_runtime_connection_info.side_effect = BrokerError(
            "runtime_not_found", "runtime gone", 404
        )
        gcp_mint = mock.MagicMock(
            return_value={
                "token": "ya29.CONCURRENT-SCRUB-GCP",
                "project_id": "sandbox-1",
                "scope": "compute",
                "token_fingerprint": "sha256:gcp111111111",
                "expires_at": "2026-12-29T11:00:00Z",
                "env": {},
            }
        )
        gh_mint = mock.MagicMock(
            return_value={
                "token": "ghs_CONCURRENT-SCRUB-GH",
                "repositories": "all",
                "permissions": github.DEFAULT_PERMISSIONS,
                "token_fingerprint": "sha256:gh1111111111",
                "expires_at": "2026-12-29T11:00:00Z",
                "setup": "",
            }
        )
        write_spy = mock.MagicMock()
        app = BrokerApp(
            cfg,
            scrubber=sc,
            upstream=upstream,
            providers=ProviderAdapters(
                mint_gcp_token=gcp_mint,
                mint_github_token=gh_mint,
                contents_ensure_dir_and_put_file=write_spy,
            ),
        )
        try:
            r1, _ = app.handle_tool_call(
                1,
                "inject_gcp_token",
                {"runtime_id": "runtimes/missing"},
                "req-no-mint-gcp",
                None,
                10,
            )
            assert r1 is not None
            self.assertEqual(
                r1["result"]["structuredContent"]["error_class"],
                "runtime_not_found",
            )
            r2, _ = app.handle_tool_call(
                2,
                "inject_github_token",
                {"runtime_id": "runtimes/missing"},
                "req-no-mint-gh",
                None,
                10,
            )
            assert r2 is not None
            self.assertEqual(
                r2["result"]["structuredContent"]["error_class"],
                "runtime_not_found",
            )
            write_spy.assert_not_called()
            self.assertNotIn(
                "ya29.CONCURRENT-SCRUB-GCP",
                sc.scrub_text("ya29.CONCURRENT-SCRUB-GCP"),
            )
            self.assertNotIn(
                "ghs_CONCURRENT-SCRUB-GH",
                sc.scrub_text("ghs_CONCURRENT-SCRUB-GH"),
            )
        finally:
            app.audit.close()

        # When Contents write fails after minting, error audit logs fingerprint.
        upstream_ok = mock.MagicMock()
        upstream_ok.get_runtime_connection_info.return_value = (
            "https://rt.example",
            "proxy-tok",
        )
        fail_write = mock.MagicMock(
            side_effect=BrokerError("upstream_error", "write failed", 500)
        )
        app2 = BrokerApp(
            cfg,
            scrubber=sc,
            upstream=upstream_ok,
            providers=ProviderAdapters(
                mint_gcp_token=lambda *_a, **_kw: {
                    "token": "ya29.RAW-FAIL-GCP",
                    "project_id": "sandbox-1",
                    "scope": "compute",
                    "token_fingerprint": "sha256:gcpfail123456",
                    "expires_at": "2026-12-29T11:00:00Z",
                    "env": {},
                },
                mint_github_token=lambda *_a, **_kw: {
                    "token": "ghs_RAW-FAIL-GH",
                    "repositories": "all",
                    "permissions": github.DEFAULT_PERMISSIONS,
                    "token_fingerprint": "sha256:ghfail1234567",
                    "expires_at": "2026-12-29T11:00:00Z",
                    "setup": "",
                },
                contents_ensure_dir_and_put_file=fail_write,
            ),
        )
        try:
            for req_id, tool, exp_fp in (
                ("req-fail-gcp", "inject_gcp_token", "sha256:gcpfail123456"),
                (
                    "req-fail-gh",
                    "inject_github_token",
                    "sha256:ghfail1234567",
                ),
            ):
                resp, _ = app2.handle_tool_call(
                    1,
                    tool,
                    {"runtime_id": "runtimes/1"},
                    req_id,
                    None,
                    10,
                )
                assert resp is not None
                self.assertTrue(resp["result"]["isError"])
                entries = app2.audit.query(request_id=req_id, limit=10)[
                    "entries"
                ]
                completed = [e for e in entries if e["phase"] == "completed"]
                self.assertEqual(len(completed), 1)
                self.assertEqual(
                    completed[0]["summary"]["token_fingerprint"], exp_fp
                )
                self.assertEqual(
                    completed[0]["summary"]["expires_at"],
                    "2026-12-29T11:00:00Z",
                )
            with open(
                os.path.join(self._tmp.name, "audit.jsonl"), encoding="utf-8"
            ) as fh:
                audit_text = fh.read()
            self.assertNotIn("ya29.RAW-FAIL-GCP", audit_text)
            self.assertNotIn("ghs_RAW-FAIL-GH", audit_text)
        finally:
            app2.audit.close()

    def test_malformed_runtime_url_audits_mint_summary_without_dialing(
        self,
    ) -> None:
        bad_urls = (
            "https://[::1/path",
            "https://rt.example:99999",
            "https://rt.example:notaport",
            "https://",
            "https:///path",
        )
        with FakeUpstreamServer() as up:
            up.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.up"}
            )
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name, with_gcp=True, with_github=True)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(
                cfg,
                scrubber=sc,
                upstream=upstream,
                providers=ProviderAdapters(
                    mint_gcp_token=lambda *_a, **_kw: {
                        "token": "ya29.RAW-BADURL-GCP",
                        "project_id": "sandbox-1",
                        "scope": "compute",
                        "token_fingerprint": "sha256:gcpbadurl1234",
                        "expires_at": "2026-12-29T11:00:00Z",
                        "env": {},
                    },
                    mint_github_token=lambda *_a, **_kw: {
                        "token": "ghs_RAW-BADURL-GH",
                        "repositories": "all",
                        "permissions": github.DEFAULT_PERMISSIONS,
                        "token_fingerprint": "sha256:ghbadurl12345",
                        "expires_at": "2026-12-29T11:00:00Z",
                        "setup": "",
                    },
                ),
            )
            try:
                for idx, bad_url in enumerate(bad_urls):
                    proxy_tok = f"proxy-secret-badurl-{idx}"
                    up.add_json_route(
                        "POST",
                        "/mcp",
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "structuredContent": {
                                    "connectionInfo": {
                                        "url": bad_url,
                                        "token": proxy_tok,
                                    }
                                }
                            },
                        },
                    )
                    with mock.patch(
                        "laughing_octo_spork.contents_api.open_host_connection"
                    ) as open_mock:
                        for tool, exp_fp in (
                            ("inject_gcp_token", "sha256:gcpbadurl1234"),
                            ("inject_github_token", "sha256:ghbadurl12345"),
                        ):
                            req_id = f"req-badurl-{idx}-{tool}"
                            resp, _ = app.handle_tool_call(
                                idx + 1,
                                tool,
                                {"runtime_id": "runtimes/1"},
                                req_id,
                                None,
                                10,
                            )
                            assert resp is not None
                            self.assertTrue(resp["result"]["isError"])
                            self.assertEqual(
                                resp["result"]["structuredContent"][
                                    "error_class"
                                ],
                                "upstream_error",
                            )
                            entries = app.audit.query(
                                request_id=req_id, limit=10
                            )["entries"]
                            completed = [
                                e for e in entries if e["phase"] == "completed"
                            ]
                            self.assertEqual(len(completed), 1)
                            self.assertEqual(
                                completed[0]["summary"]["token_fingerprint"],
                                exp_fp,
                            )
                            self.assertEqual(
                                completed[0]["summary"]["expires_at"],
                                "2026-12-29T11:00:00Z",
                            )
                        open_mock.assert_not_called()
                    self.assertNotIn(proxy_tok, sc.scrub_text(proxy_tok))
                with open(
                    os.path.join(self._tmp.name, "audit.jsonl"),
                    encoding="utf-8",
                ) as fh:
                    audit_text = fh.read()
                self.assertNotIn("ya29.RAW-BADURL-GCP", audit_text)
                self.assertNotIn("ghs_RAW-BADURL-GH", audit_text)
                for idx in range(len(bad_urls)):
                    self.assertNotIn(
                        f"proxy-secret-badurl-{idx}", audit_text
                    )
            finally:
                upstream.close()
                app.audit.close()

    def test_tools_list_propagates_upstream_jsonrpc_errors(self) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})
            sc = SecretScrubber()
            sc.register_secret("top-secret-list-tok")
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            try:
                up.add_json_route(
                    "POST",
                    "/mcp",
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "error": {
                            "code": -32001,
                            "message": "bad token top-secret-list-tok",
                            "data": {"detail": "top-secret-list-tok"},
                        },
                    },
                    extra_headers={"Mcp-Session-Id": "sess-err-1"},
                )
                st, body, hdrs = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
                    "r-err-dict",
                )
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("Mcp-Session-Id"), "sess-err-1")
                assert body is not None
                self.assertNotIn("result", body)
                self.assertEqual(body["id"], 10)
                self.assertEqual(body["error"]["code"], -32001)
                self.assertNotIn(
                    "top-secret-list-tok", json.dumps(body["error"])
                )
                self.assertIn("[REDACTED]", body["error"]["message"])
                self.assertEqual(
                    body["error"]["data"]["detail"], "[REDACTED]"
                )

                # Non-dict error is normalized via _jsonrpc_error (-32603).
                up.add_json_route(
                    "POST",
                    "/mcp",
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "error": "raw failure top-secret-list-tok",
                    },
                    extra_headers={"Mcp-Session-Id": "sess-err-2"},
                )
                st2, body2, hdrs2 = app.dispatch_jsonrpc(
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
                    "r-err-str",
                )
                self.assertEqual(st2, 200)
                self.assertEqual(hdrs2.get("Mcp-Session-Id"), "sess-err-2")
                assert body2 is not None
                self.assertEqual(body2["error"]["code"], -32603)
                self.assertNotIn(
                    "top-secret-list-tok", body2["error"]["message"]
                )
            finally:
                upstream.close()
                app.audit.close()

    def test_shutdown_aborts_stalled_non_sse_upstream_and_is_idempotent(
        self,
    ) -> None:
        entered = threading.Event()
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})

            def _hang(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered.set()
                up.shutdown_event.wait(timeout=10.0)

            up.add_route("POST", "/mcp", _hang)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
                timeout_s=30.0,
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app, shutdown_grace_s=0.15)
            req_done = threading.Event()

            def _call() -> None:
                try:
                    _http_req(
                        port,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 99,
                                "method": "tools/call",
                                "params": {
                                    "name": "list_runtimes",
                                    "arguments": {},
                                },
                            }
                        ).encode("utf-8"),
                    )
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    req_done.set()

            stderr_buf = io.StringIO()
            client_th = threading.Thread(target=_call)
            with contextlib.redirect_stderr(stderr_buf):
                client_th.start()
                try:
                    self.assertTrue(entered.wait(timeout=3.0))
                    t0 = time.monotonic()
                    srv.shutdown()
                    srv.server_close()
                    srv.server_close()  # idempotent second call
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 2.0)
                    self.assertTrue(srv.drained)
                    self.assertTrue(req_done.wait(timeout=2.0))
                finally:
                    srv.server_close()
                    upstream.close()
                    th.join(timeout=5)
                    client_th.join(timeout=5)
                    app.audit.close()
            for line in stderr_buf.getvalue().splitlines():
                self.assertIn("laughing-octo-spork request error:", line)

    def test_main_skips_audit_close_when_not_drained(self) -> None:
        cfg = _cfg(self._tmp.name)
        fake_srv = mock.MagicMock()
        fake_srv.drained = False
        fake_app = mock.MagicMock()
        with (
            mock.patch(
                "laughing_octo_spork.server.load_config", return_value=cfg
            ),
            mock.patch(
                "laughing_octo_spork.server.BrokerApp", return_value=fake_app
            ),
            mock.patch(
                "laughing_octo_spork.server.BoundedThreadingHTTPServer",
                return_value=fake_srv,
            ),
            mock.patch(
                "laughing_octo_spork.server.close_provider_pool"
            ) as pool_close,
            mock.patch(
                "laughing_octo_spork.server.close_contents_pool"
            ) as contents_close,
            mock.patch(
                "laughing_octo_spork.server.close_token_inject_executor"
            ) as exec_close,
            mock.patch("signal.signal"),
        ):
            rc = main()
        self.assertEqual(rc, 0)
        fake_srv.server_close.assert_called_once()
        fake_app.upstream.close.assert_called_once()
        contents_close.assert_called_once()
        pool_close.assert_called_once()
        exec_close.assert_called_once()
        fake_app.audit.close.assert_not_called()

    def test_subprocess_sigterm_exits_promptly_with_hanging_non_sse_call(
        self,
    ) -> None:
        entered = threading.Event()
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})

            def _hang(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered.set()
                up.shutdown_event.wait(timeout=15.0)

            up.add_route("POST", "/mcp", _hang)

            creds_dir = os.path.join(self._tmp.name, "creds")
            state_dir = os.path.join(self._tmp.name, "state")
            os.makedirs(creds_dir, mode=0o700, exist_ok=True)
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            adc_path = os.path.join(creds_dir, "colab_adc.json")
            with open(adc_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "type": "authorized_user",
                        "client_id": "cid",
                        "client_secret": "csec",
                        "refresh_token": "rtok",
                        "quota_project_id": "qp",
                    },
                    fh,
                )
            os.chmod(adc_path, 0o600)

            script = (
                "import sys\n"
                "import laughing_octo_spork.server as s\n"
                "import laughing_octo_spork.upstream_colab as u\n"
                "orig_cls = s.BoundedThreadingHTTPServer\n"
                "class _FastSrv(orig_cls):\n"
                "    def __init__(self, server_address, *a, **kw):\n"
                "        kw.setdefault('shutdown_grace_s', 0.25)\n"
                "        super().__init__((server_address[0], 0), *a, **kw)\n"
                "        print(self.server_address[1], flush=True)\n"
                "s.BoundedThreadingHTTPServer = _FastSrv\n"
                "orig_up = u.UpstreamColabClient\n"
                "class _FastUp(orig_up):\n"
                "    def __init__(self, adc, scrubber, *a, **kw):\n"
                f"        kw['mcp_url'] = {f'{up.url}/mcp'!r}\n"
                f"        kw['token_url'] = {f'{up.url}/token'!r}\n"
                "        super().__init__(adc, scrubber, *a, **kw)\n"
                "import laughing_octo_spork.dispatch as d\n"
                "d.UpstreamColabClient = _FastUp\n"
                "sys.exit(s.main())\n"
            )
            env = dict(os.environ)
            env["LAUGHING_OCTO_SPORK_HOST"] = "127.0.0.1"
            env["LAUGHING_OCTO_SPORK_PORT"] = "8003"
            env["LAUGHING_OCTO_SPORK_CREDENTIALS_DIR"] = creds_dir
            env["LAUGHING_OCTO_SPORK_STATE_DIR"] = state_dir
            src_dir = os.path.realpath(
                os.path.join(os.path.dirname(__file__), "..", "src")
            )
            pkg_file = getattr(laughing_octo_spork, "__file__", None)
            if "PYTHONPATH" not in env and pkg_file is not None:
                pkg_path = os.path.realpath(pkg_file)
                if os.path.commonpath([src_dir, pkg_path]) == src_dir:
                    env["PYTHONPATH"] = src_dir

            proc = subprocess.Popen(
                [sys.executable, "-c", script],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            req_th: threading.Thread | None = None
            try:
                port = _read_subprocess_port(proc, timeout_s=5.0)
                # Wait for /healthz to come up.
                deadline = time.monotonic() + 5.0
                ready = False
                while time.monotonic() < deadline:
                    try:
                        st, _, _ = _http_req(port, "GET", "/healthz")
                        if st == 200:
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.05)
                self.assertTrue(ready, "subprocess server did not start")

                def _send_hang() -> None:
                    try:
                        _http_req(
                            port,
                            "POST",
                            "/mcp",
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "tools/call",
                                    "params": {
                                        "name": "list_runtimes",
                                        "arguments": {},
                                    },
                                }
                            ).encode("utf-8"),
                        )
                    except (OSError, http.client.HTTPException):
                        pass

                req_th = threading.Thread(target=_send_hang, daemon=True)
                req_th.start()
                self.assertTrue(entered.wait(timeout=5.0))

                t0 = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=3.0)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 0)
                self.assertLess(elapsed, 2.5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
                if req_th is not None:
                    req_th.join(timeout=2.0)

    def test_http_framing_unknown_routes_and_extra_headers(self) -> None:
        def _raw_http(port: int, payload: bytes) -> tuple[int, dict[str, Any]]:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
                buf = bytearray()
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
            head, _, body = bytes(buf).partition(b"\r\n\r\n")
            status_code = int(head.split(b"\r\n", 1)[0].split()[1])
            parsed: dict[str, Any] = (
                json.loads(body.decode("utf-8")) if body else {}
            )
            return status_code, parsed

        with FakeUpstreamServer() as up:
            up.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.hdr"}
            )
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}},
                extra_headers={"Mcp-Session-Id": "sess-extra-1"},
            )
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
                # Unknown routes -> 404 for GET, DELETE, POST.
                for method in ("GET", "DELETE", "POST"):
                    st, _, _ = _http_req(
                        port,
                        method,
                        "/nope",
                        b"{}" if method == "POST" else None,
                    )
                    self.assertEqual(st, 404)

                # Missing Content-Length and non-numeric Content-Length -> 400.
                st_miss, j_miss = _raw_http(
                    port,
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
                self.assertEqual(st_miss, 400)
                self.assertEqual(j_miss["error"]["code"], -32700)

                st_nan, j_nan = _raw_http(
                    port,
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Content-Length: abc\r\n\r\n",
                )
                self.assertEqual(st_nan, 400)
                self.assertEqual(j_nan["error"]["code"], -32700)

                # Chunked EOF -> 400 -32700.
                st_eof, j_eof = _raw_http(
                    port,
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n5\r\nhi",
                )
                self.assertEqual(st_eof, 400)
                self.assertEqual(j_eof["error"]["code"], -32700)

                # Malformed chunked framing -> 400 -32700.
                st_mal, j_mal = _raw_http(
                    port,
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\nZZ\r\n\r\n",
                )
                self.assertEqual(st_mal, 400)
                self.assertEqual(j_mal["error"]["code"], -32700)

                # Oversized chunked body -> 413 -32700.
                with mock.patch(
                    "laughing_octo_spork.server.MAX_POST_BODY_BYTES", 16
                ):
                    st_big, j_big = _raw_http(
                        port,
                        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        b"11\r\n" + (b"a" * 17) + b"\r\n0\r\n\r\n",
                    )
                self.assertEqual(st_big, 413)
                self.assertEqual(j_big["error"]["code"], -32700)

                # _send_json extra_headers forwarding (Mcp-Session-Id).
                st_ok, hdrs_ok, _ = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
                    ).encode("utf-8"),
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(hdrs_ok.get("mcp-session-id"), "sess-extra-1")
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2.0)
                app.audit.close()
                app.upstream.close()

    def test_bounded_server_queue_cap_and_close_drains_queued(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class _SlowHandler(McpRequestHandler):
            def do_GET(self) -> None:
                entered.set()
                release.wait(timeout=5.0)
                self._send_json(200, {"ok": True})

        app = BrokerApp(_cfg(self._tmp.name))
        srv = BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            _SlowHandler,
            app,
            max_workers=1,
            max_pending=2,
            shutdown_grace_s=1.0,
        )
        port = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # 1) Active request occupies the sole worker.
            s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s1.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            self.assertTrue(entered.wait(timeout=3.0))

            # 2) Second request sits in the pending queue (max_pending=2).
            s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s2.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            deadline = time.monotonic() + 2.0
            while srv._queue.qsize() < 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(srv._queue.qsize(), 1)

            # 3) Third request exceeds max_pending=2 and is dropped immediately.
            s3 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s3.settimeout(2.0)
            try:
                s3.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                data3 = s3.recv(1024)
                self.assertEqual(data3, b"")
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                s3.close()

            # 4) Closing server drains queued s2 before waiting on active s1.
            def _release_later() -> None:
                time.sleep(0.1)
                release.set()

            release_th = threading.Thread(target=_release_later, daemon=True)
            release_th.start()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3.0)
            release_th.join(timeout=2.0)
            self.assertTrue(srv.drained)

            # Queued request s2 was closed without receiving a 200 response.
            s2.settimeout(1.0)
            try:
                self.assertEqual(s2.recv(1024), b"")
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                s2.close()
            s1.close()

            # 5) process_request after closing rejects immediately.
            a_sock, b_sock = socket.socketpair()
            try:
                srv.process_request(a_sock, ("127.0.0.1", 0))
                self.assertEqual(a_sock.fileno(), -1)
            finally:
                b_sock.close()
        finally:
            release.set()
            app.audit.close()
            app.upstream.close()

    def test_shutdown_aborts_hanging_oauth2_refresh_and_drains(self) -> None:
        entered = threading.Event()
        with FakeUpstreamServer() as up:
            def _hang_token(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered.set()
                up.shutdown_event.wait(timeout=10.0)

            up.add_route("POST", "/token", _hang_token)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
                timeout_s=30.0,
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app, shutdown_grace_s=0.15)
            req_done = threading.Event()

            def _call() -> None:
                try:
                    _http_req(
                        port,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 101,
                                "method": "tools/call",
                                "params": {
                                    "name": "list_runtimes",
                                    "arguments": {},
                                },
                            }
                        ).encode("utf-8"),
                    )
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    req_done.set()

            stderr_buf = io.StringIO()
            client_th = threading.Thread(target=_call)
            with contextlib.redirect_stderr(stderr_buf):
                client_th.start()
                try:
                    self.assertTrue(entered.wait(timeout=3.0))
                    t0 = time.monotonic()
                    srv.shutdown()
                    srv.server_close()
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 2.0)
                    self.assertTrue(srv.drained)
                    self.assertTrue(req_done.wait(timeout=2.0))
                finally:
                    srv.server_close()
                    upstream.close()
                    th.join(timeout=5)
                    client_th.join(timeout=5)
                    app.audit.close()
            self.assertNotIn("BrokenPipeError", stderr_buf.getvalue())
            self.assertNotIn("Traceback", stderr_buf.getvalue())

    def test_post_content_length_ascii_validation(self) -> None:
        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv, th, port = self._start_server(app)
        try:
            # Non-ASCII digit byte 0xb2 ('²') returns HTTP 400 JSON-RPC -32700.
            raw_bad = (
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: \xb2\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(raw_bad)
                chunks: list[bytes] = []
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            resp_raw = b"".join(chunks)
            head, _, body = resp_raw.partition(b"\r\n\r\n")
            self.assertIn(b"400 ", head)
            err_doc = json.loads(body.decode("utf-8"))
            self.assertEqual(err_doc["error"]["code"], -32700)

            # 5000-digit Content-Length exceeds int_max_str_digits -> HTTP 400.
            raw_huge = (
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: " + (b"9" * 5000) + b"\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(raw_huge)
                chunks_huge: list[bytes] = []
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    chunks_huge.append(chunk)
            head_huge, _, body_huge = b"".join(chunks_huge).partition(
                b"\r\n\r\n"
            )
            self.assertIn(b"400 ", head_huge)
            err_huge = json.loads(body_huge.decode("utf-8"))
            self.assertEqual(err_huge["error"]["code"], -32700)

            # Valid Content-Length above MAX_POST_BODY_BYTES still returns 413.
            raw_413 = (
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 999999999\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(raw_413)
                chunks_413: list[bytes] = []
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    chunks_413.append(chunk)
            head_413, _, _ = b"".join(chunks_413).partition(b"\r\n\r\n")
            self.assertIn(b"413 ", head_413)

            # Whitespace-padded ASCII Content-Length is accepted.
            ping = json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            ).encode("utf-8")
            raw_ok = (
                b"POST /mcp HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                + f"Content-Length:   {len(ping)}  \r\n\r\n".encode("ascii")
                + ping
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(raw_ok)
                chunks_ok: list[bytes] = []
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    chunks_ok.append(chunk)
            head_ok, _, body_ok = b"".join(chunks_ok).partition(b"\r\n\r\n")
            self.assertIn(b"200 ", head_ok)
            self.assertEqual(json.loads(body_ok.decode("utf-8"))["result"], {})
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.audit.close()
            app.upstream.close()

    def test_server_close_joins_workers_and_tracks_drained(self) -> None:
        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv, th, _ = self._start_server(app, shutdown_grace_s=0.1)
        try:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            self.assertTrue(srv.drained)
            self.assertTrue(all(not w.is_alive() for w in srv._workers))
        finally:
            app.audit.close()
            app.upstream.close()

        # If a worker stays alive past the join deadline, drained is False.
        app2 = BrokerApp(cfg)
        srv2, th2, _ = self._start_server(app2, shutdown_grace_s=0.05)
        fake_stuck = mock.MagicMock()
        fake_stuck.is_alive.return_value = True
        srv2._workers.append(fake_stuck)
        try:
            srv2.shutdown()
            srv2.server_close()
            th2.join(timeout=5)
            self.assertFalse(srv2.drained)
            fake_stuck.join.assert_called_once()
        finally:
            app2.audit.close()
            app2.upstream.close()

    def test_signal_handler_one_shot_guard(self) -> None:
        cfg = _cfg(self._tmp.name)
        fake_srv = mock.MagicMock()
        fake_srv.drained = True
        fake_app = mock.MagicMock()
        handlers: dict[int, Any] = {}

        def _capture(sig: int, fn: Any) -> None:
            handlers[sig] = fn

        def _serve() -> None:
            handlers[signal.SIGTERM](signal.SIGTERM, None)
            handlers[signal.SIGTERM](signal.SIGTERM, None)
            handlers[signal.SIGINT](signal.SIGINT, None)

        fake_srv.serve_forever.side_effect = _serve
        started: list[Any] = []
        real_thread = threading.Thread

        def _spy_thread(*args: Any, **kwargs: Any) -> threading.Thread:
            th = real_thread(*args, **kwargs)
            started.append(th)
            return th

        with (
            mock.patch(
                "laughing_octo_spork.server.load_config", return_value=cfg
            ),
            mock.patch(
                "laughing_octo_spork.server.BrokerApp", return_value=fake_app
            ),
            mock.patch(
                "laughing_octo_spork.server.BoundedThreadingHTTPServer",
                return_value=fake_srv,
            ),
            mock.patch("signal.signal", side_effect=_capture),
            mock.patch("threading.Thread", side_effect=_spy_thread),
        ):
            rc = main()
        for th in started:
            th.join(timeout=2)
        self.assertEqual(rc, 0)
        self.assertEqual(len(started), 1)
        fake_srv.shutdown.assert_called_once()

    def test_single_pass_json_serialization_and_degraded_fallback(
        self,
    ) -> None:
        from laughing_octo_spork.dispatch import PreSerializedJson

        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.t"})
            up_resp = {
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"runtimes": ["r1"], "note": "café"},
            }
            up.add_json_route("POST", "/mcp", 200, up_resp)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name, with_s3=True)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, scrubber=sc, upstream=upstream)
            srv, th, port = self._start_server(app)
            try:
                real_dumps = json.dumps
                seen_objs: list[Any] = []

                def _counting_dumps(obj: Any, *a: Any, **kw: Any) -> str:
                    seen_objs.append(obj)
                    return real_dumps(obj, *a, **kw)

                # 1) Upstream response is serialized once across dispatch+HTTP.
                with mock.patch("json.dumps", side_effect=_counting_dumps):
                    st, _, raw = _http_req(
                        port,
                        "POST",
                        "/mcp",
                        real_dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 7,
                                "method": "tools/call",
                                "params": {
                                    "name": "list_runtimes",
                                    "arguments": {},
                                },
                            }
                        ).encode("utf-8"),
                    )
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw), up_resp)
                up_dumps = [o for o in seen_objs if o == up_resp]
                self.assertEqual(len(up_dumps), 1)

                # 2) Direct dispatch returns PreSerializedJson with exact bytes.
                st2, body2, _ = app.dispatch_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": "list_runtimes", "arguments": {}},
                    },
                    request_id="req-pre",
                )
                self.assertEqual(st2, 200)
                self.assertIsInstance(body2, PreSerializedJson)
                assert isinstance(body2, PreSerializedJson)
                self.assertEqual(
                    body2.json_bytes,
                    real_dumps(up_resp, ensure_ascii=False).encode("utf-8"),
                )

                # 3) Custom tool payload is serialized once in _execute_custom.
                seen_objs.clear()
                with mock.patch("json.dumps", side_effect=_counting_dumps):
                    custom_resp, _ = app.handle_tool_call(
                        8,
                        "s3_presign",
                        {"key": "a/b.bin", "method": "GET"},
                        "req-custom",
                        None,
                        10,
                    )
                assert custom_resp is not None
                payload = custom_resp["result"]["structuredContent"]
                self.assertEqual(
                    custom_resp["result"]["content"][0]["text"],
                    real_dumps(payload, ensure_ascii=False),
                )
                payload_dumps = [o for o in seen_objs if o == payload]
                self.assertEqual(len(payload_dumps), 1)

                # 4) audit_degraded on upstream drops PreSerializedJson cache.
                stderr_buf = io.StringIO()
                with (
                    contextlib.redirect_stderr(stderr_buf),
                    mock.patch.object(
                        app.audit,
                        "write_event",
                        side_effect=AuditWriteError("io err"),
                    ),
                ):
                    st3, _, raw3 = _http_req(
                        port,
                        "POST",
                        "/mcp",
                        real_dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 7,
                                "method": "tools/call",
                                "params": {
                                    "name": "list_runtimes",
                                    "arguments": {},
                                },
                            }
                        ).encode("utf-8"),
                    )
                self.assertEqual(st3, 200)
                dec3 = json.loads(raw3)
                self.assertTrue(dec3["result"]["audit_degraded"])
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()

    def test_provider_adapters_rejects_removed_dead_fields(self) -> None:
        for kw in ("contents_ensure_dir", "contents_put_file"):
            with self.assertRaises(TypeError):
                ProviderAdapters(**{kw: lambda *a, **k: None})  # type: ignore

    def test_fake_upstream_aborted_client_emits_no_stderr(self) -> None:
        stderr_buf = io.StringIO()
        big_body = b"x" * (256 * 1024)
        with (
            contextlib.redirect_stderr(stderr_buf),
            FakeUpstreamServer() as srv,
        ):
            srv.add_raw_route("GET", "/big", 200, big_body)
            host_port = srv.url.removeprefix("http://").split(":")
            sock = socket.create_connection(
                (host_port[0], int(host_port[1])), timeout=5
            )
            try:
                sock.sendall(b"GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                sock.recv(64)
            finally:
                sock.close()
            time.sleep(0.05)
        self.assertEqual(stderr_buf.getvalue(), "")

    def test_abort_request_socket_and_handle_error_semantics(self) -> None:
        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv = BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), McpRequestHandler, app
        )
        try:
            fake_sock = mock.MagicMock(spec=socket.socket)
            srv._abort_request_socket(fake_sock)
            fake_sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            fake_sock.close.assert_not_called()

            # Suppress client-disconnect errors during shutdown.
            srv._closing = True
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                try:
                    raise BrokenPipeError("client gone")
                except BrokenPipeError:
                    srv.handle_error(fake_sock, ("127.0.0.1", 12345))
            self.assertEqual(stderr_buf.getvalue(), "")

            # Unexpected errors are still logged during shutdown.
            stderr_buf2 = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf2):
                try:
                    raise RuntimeError("unexpected failure")
                except RuntimeError:
                    srv.handle_error(fake_sock, ("127.0.0.1", 12345))
            self.assertIn("unexpected failure", stderr_buf2.getvalue())
        finally:
            srv.server_close()
            app.upstream.close()
            app.audit.close()

    def test_shutdown_aborts_stalled_provider_and_contents_and_drains(
        self,
    ) -> None:
        # Case A: stalled provider call (s3_list) aborts and drains cleanly.
        entered_s3 = threading.Event()
        with FakeUpstreamServer(keep_alive=True) as s3_srv:
            def _hang_s3(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered_s3.set()
                s3_srv.shutdown_event.wait(timeout=10.0)

            s3_srv.add_route("GET", "/bkt", _hang_s3)
            sc = SecretScrubber()
            cfg = _cfg(self._tmp.name, with_s3=True)
            app = BrokerApp(
                cfg,
                scrubber=sc,
                providers=ProviderAdapters(
                    s3_list_objects=lambda c, s, **kw: s3.list_objects(
                        c, s, **{**kw, "endpoint_override": s3_srv.url}
                    ),
                ),
            )
            srv, th, port = self._start_server(app, shutdown_grace_s=0.15)
            req_done = threading.Event()

            def _call_s3() -> None:
                try:
                    _http_req(
                        port,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 201,
                                "method": "tools/call",
                                "params": {
                                    "name": "s3_list",
                                    "arguments": {},
                                },
                            }
                        ).encode("utf-8"),
                    )
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    req_done.set()

            c_th = threading.Thread(target=_call_s3)
            c_th.start()
            try:
                self.assertTrue(entered_s3.wait(timeout=3.0))
                t0 = time.monotonic()
                srv.shutdown()
                srv.server_close()
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertTrue(srv.drained)
                self.assertTrue(req_done.wait(timeout=2.0))
            finally:
                s3_srv.shutdown_event.set()
                srv.server_close()
                app.upstream.close()
                th.join(timeout=5)
                c_th.join(timeout=5)
                app.audit.close()

        # Case B: stalled Contents API PUT aborts and drains cleanly.
        entered_put = threading.Event()
        with FakeUpstreamServer(keep_alive=True) as rt_srv:
            def _hang_put(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered_put.set()
                rt_srv.shutdown_event.wait(timeout=10.0)

            rt_srv.add_route(
                "PUT", "/api/contents/content/.laughing-octo-spork/gcp-token",
                _hang_put,
            )
            sc2 = SecretScrubber()
            cfg2 = _cfg(self._tmp.name, with_gcp=True)
            fake_up = mock.MagicMock()
            fake_up.get_runtime_connection_info.return_value = (
                rt_srv.url,
                "ptok-shutdown",
            )
            app2 = BrokerApp(
                cfg2,
                scrubber=sc2,
                upstream=fake_up,
                providers=ProviderAdapters(
                    mint_gcp_token=lambda *_a, **_kw: {
                        "token": "ya29.shutdown-test",
                        "project_id": "sandbox-1",
                        "scope": "compute",
                        "token_fingerprint": "sha256:000000000000",
                        "expires_at": "2026-12-29T12:00:00Z",
                        "env": {},
                    },
                ),
            )
            srv2, th2, port2 = self._start_server(app2, shutdown_grace_s=0.15)
            req_done2 = threading.Event()

            def _call_inject() -> None:
                try:
                    _http_req(
                        port2,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 202,
                                "method": "tools/call",
                                "params": {
                                    "name": "inject_gcp_token",
                                    "arguments": {"runtime_id": "runtimes/r1"},
                                },
                            }
                        ).encode("utf-8"),
                    )
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    req_done2.set()

            c_th2 = threading.Thread(target=_call_inject)
            c_th2.start()
            try:
                self.assertTrue(entered_put.wait(timeout=3.0))
                t0 = time.monotonic()
                srv2.shutdown()
                srv2.server_close()
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertTrue(srv2.drained)
                self.assertTrue(req_done2.wait(timeout=2.0))
            finally:
                rt_srv.shutdown_event.set()
                srv2.server_close()
                th2.join(timeout=5)
                c_th2.join(timeout=5)
                app2.audit.close()

    def test_direct_get_runtime_redacts_connection_info_token_over_http(
        self,
    ) -> None:
        raw_tok = "INERT-COLAB-PROXY-TOKEN-987654321"
        rt_payload = {
            "name": "runtimes/test-1",
            "state": "RUNNING",
            "connectionInfo": {
                "url": "https://rt.example",
                "token": raw_tok,
            },
        }
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.a"})
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "structuredContent": rt_payload,
                        "content": [
                            {"type": "text", "text": json.dumps(rt_payload)}
                        ],
                    },
                },
            )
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
                rpc_req = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "get_runtime",
                            "arguments": {"name": "runtimes/test-1"},
                        },
                    }
                ).encode("utf-8")
                status, _, resp_body = _http_req(port, "POST", "/mcp", rpc_req)
                self.assertEqual(status, 200)
                parsed = json.loads(resp_body)
                struct_tok = parsed["result"]["structuredContent"][
                    "connectionInfo"
                ]["token"]
                text_items = [
                    c.get("text", "") for c in parsed["result"]["content"]
                ]
                self.assertEqual(struct_tok, "[REDACTED]")
                self.assertTrue(
                    all(raw_tok not in t for t in text_items)
                )
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()

    def test_s3_list_rate_limit_and_non_eviction_of_primary_tokens(
        self,
    ) -> None:
        rt_tok = "TEST-EVICT-TOKEN-987654"
        jwt_tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890"
        xml_ok = (
            b"<ListBucketResult><Contents><Key>k1</Key>"
            b"<Size>5</Size></Contents></ListBucketResult>"
        )
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.a"})
            up.add_json_route(
                "POST",
                "/gcp-token",
                200,
                {"access_token": "ya29.RAW-GCP-EVICT", "expires_in": 3600},
            )
            up.add_json_route(
                "PUT", "/api/contents/content/.laughing-octo-spork", 201, {}
            )
            up.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                201,
                {},
            )
            up.add_raw_route("GET", "/bkt", 200, xml_ok, "application/xml")

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, raw: bytes
            ) -> None:
                msg = json.loads(raw.decode("utf-8"))
                tname = msg.get("params", {}).get("name")
                if tname == "get_runtime":
                    body = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "structuredContent": {
                                "connectionInfo": {
                                    "url": up.url,
                                    "token": rt_tok,
                                }
                            }
                        },
                    }
                else:
                    body = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "structuredContent": {
                                "stdout": f"{rt_tok} {jwt_tok}"
                            }
                        },
                    }
                enc = json.dumps(body).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(enc)))
                req.end_headers()
                req.wfile.write(enc)
                req.wfile.flush()

            up.add_route("POST", "/mcp", _mcp)
            cfg = _cfg(self._tmp.name, with_s3=True, with_gcp=True)

            # 1. Default RateLimiter enforces RATE_LIMITS["s3_list"].
            sc_rl = SecretScrubber()
            up_rl = UpstreamColabClient(
                cfg.colab_adc,
                sc_rl,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app_rl = BrokerApp(
                cfg,
                scrubber=sc_rl,
                upstream=up_rl,
                s3_endpoint_override=up.url,
            )
            try:
                cap = RATE_LIMITS["s3_list"]
                self.assertGreaterEqual(cap, 30)
                for idx in range(cap):
                    res, _ = app_rl.handle_tool_call(
                        idx + 1,
                        "s3_list",
                        {"prefix": f"p{idx}"},
                        f"req-rl-{idx}",
                        None,
                        10,
                    )
                    assert res is not None
                    self.assertNotIn("isError", res["result"])
                over, _ = app_rl.handle_tool_call(
                    cap + 1,
                    "s3_list",
                    {"prefix": "over"},
                    "req-rl-over",
                    None,
                    10,
                )
                assert over is not None
                self.assertEqual(
                    over["result"]["structuredContent"]["error_class"],
                    "quota_exceeded",
                )
            finally:
                up_rl.close()
                app_rl.audit.close()

            # 2. 64+ s3_list and 64+ s3_presign calls never evict active
            #    connectionInfo.token or bare RS256 JWT.
            sc = SecretScrubber()
            sc.register_secret(jwt_tok)
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(
                cfg,
                scrubber=sc,
                upstream=upstream,
                rate_limiter=RateLimiter(
                    limits={"s3_list": 200, "s3_presign": 200}
                ),
                gcp_token_uri_override=f"{up.url}/gcp-token",
                s3_endpoint_override=up.url,
            )
            try:
                inj, _ = app.handle_tool_call(
                    1,
                    "inject_gcp_token",
                    {"runtime_id": "runtimes/rt-1"},
                    "req-inj",
                    None,
                    10,
                )
                assert inj is not None
                self.assertNotIn("isError", inj["result"])

                before, _ = app.handle_tool_call(
                    2,
                    "execute_code",
                    {"code": "print('check')"},
                    "req-ex-1",
                    None,
                    10,
                )
                self.assertNotIn(rt_tok, json.dumps(before))
                self.assertNotIn(jwt_tok, json.dumps(before))

                for idx in range(64):
                    app.handle_tool_call(
                        10 + idx,
                        "s3_list",
                        {"prefix": f"p{idx}"},
                        f"req-list-{idx}",
                        None,
                        10,
                    )
                    app.handle_tool_call(
                        100 + idx,
                        "s3_presign",
                        {"key": f"k{idx}.bin", "method": "GET"},
                        f"req-pre-{idx}",
                        None,
                        10,
                    )

                after, _ = app.handle_tool_call(
                    200,
                    "execute_code",
                    {"code": "print('check')"},
                    "req-ex-2",
                    None,
                    10,
                )
                dumped_after = json.dumps(after)
                self.assertNotIn(rt_tok, dumped_after)
                self.assertNotIn(jwt_tok, dumped_after)
                self.assertIn("[REDACTED]", dumped_after)
            finally:
                upstream.close()
                app.audit.close()

    def test_dict_key_scrubbing_across_buffered_sse_errors_and_audit(
        self,
    ) -> None:
        m_regex = "ya29.INERT-TEST-MARKER-12345"
        m_reg = "inert-registered-secret-token-67890"
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.a"})

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, raw: bytes
            ) -> None:
                msg = json.loads(raw.decode("utf-8"))
                method = msg.get("method")
                if method == "tools/list":
                    err_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": {
                                "code": -32000,
                                "message": "upstream err",
                                "data": {m_regex: "ok", m_reg: "ok-2"},
                            },
                        }
                    ).encode("utf-8")
                    req.send_response(200)
                    req.send_header("Content-Type", "application/json")
                    req.send_header("Content-Length", str(len(err_body)))
                    req.end_headers()
                    req.wfile.write(err_body)
                    req.wfile.flush()
                    return
                tname = msg.get("params", {}).get("name")
                if tname == "execute_code":
                    ev = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {m_regex: "ok", m_reg: "ok-2"},
                    }
                    frame = f"data: {json.dumps(ev)}\n\n".encode("utf-8")
                    req.send_response(200)
                    req.send_header("Content-Type", "text/event-stream")
                    req.send_header("Content-Length", str(len(frame)))
                    req.end_headers()
                    req.wfile.write(frame)
                    req.wfile.flush()
                    return
                buf_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {m_regex: "ok", m_reg: "ok-2"},
                    }
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(buf_body)))
                req.end_headers()
                req.wfile.write(buf_body)
                req.wfile.flush()

            up.add_route("POST", "/mcp", _mcp)
            sc = SecretScrubber()
            sc.register_secret(m_reg)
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
                # 1. Buffered JSON response (get_runtime).
                _, _, txt_buf = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "get_runtime",
                                "arguments": {"name": "runtimes/1"},
                            },
                        }
                    ).encode("utf-8"),
                )
                self.assertNotIn(m_regex, txt_buf)
                self.assertNotIn(m_reg, txt_buf)

                # 2. Streamed SSE response (execute_code).
                _, _, txt_sse = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "execute_code",
                                "arguments": {"code": "1+1"},
                            },
                        }
                    ).encode("utf-8"),
                )
                self.assertNotIn(m_regex, txt_sse)
                self.assertNotIn(m_reg, txt_sse)

                # 3. tools/list JSON-RPC error.data payload.
                _, _, txt_err = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/list",
                            "params": {},
                        }
                    ).encode("utf-8"),
                )
                self.assertNotIn(m_regex, txt_err)
                self.assertNotIn(m_reg, txt_err)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()

    def test_http_framing_header_injection_and_upstream_error_audit(
        self,
    ) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route("POST", "/token", 200, {"access_token": "ya29.a"})
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "error": {"code": -32001, "message": "upstream boom"},
                },
            )
            cfg = _cfg(self._tmp.name)
            sc = SecretScrubber()
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, upstream=upstream, scrubber=sc)
            srv, th, port = self._start_server(app)
            try:
                raw_bad_reqs = (
                    (
                        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Content-Length: 2\r\n\r\n0\r\n\r\n",
                        b"conflicting Transfer-Encoding",
                    ),
                    (
                        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                        b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
                        b"duplicate Content-Length",
                    ),
                    (
                        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                        b"Transfer-Encoding: gzip\r\n\r\n",
                        b"unsupported Transfer-Encoding",
                    ),
                    (
                        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n"
                        b"Content-Length: 100\r\n\r\n{}",
                        b"unexpected EOF",
                    ),
                )
                for raw_req, expected in raw_bad_reqs:
                    with socket.create_connection(
                        ("127.0.0.1", port), timeout=3.0
                    ) as sock:
                        sock.sendall(raw_req)
                        sock.shutdown(socket.SHUT_WR)
                        resp_bytes = b""
                        while True:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            resp_bytes += chunk
                    self.assertIn(b"HTTP/1.1 400", resp_bytes)
                    self.assertIn(expected, resp_bytes)

                # Unsafe CR/LF in upstream Mcp-Session-Id is dropped.
                self.assertEqual(
                    dispatch._session_header(
                        {"mcp-session-id": "ok\r\nX-Injected: 1"}
                    ),
                    {},
                )
                self.assertEqual(
                    dispatch._session_header({"mcp-session-id": "clean-id"}),
                    {"Mcp-Session-Id": "clean-id"},
                )

                # Upstream JSON-RPC error on HTTP 200 is audited as error.
                st, _, _ = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 9,
                            "method": "tools/call",
                            "params": {
                                "name": "list_runtimes",
                                "arguments": {},
                            },
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                with open(
                    os.path.join(self._tmp.name, "audit.jsonl"),
                    encoding="utf-8",
                ) as fh:
                    recs = [json.loads(line) for line in fh if line.strip()]
                comp = [r for r in recs if r.get("phase") == "completed"]
                self.assertEqual(comp[-1]["status"], "error")
                self.assertEqual(comp[-1]["error_class"], "upstream_error")
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()

    def test_round2_dispatch_header_precheck_and_degraded_error_fixes(
        self,
    ) -> None:
        with FakeUpstreamServer() as up:
            up.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            up.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "error": {"code": -32000, "message": "boom"},
                },
            )
            cfg = _cfg(self._tmp.name)
            sc = SecretScrubber()
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                sc,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
            )
            app = BrokerApp(cfg, upstream=upstream, scrubber=sc)
            srv, th, port = self._start_server(app)
            try:
                # 1. Missing or non-string method -> HTTP 400 / -32600.
                for bad_msg in (
                    {"jsonrpc": "2.0", "id": 1},
                    {"jsonrpc": "2.0", "id": 1, "method": 123},
                ):
                    st, body_obj, _ = app.dispatch_jsonrpc(bad_msg, "req-m")
                    self.assertEqual(st, 400)
                    assert body_obj is not None
                    self.assertEqual(body_obj["error"]["code"], -32600)

                # 2. Unsafe X-Request-ID -> HTTP 400 / -32600.
                st_hdr, _, txt_hdr = _http_req(
                    port,
                    "POST",
                    "/mcp",
                    b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    headers={"X-Request-ID": "bad\x00id"},
                )
                self.assertEqual(st_hdr, 400)
                self.assertIn("invalid X-Request-ID", txt_hdr)

                # 3. Full lane does not consume rate-limit quota.
                app.control_sem.acquire()
                app.control_sem.acquire()
                app.control_sem.acquire()
                app.control_sem.acquire()
                try:
                    resp_full, _ = app.handle_tool_call(
                        2, "create_runtime", {}, "req-full", None, 10
                    )
                    assert resp_full is not None
                    self.assertTrue(resp_full["result"]["isError"])
                    self.assertEqual(
                        len(app.rate_limiter._hits["runtime_create"]), 0
                    )
                finally:
                    for _ in range(4):
                        app.control_sem.release()

                # 4. Invalid repositories fail in precheck without audit/quota.
                resp_gh, _ = app.handle_tool_call(
                    3,
                    "inject_github_token",
                    {"runtime_id": "rt-1", "repositories": ["  "]},
                    "req-gh-bad",
                    None,
                    10,
                )
                assert resp_gh is not None
                self.assertTrue(resp_gh["result"]["isError"])
                self.assertEqual(
                    len(app.rate_limiter._hits["token_inject"]), 0
                )

                # 5. Degraded post-call audit marks upstream error.data.
                with mock.patch.object(
                    app.audit,
                    "write_event",
                    side_effect=AuditWriteError("disk full"),
                ):
                    resp_err, _ = app.handle_tool_call(
                        7, "list_runtimes", {}, "req-deg-err", None, 10
                    )
                assert resp_err is not None
                self.assertTrue(
                    resp_err["error"]["data"]["audit_degraded"]
                )

                # 6. C0/DEL control chars rejected on headers; JSON-RPC id,
                # missing method (without id), and non-object params enforced.
                for bad_hdr in ("ok\x0bval", "ok\x1b[31m", "ok\x7fdel"):
                    st_rid, _, raw_rid = _http_req(
                        port,
                        "POST",
                        "/mcp",
                        json.dumps(
                            {"jsonrpc": "2.0", "id": 1, "method": "ping"}
                        ).encode("utf-8"),
                        headers={"X-Request-ID": bad_hdr},
                    )
                    self.assertEqual(st_rid, 400)
                    self.assertEqual(
                        json.loads(raw_rid)["error"]["code"], -32600
                    )

                bad_msgs: list[dict[str, Any]] = [
                    {"jsonrpc": "2.0"},
                    {"jsonrpc": "2.0", "method": 123},
                    {"jsonrpc": "2.0", "id": True, "method": "ping"},
                    {"jsonrpc": "2.0", "id": [1], "method": "ping"},
                ]
                for bad_msg in bad_msgs:
                    st_j, body_j, _ = app.dispatch_jsonrpc(
                        bad_msg, request_id="req-bad-rpc"
                    )
                    self.assertEqual(st_j, 400)
                    assert body_j is not None
                    self.assertEqual(body_j["error"]["code"], -32600)

                st_p, body_p, _ = app.dispatch_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "ping",
                        "params": "bad",
                    },
                    request_id="req-bad-params",
                )
                self.assertEqual(st_p, 200)
                assert body_p is not None
                self.assertEqual(body_p["error"]["code"], -32602)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()

    def test_delayed_json_execute_code_after_keepalive_delivers_payload(
        self,
    ) -> None:
        resp_obj = {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        body_bytes = json.dumps(resp_obj).encode("utf-8")

        def _delayed_json(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            time.sleep(0.16)
            req.send_response(200)
            req.send_header("Content-Type", "application/json")
            req.send_header("Content-Length", str(len(body_bytes)))
            req.end_headers()
            req.wfile.write(body_bytes)
            req.wfile.flush()

        with (
            tempfile.TemporaryDirectory() as tmp_dir,
            FakeUpstreamServer() as up,
        ):
            up.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.k"}
            )
            up.add_route("POST", "/mcp", _delayed_json)
            cfg = _cfg(tmp_dir)
            scrubber = SecretScrubber()
            upstream = UpstreamColabClient(
                cfg.colab_adc,
                scrubber,
                mcp_url=f"{up.url}/mcp",
                token_url=f"{up.url}/token",
                sse_keepalive_s=0.05,
            )
            app = BrokerApp(cfg, upstream=upstream, scrubber=scrubber)
            srv = BoundedThreadingHTTPServer(
                ("127.0.0.1", 0), McpRequestHandler, app
            )
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                req_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_code",
                            "arguments": {
                                "session": "sessions/s1",
                                "code": "print('ok')",
                            },
                        },
                    }
                ).encode("utf-8")
                st, hdrs, raw = _http_req(port, "POST", "/mcp", req_body)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)
                upstream.close()
                app.audit.close()
        self.assertEqual(st, 200)
        self.assertIn("text/event-stream", hdrs.get("content-type", ""))
        self.assertIn(": keepalive\n\n", raw)
        self.assertIn(f"data: {json.dumps(resp_obj)}\n\n", raw)

    def test_post_mcp_overdeep_json_returns_400_parse_error(self) -> None:
        def _exceeds_loads(depth: int) -> bool:
            try:
                json.loads("[" * depth + "1" + "]" * depth)
            except RecursionError:
                return True
            return False

        lo = 0
        hi = 1
        while hi < 250000 and not _exceeds_loads(hi):
            lo = hi
            hi = min(250000, hi * 2)
        self.assertTrue(_exceeds_loads(hi))
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if _exceeds_loads(mid):
                hi = mid
            else:
                lo = mid
        over_depth = hi + 200
        over_body = ("[" * over_depth + "1" + "]" * over_depth).encode("utf-8")
        self.assertLess(len(over_body), MAX_POST_BODY_BYTES)

        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv, th, port = self._start_server(app)
        try:
            st, _, raw = _http_req(port, "POST", "/mcp", over_body)
            self.assertEqual(st, 400)
            body = json.loads(raw)
            self.assertEqual(body["error"]["code"], -32700)
            self.assertIn("invalid JSON", body["error"]["message"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.upstream.close()
            app.audit.close()

    def test_post_mcp_oversized_int_returns_400_parse_error(self) -> None:
        oversized_body = (
            '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"n":'
            + ("9" * 4301)
            + "}}"
        ).encode("utf-8")
        self.assertLess(len(oversized_body), MAX_POST_BODY_BYTES)

        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv, th, port = self._start_server(app)
        try:
            st, _, raw = _http_req(port, "POST", "/mcp", oversized_body)
            self.assertEqual(st, 400)
            body = json.loads(raw)
            self.assertEqual(body["error"]["code"], -32700)
            self.assertIn("invalid JSON", body["error"]["message"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.upstream.close()
            app.audit.close()

    def test_read_audit_log_overdeep_cursor_returns_policy_rejected(
        self,
    ) -> None:
        over_body = overdeep_json_bytes()
        over_cursor = base64.urlsafe_b64encode(over_body).decode("ascii")
        req_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "read_audit_log",
                    "arguments": {"cursor": over_cursor},
                },
            }
        ).encode("utf-8")
        self.assertLess(len(req_body), MAX_POST_BODY_BYTES)

        cfg = _cfg(self._tmp.name)
        app = BrokerApp(cfg)
        srv, th, port = self._start_server(app)
        try:
            st, _, raw = _http_req(port, "POST", "/mcp", req_body)
            self.assertEqual(st, 200)
            body = json.loads(raw)
            res = body["result"]
            self.assertTrue(res["isError"])
            sc = res["structuredContent"]
            self.assertEqual(sc["error_class"], "policy_rejected")
            self.assertIn("next_cursor", sc["message"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)
            app.upstream.close()
            app.audit.close()
