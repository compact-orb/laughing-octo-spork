"""Unit tests for colab_mcp.upstream_colab."""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
import unittest

from colab_mcp.config import BrokerError, ColabAdcConfig
from colab_mcp.scrub import SecretScrubber
from colab_mcp.upstream_colab import (
    OUTPUT_CAP_BYTES,
    UpstreamColabClient,
    truncate_execute_code_message,
    truncate_text,
)
from tests.helpers import FakeUpstreamServer


def _adc() -> ColabAdcConfig:
    return ColabAdcConfig(
        client_id="cid",
        client_secret="csec",
        refresh_token="rtok",
        quota_project_id="quota-p",
    )


class TestUpstreamColab(unittest.TestCase):
    def test_truncate_utf8_head_tail(self) -> None:
        text = ("é" * 50000) + ("Z" * 10000)
        out, did = truncate_text(text, OUTPUT_CAP_BYTES)
        self.assertTrue(did)
        self.assertLessEqual(len(out.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertIn("...[truncated ", out)
        self.assertTrue(out.endswith("Z" * 100))

    def test_truncate_execute_code_message_both_views(self) -> None:
        big = "a" * (OUTPUT_CAP_BYTES + 4096)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "structuredContent": {"stdout": big, "executionCount": 1},
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"stdout": big, "executionCount": 1}
                        ),
                    }
                ],
            },
        }
        out, did = truncate_execute_code_message(payload)
        self.assertTrue(did)
        sc_stdout = out["result"]["structuredContent"]["stdout"]
        txt_obj = json.loads(out["result"]["content"][0]["text"])
        self.assertLessEqual(len(sc_stdout.encode("utf-8")), OUTPUT_CAP_BYTES)
        self.assertLessEqual(
            len(txt_obj["stdout"].encode("utf-8")), OUTPUT_CAP_BYTES
        )

    def test_headers_direct_passthrough_and_token_skew(self) -> None:
        now = [1000.0]
        refresh_calls = [0]
        scrubber = SecretScrubber()

        with FakeUpstreamServer() as srv:
            def _token(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                refresh_calls[0] += 1
                body = json.dumps(
                    {
                        "access_token": f"ya29.tok-{refresh_calls[0]}",
                        "expires_in": 3600,
                    }
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _token)
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}},
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                clock=lambda: now[0],
            )
            client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                request_id="req-abc",
            )
            now[0] = 1000.0 + 100.0
            client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                request_id="req-def",
            )
            self.assertEqual(refresh_calls[0], 1)
            now[0] = 1000.0 + 3400.0  # inside 300s skew
            client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                request_id="req-ghi",
            )
            self.assertEqual(refresh_calls[0], 2)
            mcp_hdrs = [r[2] for r in srv.requests if r[1] == "/mcp"]
            self.assertEqual(mcp_hdrs[0]["x-goog-user-project"], "quota-p")
            self.assertEqual(mcp_hdrs[0]["x-request-id"], "req-abc")
            self.assertEqual(mcp_hdrs[2]["authorization"], "Bearer ya29.tok-2")

    def test_http_error_mapping(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )
            for code, expected in (
                (401, "token_expired"),
                (403, "policy_rejected"),
                (404, "runtime_not_found"),
                (429, "quota_exceeded"),
                (504, "upstream_timeout"),
                (500, "upstream_error"),
            ):
                srv.add_json_route("POST", "/mcp", code, {"err": code})
                client = UpstreamColabClient(
                    _adc(),
                    scrubber,
                    mcp_url=f"{srv.url}/mcp",
                    token_url=f"{srv.url}/token",
                )
                with self.assertRaises(BrokerError) as ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        request_id="req-e",
                    )
                self.assertEqual(ctx.exception.error_class, expected)

    def test_sse_relay_closes_on_client_disconnect(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Connection", "close")
                req.end_headers()
                ev = b'data: {"jsonrpc":"2.0","method":"progress"}\n\n'
                req.wfile.write(ev)
                req.wfile.flush()
                time.sleep(5.0)

            srv.add_route("POST", "/mcp", _sse)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=10.0,
            )
            c_local, c_remote = socket.socketpair()
            try:
                c_remote.close()
                events: list[bytes] = []
                t0 = time.monotonic()
                _, _, _, _, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-sse",
                    client_sock=c_local,
                    on_sse_event=events.append,
                    is_execute_code=True,
                )
                elapsed = time.monotonic() - t0
                self.assertTrue(dropped)
                self.assertLess(elapsed, 2.0)
            finally:
                c_local.close()

    def test_default_clock_is_monotonic(self) -> None:
        client = UpstreamColabClient(_adc(), SecretScrubber())
        self.assertIs(client._clock, time.monotonic)

    def test_401_invalidates_token_and_recovers_on_retry(self) -> None:
        refresh_calls = [0]
        mcp_calls = [0]
        scrubber = SecretScrubber()

        with FakeUpstreamServer() as srv:
            def _token(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                refresh_calls[0] += 1
                body = json.dumps(
                    {
                        "access_token": f"ya29.tok-{refresh_calls[0]}",
                        "expires_in": 3600,
                    }
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                mcp_calls[0] += 1
                auth = req.headers.get("Authorization", "")
                if auth == "Bearer ya29.tok-1":
                    status = 401
                    body = b'{"error":"invalid_token"}'
                else:
                    status = 200
                    body = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
                req.send_response(status)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _token)
            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            status, _, body, _, _ = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                request_id="req-401-ok",
            )
            self.assertEqual(status, 200)
            self.assertEqual(body, {"jsonrpc": "2.0", "id": 1, "result": {
                "ok": True
            }})
            self.assertEqual(refresh_calls[0], 2)
            self.assertEqual(mcp_calls[0], 2)
            mcp_auths = [
                r[2]["authorization"] for r in srv.requests if r[1] == "/mcp"
            ]
            self.assertEqual(
                mcp_auths, ["Bearer ya29.tok-1", "Bearer ya29.tok-2"]
            )

    def test_persistent_401_retries_once_and_does_not_cache(self) -> None:
        refresh_calls = [0]
        mcp_calls = [0]
        scrubber = SecretScrubber()

        with FakeUpstreamServer() as srv:
            def _token(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                refresh_calls[0] += 1
                body = json.dumps(
                    {
                        "access_token": f"ya29.bad-{refresh_calls[0]}",
                        "expires_in": 3600,
                    }
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                mcp_calls[0] += 1
                body = b'{"error":"still_unauthorized"}'
                req.send_response(401)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _token)
            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            with self.assertRaises(BrokerError) as ctx:
                client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    request_id="req-401-fail",
                )
            self.assertEqual(ctx.exception.error_class, "token_expired")
            self.assertEqual(ctx.exception.http_status, 401)
            self.assertEqual(refresh_calls[0], 2)
            self.assertEqual(mcp_calls[0], 2)
            self.assertEqual(client._access_token, "")
            self.assertEqual(client._expires_at, 0.0)

    def test_cas_invalidation_preserves_newer_token(self) -> None:
        client = UpstreamColabClient(_adc(), SecretScrubber())
        client._access_token = "ya29.tok-2"
        client._expires_at = 5000.0
        client._invalidate_access_token("ya29.tok-1")
        self.assertEqual(client._access_token, "ya29.tok-2")
        self.assertEqual(client._expires_at, 5000.0)
        client._invalidate_access_token("ya29.tok-2")
        self.assertEqual(client._access_token, "")
        self.assertEqual(client._expires_at, 0.0)

    def test_concurrent_refresh_coalescing_and_error_unblock(self) -> None:
        refresh_calls = [0]
        refresh_lock = threading.Lock()
        release_refresh = threading.Event()
        started_refresh = threading.Event()
        scrubber = SecretScrubber()

        with FakeUpstreamServer() as srv:
            def _token(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                with refresh_lock:
                    refresh_calls[0] += 1
                    idx = refresh_calls[0]
                started_refresh.set()
                release_refresh.wait(timeout=3.0)
                body = json.dumps(
                    {"access_token": f"ya29.coal-{idx}", "expires_in": 3600}
                ).encode("utf-8")
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _token)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            results: list[str] = []
            errors: list[Exception] = []

            def _worker() -> None:
                try:
                    results.append(client.get_access_token())
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            self.assertTrue(started_refresh.wait(timeout=2.0))
            # _token_lock must not be held during network refresh.
            acquired = client._token_lock.acquire(timeout=1.0)
            self.assertTrue(acquired)
            client._token_lock.release()
            release_refresh.set()
            for t in threads:
                t.join(timeout=3.0)
            self.assertEqual(errors, [])
            self.assertEqual(refresh_calls[0], 1)
            self.assertEqual(results, ["ya29.coal-1"] * 4)

            # Leader refresh failure must signal waiters instead of hanging.
            client._invalidate_access_token("ya29.coal-1")
            srv.add_json_route("POST", "/token", 500, {"error": "down"})
            fail_errors: list[BrokerError] = []

            def _fail_worker() -> None:
                try:
                    client.get_access_token()
                except BrokerError as exc:
                    fail_errors.append(exc)

            fail_threads = [
                threading.Thread(target=_fail_worker) for _ in range(2)
            ]
            for t in fail_threads:
                t.start()
            for t in fail_threads:
                t.join(timeout=3.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(len(fail_errors), 2)
            self.assertTrue(
                all(e.error_class == "auth_error" for e in fail_errors)
            )
