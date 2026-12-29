"""Unit tests for colab_mcp.upstream_colab, sse, and http_transport."""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import threading
import time
import unittest
import warnings
from unittest import mock

from colab_mcp.config import BrokerError, ColabAdcConfig
from colab_mcp.http_transport import ChunkedDecoder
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


def _chunk(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"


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

    def test_chunked_decoder_edge_cases(self) -> None:
        dec = ChunkedDecoder()
        out = dec.feed(b"5;ext=1\r\nhel")
        out += dec.feed(b"lo\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n")
        dec.finish()
        self.assertEqual(out, b"hello world")
        self.assertTrue(dec.finished)

        dec2 = ChunkedDecoder()
        dec2.feed(b"5\r\nhel")
        with self.assertRaises(http.client.IncompleteRead):
            dec2.finish()

        with self.assertRaises(http.client.HTTPException):
            ChunkedDecoder().feed(b"ZZZZ\r\n")

        with self.assertRaises(http.client.HTTPException):
            ChunkedDecoder().feed(b"1\r\naXX")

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
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Mcp-Session-Id", "sess-chunk-1")
                req.send_header("Connection", "close")
                req.end_headers()
                ev = b'data: {"jsonrpc":"2.0","method":"progress"}\r\n\r\n'
                req.wfile.write(_chunk(ev))
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=5.0)

            srv.add_route("POST", "/mcp", _sse)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=10.0,
            )
            c_local, c_remote = socket.socketpair()
            started_hdrs: list[dict[str, str]] = []
            events: list[bytes] = []

            def _on_event(ev: bytes) -> None:
                events.append(ev)
                c_remote.close()

            try:
                t0 = time.monotonic()
                _, _, _, _, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-sse",
                    client_sock=c_local,
                    on_sse_event=_on_event,
                    on_sse_start=started_hdrs.append,
                    is_execute_code=True,
                )
                elapsed = time.monotonic() - t0
                self.assertTrue(dropped)
                self.assertEqual(len(events), 1)
                self.assertEqual(
                    started_hdrs[0].get("mcp-session-id"), "sess-chunk-1"
                )
                self.assertLess(elapsed, 1.5)
            finally:
                c_remote.close()
                c_local.close()

    def test_sse_multiframe_split_crlf_truncation_and_trailing_flush(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        big = "X" * (OUTPUT_CAP_BYTES + 2048)
        ev1 = b'data: {"jsonrpc":"2.0","method":"progress"}\r\n\r\n'
        ev2 = (
            b"data: "
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "result": {"structuredContent": {"stdout": big}},
                }
            ).encode("utf-8")
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Connection", "close")
                req.end_headers()
                # Split CRLF across two chunks and omit final \n\n to hit flush.
                req.wfile.write(_chunk(ev1[:-3]))
                req.wfile.flush()
                req.wfile.write(_chunk(ev1[-3:] + ev2))
                req.wfile.write(b"0\r\n\r\n")
                req.wfile.flush()

            srv.add_route("POST", "/mcp", _sse)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=5.0,
            )
            events: list[bytes] = []
            st, _, last_msg, truncated, dropped = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call"},
                request_id="req-multi",
                on_sse_event=events.append,
                is_execute_code=True,
            )
            self.assertEqual(st, 200)
            self.assertFalse(dropped)
            self.assertTrue(truncated)
            self.assertEqual(len(events), 2)
            assert last_msg is not None
            stdout = last_msg["result"]["structuredContent"]["stdout"]
            self.assertLessEqual(len(stdout.encode("utf-8")), OUTPUT_CAP_BYTES)

            # Buffered SSE (on_sse_event=None) exercises _parse_sse_events.
            st2, _, body2, trunc2, _ = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call"},
                request_id="req-buf-sse",
                is_execute_code=True,
            )
            self.assertEqual(st2, 200)
            self.assertTrue(trunc2)
            assert body2 is not None
            self.assertEqual(body2["id"], 7)

    def test_sse_deadline_timeout_and_shutdown_event(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )

            def _idle_sse(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=5.0)

            srv.add_route("POST", "/mcp", _idle_sse)
            client_to = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=0.15,
            )
            with self.assertRaises(BrokerError) as t_ctx:
                client_to.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-to",
                    on_sse_event=lambda _: None,
                    is_execute_code=True,
                )
            self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
            self.assertIn("0.15s", t_ctx.exception.message)

            client_sd = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=10.0,
            )
            sd_evt = threading.Event()
            timer = threading.Timer(0.05, sd_evt.set)
            timer.start()
            try:
                t0 = time.monotonic()
                with self.assertRaises(BrokerError) as s_ctx:
                    client_sd.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                        request_id="req-sd",
                        on_sse_event=lambda _: None,
                        is_execute_code=True,
                        shutdown_event=sd_evt,
                    )
                self.assertEqual(s_ctx.exception.error_class, "server_shutdown")
                self.assertLess(time.monotonic() - t0, 1.5)
            finally:
                timer.cancel()

    def test_get_runtime_connection_info_and_scrubbing(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.x"}
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "structuredContent": {
                            "connectionInfo": {
                                "url": "https://rt.example",
                                "token": "proxy-tok-struct",
                            }
                        }
                    },
                },
            )
            url, tok = client.get_runtime_connection_info("rt-1", "req-1")
            self.assertEqual(
                (url, tok), ("https://rt.example", "proxy-tok-struct")
            )
            self.assertNotIn(
                "proxy-tok-struct", scrubber.scrub_text("proxy-tok-struct")
            )

            # Text content JSON fallback
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "connectionInfo": {
                                            "url": "https://rt2.example",
                                            "token": "proxy-tok-text",
                                        }
                                    }
                                ),
                            }
                        ]
                    },
                },
            )
            url2, tok2 = client.get_runtime_connection_info("rt-2", "req-2")
            self.assertEqual(
                (url2, tok2), ("https://rt2.example", "proxy-tok-text")
            )

            # isError and missing/incomplete connectionInfo include runtime_id
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"isError": True}},
            )
            with self.assertRaises(BrokerError) as e1:
                client.get_runtime_connection_info("rt-bad", "req-3")
            self.assertEqual(e1.exception.error_class, "runtime_not_found")
            self.assertIn("rt-bad", e1.exception.message)

            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"structuredContent": {}},
                },
            )
            with self.assertRaises(BrokerError) as e2:
                client.get_runtime_connection_info("rt-miss", "req-4")
            self.assertIn("rt-miss", e2.exception.message)

    def test_parser_failures_and_scrubbed_timeout(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            for bad_tok in (
                b"\xff\xfe",
                b"[]",
                b'{"access_token": "ya29.x", "expires_in": true}',
                b'{"access_token": "ya29.x", "expires_in": "bad"}',
            ):
                def _raw(
                    req: http.server.BaseHTTPRequestHandler,
                    _b: bytes,
                    payload: bytes = bad_tok,
                ) -> None:
                    req.send_response(200)
                    req.send_header("Content-Length", str(len(payload)))
                    req.end_headers()
                    req.wfile.write(payload)

                srv.add_route("POST", "/token", _raw)
                c = UpstreamColabClient(
                    _adc(),
                    scrubber,
                    mcp_url=f"{srv.url}/mcp",
                    token_url=f"{srv.url}/token",
                )
                with self.assertRaises(BrokerError) as ctx:
                    c.get_access_token()
                self.assertEqual(ctx.exception.error_class, "auth_error")

            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.good"}
            )

            def _html(
                req: http.server.BaseHTTPRequestHandler, _b: bytes
            ) -> None:
                body = b"<html>proxy error</html>"
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/mcp", _html)
            c2 = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            with self.assertRaises(BrokerError) as j_ctx:
                c2.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    request_id="req-html",
                )
            self.assertEqual(j_ctx.exception.error_class, "upstream_error")

            scrubber.register_secret("colab-secret-tok")
            fake_conn = mock.MagicMock()
            fake_conn.getresponse.side_effect = socket.timeout(
                "timed out colab-secret-tok"
            )
            with mock.patch(
                "colab_mcp.upstream_colab.open_connection",
                return_value=(fake_conn, "/mcp"),
            ):
                with self.assertRaises(BrokerError) as to_ctx:
                    c2.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                        request_id="req-to-scrub",
                    )
            self.assertEqual(to_ctx.exception.error_class, "upstream_timeout")
            self.assertNotIn("colab-secret-tok", to_ctx.exception.message)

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
            self.assertEqual(
                body, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
            )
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

            # Leader refresh failure must share error across waiters (1 call),
            # emit zero ResourceWarnings, and allow subsequent recovery.
            client._invalidate_access_token("ya29.coal-1")
            fail_calls = [0]
            fail_started = threading.Event()
            fail_release = threading.Event()

            def _fail_token(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                with refresh_lock:
                    fail_calls[0] += 1
                fail_started.set()
                fail_release.wait(timeout=3.0)
                body = b'{"error":"down"}'
                req.send_response(500)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _fail_token)
            fail_errors: list[BrokerError] = []

            def _fail_worker() -> None:
                try:
                    client.get_access_token()
                except BrokerError as exc:
                    fail_errors.append(exc)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                fail_threads = [
                    threading.Thread(target=_fail_worker) for _ in range(3)
                ]
                for t in fail_threads:
                    t.start()
                self.assertTrue(fail_started.wait(timeout=2.0))
                # Give sibling threads time to join the in-flight refresh.
                time.sleep(0.05)
                fail_release.set()
                for t in fail_threads:
                    t.join(timeout=3.0)
                    self.assertFalse(t.is_alive())
            res_warnings = [
                w for w in caught if issubclass(w.category, ResourceWarning)
            ]
            self.assertEqual(res_warnings, [])
            self.assertEqual(fail_calls[0], 1)
            self.assertEqual(len(fail_errors), 3)
            self.assertTrue(
                all(e.error_class == "auth_error" for e in fail_errors)
            )
            self.assertEqual(len({id(e) for e in fail_errors}), 3)

            # Subsequent call starts a fresh refresh and recovers.
            srv.add_json_route(
                "POST",
                "/token",
                200,
                {"access_token": "ya29.recovered", "expires_in": 3600},
            )
            self.assertEqual(client.get_access_token(), "ya29.recovered")

    def test_401_retry_drains_body_before_close(self) -> None:
        scrubber = SecretScrubber()
        client = UpstreamColabClient(
            _adc(),
            scrubber,
            mcp_url="http://127.0.0.1:9/mcp",
            token_url="http://127.0.0.1:9/token",
        )
        events: list[str] = []

        resp_401 = mock.MagicMock()
        resp_401.status = 401
        resp_401.getheaders.return_value = [
            ("Content-Type", "application/json")
        ]

        def _drain(amt: int = -1) -> bytes:
            events.append(f"read:{amt}")
            return b'{"error":"expired"}'

        def _close_401() -> None:
            events.append("close")

        resp_401.read.side_effect = _drain
        resp_401.close.side_effect = _close_401

        resp_200 = mock.MagicMock()
        resp_200.status = 200
        resp_200.getheaders.return_value = [
            ("Content-Type", "application/json")
        ]
        resp_200.read.return_value = (
            b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
        )

        conn1 = mock.MagicMock()
        conn1.getresponse.return_value = resp_401
        conn2 = mock.MagicMock()
        conn2.getresponse.return_value = resp_200

        with (
            mock.patch.object(
                client,
                "get_access_token",
                side_effect=["ya29.old", "ya29.new"],
            ),
            mock.patch(
                "colab_mcp.upstream_colab.open_connection",
                side_effect=[(conn1, "/mcp"), (conn2, "/mcp")],
            ),
        ):
            status, _, body, _, _ = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                request_id="req-drain-401",
            )
        self.assertEqual(status, 200)
        self.assertEqual(
            body, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
        )
        self.assertEqual(events, ["read:2048", "close"])
