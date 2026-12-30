"""Unit tests for colab_mcp.upstream_colab, sse, and http_transport."""

from __future__ import annotations

import gc
import http.client
import http.server
import json
import selectors
import socket
import ssl
import sys
import threading
import time
import tracemalloc
import unittest
import warnings
from typing import Any
from unittest import mock

from colab_mcp.config import BrokerError, ColabAdcConfig
from colab_mcp.http_transport import ChunkedDecoder
from colab_mcp.scrub import SecretScrubber
from colab_mcp.sse import (
    SseFrameBuffer,
    extract_sse_data,
    parse_sse_events,
    process_sse_frame,
)
from colab_mcp.upstream_colab import (
    MAX_TOKEN_RESPONSE_BYTES,
    OUTPUT_CAP_BYTES,
    UpstreamColabClient,
    _client_disconnected,
    _SseBodyReader,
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
                srv.add_raw_route("POST", "/token", 200, bad_tok)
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
            srv.add_raw_route(
                "POST",
                "/mcp",
                200,
                b"<html>proxy error</html>",
                "application/json",
            )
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
        resp_200.will_close = True
        resp_200.getheaders.return_value = [
            ("Content-Type", "application/json")
        ]
        body_200 = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
        resp_200.length = len(body_200)
        resp_200.read.return_value = body_200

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
        client.close()

    def test_connection_pool_reuses_socket_and_respects_close_and_sse(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        client_ports: list[int] = []
        mode = ["keepalive"]

        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.pool"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                if mode[0] == "sse":
                    req.send_response(200)
                    req.send_header("Content-Type", "text/event-stream")
                    req.send_header("Transfer-Encoding", "chunked")
                    req.send_header("Connection", "close")
                    req.end_headers()
                    ev = b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'
                    req.wfile.write(_chunk(ev) + b"0\r\n\r\n")
                    req.wfile.flush()
                    return
                body = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                if mode[0] == "close":
                    req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                for i in range(5):
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/list"},
                        request_id=f"req-ka-{i}",
                    )
                self.assertEqual(len(set(client_ports)), 1)

                mode[0] = "close"
                client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/list"},
                    request_id="req-close",
                )
                self.assertEqual(len(client._pool), 0)

                mode[0] = "keepalive"
                client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
                    request_id="req-new",
                )
                self.assertEqual(len(set(client_ports)), 2)

                mode[0] = "sse"
                events: list[bytes] = []
                client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call"},
                    request_id="req-sse-close",
                    on_sse_event=events.append,
                )
                self.assertEqual(len(events), 1)
                self.assertEqual(len(client._pool), 0)
            finally:
                client.close()
                self.assertEqual(len(client._pool), 0)

    def test_connection_pool_cap_ttl_and_stale_socket_retry(self) -> None:
        now = [100.0]
        scrubber = SecretScrubber()
        client = UpstreamColabClient(
            _adc(),
            scrubber,
            mcp_url="http://127.0.0.1:9/mcp",
            token_url="http://127.0.0.1:9/token",
            clock=lambda: now[0],
        )
        client._access_token = "ya29.cached"
        client._expires_at = 5000.0

        # Pool cap (4) evicts oldest and closes it.
        conns = [mock.MagicMock() for _ in range(5)]
        for c in conns:
            client._release_conn(c, reusable=True)
        self.assertEqual(len(client._pool), 4)
        conns[0].close.assert_called_once()
        conns[4].close.assert_not_called()

        # TTL eviction closes expired sockets on acquire.
        now[0] = 200.0
        fresh_conn = mock.MagicMock()
        with mock.patch(
            "colab_mcp.upstream_colab.open_connection",
            return_value=(fresh_conn, "/mcp"),
        ):
            acquired, _, reused = client._acquire_conn()
        self.assertFalse(reused)
        self.assertIs(acquired, fresh_conn)
        for c in conns[1:]:
            c.close.assert_called_once()
        client._release_conn(fresh_conn, reusable=False)

        # Pre-write BrokenPipeError on pooled socket retries once even for
        # non-idempotent create_runtime.
        stale_pre = mock.MagicMock()
        stale_pre.request.side_effect = BrokenPipeError("broken")
        ok_resp = mock.MagicMock()
        ok_resp.status = 200
        ok_resp.will_close = True
        ok_resp.length = 2
        ok_resp.getheaders.return_value = [("Content-Type", "application/json")]
        ok_resp.read.return_value = b"{}"
        ok_conn = mock.MagicMock()
        ok_conn.getresponse.return_value = ok_resp
        client._release_conn(stale_pre, reusable=True)
        with mock.patch(
            "colab_mcp.upstream_colab.open_connection",
            return_value=(ok_conn, "/mcp"),
        ):
            st, _, _, _, _ = client.forward_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "create_runtime", "arguments": {}},
                },
                request_id="req-pre",
            )
        self.assertEqual(st, 200)
        stale_pre.close.assert_called_once()

        # Post-write RemoteDisconnected retries for idempotent tools/list...
        stale_ro = mock.MagicMock()
        stale_ro.getresponse.side_effect = http.client.RemoteDisconnected(
            "closed"
        )
        client._release_conn(stale_ro, reusable=True)
        with mock.patch(
            "colab_mcp.upstream_colab.open_connection",
            return_value=(ok_conn, "/mcp"),
        ):
            st2, _, _, _, _ = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                request_id="req-ro",
            )
        self.assertEqual(st2, 200)

        # ...but does NOT retry post-write for mutating create_runtime.
        stale_mut = mock.MagicMock()
        stale_mut.getresponse.side_effect = http.client.RemoteDisconnected(
            "closed"
        )
        client._release_conn(stale_mut, reusable=True)
        with mock.patch(
            "colab_mcp.upstream_colab.open_connection",
            return_value=(ok_conn, "/mcp"),
        ) as open_mock:
            with self.assertRaises(BrokerError) as ctx:
                client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "create_runtime", "arguments": {}},
                    },
                    request_id="req-mut",
                )
        self.assertEqual(ctx.exception.error_class, "upstream_error")
        open_mock.assert_not_called()
        client.close()

    def test_sse_frame_buffer_crlf_standalone_cr_split_and_flush(self) -> None:
        buf = SseFrameBuffer()
        frames: list[bytes] = []
        # Split \r\n\r\n, standalone \r\r, and multiple frames in one chunk.
        for chunk in (
            b"data: one\r",
            b"\n\r",
            b"\ndata: two\r",
            b"\rdata: three\n\ndata: four\r",
        ):
            frames.extend(buf.feed(chunk))
        tail = buf.flush()
        self.assertEqual(
            frames, [b"data: one", b"data: two", b"data: three"]
        )
        # Pending trailing \r normalized to \n in flush().
        self.assertEqual(tail, b"data: four\n")
        # Buffer is reusable after flush().
        self.assertEqual(buf.feed(b"data: five\n\n"), [b"data: five"])
        self.assertIsNone(buf.flush())

    def test_sse_frame_buffer_linear_scaling_and_max_frame_cap(self) -> None:
        # 2 MiB frame fed in 4096-byte chunks should complete well under 1s.
        payload = b"data: " + (b"A" * (2 * 1024 * 1024 - 8)) + b"\n\n"
        buf = SseFrameBuffer()
        t0 = time.monotonic()
        out: list[bytes] = []
        for i in range(0, len(payload), 4096):
            out.extend(buf.feed(payload[i:i + 4096]))
        elapsed = time.monotonic() - t0
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0], payload[:-2])
        self.assertLess(elapsed, 1.0)

        # Single oversized frame raises ValueError.
        small_buf = SseFrameBuffer(max_frame_bytes=32)
        with self.assertRaises(ValueError):
            small_buf.feed(b"x" * 33)

        # Many small valid frames in one chunk exceeding max_frame_bytes pass.
        many_buf = SseFrameBuffer(max_frame_bytes=32)
        many_chunk = b"data: 12345\n\n" * 10
        self.assertGreater(len(many_chunk), 32)
        self.assertEqual(len(many_buf.feed(many_chunk)), 10)

    def test_bounded_upstream_response_and_sse_frame_cap(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.cap"}
            )
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"blob": "Z" * 512}},
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with mock.patch(
                    "colab_mcp.upstream_colab.MAX_RESPONSE_BYTES", 128
                ):
                    with self.assertRaises(BrokerError) as ctx:
                        client.forward_jsonrpc(
                            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                            request_id="req-big",
                        )
                self.assertEqual(ctx.exception.error_class, "upstream_error")

                def _big_sse(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    req.send_response(200)
                    req.send_header("Content-Type", "text/event-stream")
                    req.send_header("Transfer-Encoding", "chunked")
                    req.send_header("Connection", "close")
                    req.end_headers()
                    frame = b"data: " + (b"X" * 300) + b"\n\n"
                    req.wfile.write(_chunk(frame) + b"0\r\n\r\n")
                    req.wfile.flush()

                srv.add_route("POST", "/mcp", _big_sse)
                with mock.patch(
                    "colab_mcp.sse.MAX_SSE_FRAME_BYTES", 128
                ):
                    # Patch SseFrameBuffer default by wrapping constructor.
                    orig_cls = SseFrameBuffer
                    with mock.patch(
                        "colab_mcp.upstream_colab.SseFrameBuffer",
                        side_effect=lambda: orig_cls(max_frame_bytes=128),
                    ):
                        with self.assertRaises(BrokerError) as s_ctx:
                            client.forward_jsonrpc(
                                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                                request_id="req-big-sse",
                                on_sse_event=lambda _: None,
                            )
                self.assertEqual(s_ctx.exception.error_class, "upstream_error")
            finally:
                client.close()

    def test_scrubs_http_2xx_json_and_sse_responses(self) -> None:
        scrubber = SecretScrubber()
        gcp_tok = "ya29.INERT_TEST_MARKER_0123456789abcdef"
        gh_tok = "ghs_INERT_TEST_MARKER_0123456789abcdef"
        rt_tok = "inert-runtime-proxy-token-0123456789abcdef"
        scrubber.register_secret(gcp_tok)
        scrubber.register_secret(gh_tok)
        scrubber.register_secret(rt_tok)

        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.adc-tok"}
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                # 1. JSON 2xx response is scrubbed.
                srv.add_json_route(
                    "POST",
                    "/mcp",
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "structuredContent": {
                                "stdout": f"{gcp_tok} {gh_tok} {rt_tok}"
                            }
                        },
                    },
                )
                _, _, body, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-scrub-json",
                    is_execute_code=True,
                )
                dumped = json.dumps(body)
                for secret in (gcp_tok, gh_tok, rt_tok):
                    self.assertNotIn(secret, dumped)
                self.assertIn("[REDACTED]", dumped)

                # 2. Streamed SSE frames (JSON, non-JSON data, comments).
                def _sse_leaks(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    req.send_response(200)
                    req.send_header("Content-Type", "text/event-stream")
                    req.send_header("Transfer-Encoding", "chunked")
                    req.send_header("Connection", "close")
                    req.end_headers()
                    f1 = f": comment {rt_tok}\n\n".encode("utf-8")
                    f2 = f"data: raw {gh_tok}\n\n".encode("utf-8")
                    f3 = (
                        b"event: message\ndata: "
                        + json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "result": {
                                    "structuredContent": {"stdout": gcp_tok}
                                },
                            }
                        ).encode("utf-8")
                        + b"\n\n"
                    )
                    req.wfile.write(_chunk(f1 + f2 + f3) + b"0\r\n\r\n")
                    req.wfile.flush()

                srv.add_route("POST", "/mcp", _sse_leaks)
                frames: list[bytes] = []
                _, _, last_msg, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                    request_id="req-scrub-sse",
                    on_sse_event=frames.append,
                    is_execute_code=True,
                )
                joined = b"".join(frames).decode("utf-8")
                for secret in (gcp_tok, gh_tok, rt_tok):
                    self.assertNotIn(secret, joined)
                self.assertIn("event: message", joined)
                self.assertIn("[REDACTED]", joined)
                assert last_msg is not None
                self.assertEqual(
                    last_msg["result"]["structuredContent"]["stdout"],
                    "[REDACTED]",
                )

                # 3. Repeated get_runtime_connection_info still returns real
                # token after registration.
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
                                    "token": rt_tok,
                                }
                            }
                        },
                    },
                )
                _, tok1 = client.get_runtime_connection_info("rt-1", "r1")
                _, tok2 = client.get_runtime_connection_info("rt-1", "r2")
                self.assertEqual(tok1, rt_tok)
                self.assertEqual(tok2, rt_tok)
            finally:
                client.close()

        # Direct process_sse_frame check for scrubbing before truncation.
        big_secret_msg = {
            "jsonrpc": "2.0",
            "id": 9,
            "result": {
                "structuredContent": {
                    "stdout": ("a" * 33000) + rt_tok + ("b" * 35000)
                }
            },
        }
        raw_frame = (
            b"data: " + json.dumps(big_secret_msg).encode("utf-8")
        )
        out_frame, _, did_trunc = process_sse_frame(
            raw_frame, True, scrubber=scrubber
        )
        self.assertTrue(did_trunc)
        self.assertNotIn(rt_tok.encode("utf-8"), out_frame)

    def test_sse_relay_unregisters_readable_non_eof_client_sock(self) -> None:
        client = UpstreamColabClient(_adc(), SecretScrubber(), timeout_s=5.0)
        c_local, c_remote = socket.socketpair()
        u_local, u_remote = socket.socketpair()
        sel = selectors.DefaultSelector()
        try:
            c_remote.sendall(b"X")
            sel.register(u_local, selectors.EVENT_READ, "up")
            sel.register(c_local, selectors.EVENT_READ, "client")
            deadline = time.monotonic() + 5.0
            up_ready, dropped = client._wait_sse_ready(
                sel, c_local, deadline, None
            )
            self.assertFalse(up_ready)
            self.assertFalse(dropped)
            # client_sock must now be unregistered to prevent busy-spin.
            with self.assertRaises(KeyError):
                sel.get_key(c_local)
        finally:
            sel.close()
            c_local.close()
            c_remote.close()
            u_local.close()
            u_remote.close()

    def test_sse_relay_handles_ssl_want_write_error(self) -> None:
        # _client_disconnected returns False on SSLWantWriteError.
        fake_csock = mock.MagicMock()
        fake_csock.gettimeout.return_value = 5.0
        fake_csock.recv.side_effect = ssl.SSLWantWriteError("want write")
        self.assertFalse(_client_disconnected(fake_csock))

        # _relay_sse switches up_sock to EVENT_WRITE and back to EVENT_READ.
        u_local, u_remote = socket.socketpair()
        try:
            frame_bytes = (
                b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}\n\n'
            )
            chunks_to_return: list[bytes | Exception] = [
                ssl.SSLWantWriteError("rekey"),
                frame_bytes,
                b"",
            ]

            class _FakeTlsSock:
                def fileno(self) -> int:
                    return u_local.fileno()

                def setblocking(self, flag: bool) -> None:
                    u_local.setblocking(flag)

                def pending(self) -> int:
                    return 0

                def recv(self, _n: int) -> bytes:
                    nxt = chunks_to_return.pop(0)
                    if isinstance(nxt, Exception):
                        raise nxt
                    return nxt

            # Make u_local readable so select wakes immediately.
            u_remote.sendall(b"1")
            fake_sock = _FakeTlsSock()
            fake_conn = mock.MagicMock()
            fake_conn.sock = fake_sock
            fake_resp = mock.MagicMock()
            fake_resp.status = 200
            fake_resp.chunked = False
            fake_resp.length = len(frame_bytes)
            fake_resp.fp = None

            modify_events: list[int] = []

            class _RecordingSelector(selectors.SelectSelector):
                def modify(
                    self, fileobj: Any, events: int, data: Any = None
                ) -> selectors.SelectorKey:
                    modify_events.append(events)
                    return super().modify(fileobj, events, data)

            client = UpstreamColabClient(
                _adc(), SecretScrubber(), timeout_s=5.0
            )
            emitted: list[bytes] = []
            with mock.patch(
                "colab_mcp.upstream_colab.selectors.DefaultSelector",
                _RecordingSelector,
            ):
                st, _, last_msg, _, dropped, _ = client._relay_sse(
                    fake_conn,
                    fake_resp,
                    {"content-type": "text/event-stream"},
                    None,
                    emitted.append,
                    False,
                )
            self.assertEqual(st, 200)
            self.assertFalse(dropped)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(
                last_msg, {"jsonrpc": "2.0", "id": 1, "result": {"ok": 1}}
            )
            self.assertEqual(
                modify_events, [selectors.EVENT_WRITE, selectors.EVENT_READ]
            )
        finally:
            u_local.close()
            u_remote.close()

    def test_truncate_execute_code_oversized_json_items(self) -> None:
        big = "z" * (OUTPUT_CAP_BYTES + 4096)
        cases = (
            json.dumps([big]),
            json.dumps(big),
            json.dumps({"output": big}),
            json.dumps({"stdout": big, "output": big}),
        )
        for text_val in cases:
            payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [{"type": "text", "text": text_val}]},
            }
            out, did = truncate_execute_code_message(payload)
            self.assertTrue(did)
            out_txt = out["result"]["content"][0]["text"]
            self.assertLessEqual(
                len(out_txt.encode("utf-8")), OUTPUT_CAP_BYTES
            )
            self.assertIn("...[truncated ", out_txt)

        # Small valid JSON values remain untouched with did=False.
        for small_val in (
            json.dumps([1, 2, 3]),
            json.dumps("hello"),
            json.dumps({"output": "ok"}),
        ):
            payload = {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"content": [{"type": "text", "text": small_val}]},
            }
            out, did = truncate_execute_code_message(payload)
            self.assertFalse(did)
            self.assertEqual(out["result"]["content"][0]["text"], small_val)

    def test_upstream_401_empty_body_includes_adc_hint(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.good"}
            )
            srv.add_raw_route("POST", "/mcp", 401, b"")
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        request_id="req-401-empty",
                    )
                self.assertEqual(ctx.exception.error_class, "token_expired")
                self.assertIn("colab_adc.json", ctx.exception.message)
                self.assertEqual(
                    ctx.exception.message,
                    "HTTP 401 (check colab_adc.json)",
                )
            finally:
                client.close()

    def test_concurrent_token_500_emits_no_resource_warning(self) -> None:
        scrubber = SecretScrubber()
        unraisable: list[Any] = []
        orig_hook = sys.unraisablehook

        def _capture_unraisable(args: Any) -> None:
            unraisable.append(args)

        with FakeUpstreamServer() as srv:
            srv.add_raw_route(
                "POST", "/token", 500, b'{"error": "server_error"}'
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            sys.unraisablehook = _capture_unraisable
            try:
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", ResourceWarning)
                    errors: list[str] = []

                    def _worker() -> None:
                        try:
                            client.get_access_token()
                        except BrokerError as exc:
                            errors.append(exc.error_class)

                    threads = [
                        threading.Thread(target=_worker) for _ in range(8)
                    ]
                    for th in threads:
                        th.start()
                    for th in threads:
                        th.join(timeout=5.0)
                    client.close()
                    gc.collect()

                self.assertEqual(len(errors), 8)
                self.assertTrue(all(e == "auth_error" for e in errors))
                res_warns = [
                    w for w in caught
                    if issubclass(w.category, ResourceWarning)
                ]
                self.assertEqual(res_warns, [])
                self.assertEqual(unraisable, [])
            finally:
                sys.unraisablehook = orig_hook

    def test_sse_buffered_and_streaming_keep_alive_reuse(self) -> None:
        scrubber = SecretScrubber()
        client_ports: list[int] = []
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.sse-ka"}
            )

            def _sse_ka(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.end_headers()
                req.wfile.write(_chunk(ev) + b"0\r\n\r\n")
                req.wfile.flush()

            srv.add_route("POST", "/mcp", _sse_ka)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                # Buffered SSE keep-alive reuse.
                for i in range(3):
                    st, _, body, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/list"},
                        request_id=f"req-buf-{i}",
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(dropped)
                    self.assertEqual(body, {"jsonrpc": "2.0", "id": 1,
                                            "result": {"ok": True}})
                self.assertEqual(len(client._pool), 1)

                # Streaming SSE keep-alive reuse on the same socket.
                for i in range(3):
                    events: list[bytes] = []
                    st, _, body, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": i, "method": "tools/call"},
                        request_id=f"req-stream-{i}",
                        on_sse_event=events.append,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(dropped)
                    self.assertEqual(len(events), 1)
                self.assertEqual(len(client._pool), 1)
                self.assertEqual(len(client_ports), 6)
                self.assertEqual(len(set(client_ports)), 1)
            finally:
                client.close()

    def test_sse_pool_not_reused_on_disconnect_truncation_timeout_shutdown(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        mode = ["trunc_chunked"]
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.sse-neg"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                req.send_header("Transfer-Encoding", "chunked")
                req.end_headers()
                if mode[0] == "trunc_chunked":
                    req.wfile.write(_chunk(ev))
                    req.wfile.flush()
                    req.close_connection = True
                    return
                req.wfile.write(_chunk(ev))
                req.wfile.flush()
                srv.shutdown_event.wait(timeout=1.5)
                req.close_connection = True

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
                timeout_s=0.2,
            )
            try:
                # Truncated chunked EOF -> upstream_error, pool empty.
                with self.assertRaises(BrokerError) as err_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                        request_id="req-trunc-c",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(err_ctx.exception.error_class,
                                 "upstream_error")
                self.assertEqual(len(client._pool), 0)

                # Client disconnect -> dropped=True, pool empty.
                mode[0] = "slow"
                c_local, c_remote = socket.socketpair()
                try:
                    c_remote.close()
                    _, _, _, _, dropped = client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                        request_id="req-disc",
                        client_sock=c_local,
                        on_sse_event=lambda _b: None,
                    )
                    self.assertTrue(dropped)
                    self.assertEqual(len(client._pool), 0)
                finally:
                    c_local.close()

                # Shutdown event -> server_shutdown, pool empty.
                sd = threading.Event()
                sd.set()
                with self.assertRaises(BrokerError) as sd_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 3, "method": "tools/call"},
                        request_id="req-sd",
                        on_sse_event=lambda _b: None,
                        shutdown_event=sd,
                    )
                self.assertEqual(sd_ctx.exception.error_class,
                                 "server_shutdown")
                self.assertEqual(len(client._pool), 0)

                # Timeout -> upstream_timeout, pool empty.
                with self.assertRaises(BrokerError) as to_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 4, "method": "tools/call"},
                        request_id="req-to",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(to_ctx.exception.error_class,
                                 "upstream_timeout")
                self.assertEqual(len(client._pool), 0)
            finally:
                client.close()

    def test_sse_content_length_truncated_complete_and_close_delimited(
        self,
    ) -> None:
        # Unit check on _SseBodyReader.finish().
        resp_trunc = mock.MagicMock(chunked=False, length=100)
        reader_trunc = _SseBodyReader(resp_trunc)
        reader_trunc.feed(b"hello")
        with self.assertRaises(http.client.IncompleteRead) as ir_ctx:
            reader_trunc.finish()
        self.assertEqual(ir_ctx.exception.expected, 95)

        resp_none = mock.MagicMock(chunked=False, length=None)
        reader_none = _SseBodyReader(resp_none)
        reader_none.feed(b"hello")
        reader_none.finish()  # Close-delimited stream finishes cleanly.

        # Loopback check: truncated Content-Length raises upstream_error,
        # complete Content-Length reuses socket, close-delimited finishes OK.
        scrubber = SecretScrubber()
        ev = b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        mode = ["truncated"]
        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.cl"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "text/event-stream")
                if mode[0] == "truncated":
                    req.send_header("Content-Length", "500")
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                    req.close_connection = True
                elif mode[0] == "complete":
                    req.send_header("Content-Length", str(len(ev)))
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                else:
                    req.send_header("Connection", "close")
                    req.end_headers()
                    req.wfile.write(ev)
                    req.wfile.flush()
                    req.close_connection = True

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as err_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                        request_id="req-cl-trunc",
                        on_sse_event=lambda _b: None,
                    )
                self.assertEqual(err_ctx.exception.error_class,
                                 "upstream_error")
                self.assertEqual(len(client._pool), 0)

                mode[0] = "complete"
                events: list[bytes] = []
                st, _, _, _, dropped = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call"},
                    request_id="req-cl-ok",
                    on_sse_event=events.append,
                )
                self.assertEqual(st, 200)
                self.assertFalse(dropped)
                self.assertEqual(len(events), 1)
                self.assertEqual(len(client._pool), 1)

                mode[0] = "close_delim"
                events2: list[bytes] = []
                st2, _, _, _, dropped2 = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call"},
                    request_id="req-cl-none",
                    on_sse_event=events2.append,
                )
                self.assertEqual(st2, 200)
                self.assertFalse(dropped2)
                self.assertEqual(len(events2), 1)
                self.assertEqual(len(client._pool), 0)
            finally:
                client.close()

    def test_oauth2_abort_post_close_bounded_read_and_expires_in(
        self,
    ) -> None:
        scrubber = SecretScrubber()

        # 1) abort_active() interrupts a hanging OAuth2 token refresh.
        entered = threading.Event()
        with FakeUpstreamServer() as srv:
            def _hang_tok(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                entered.set()
                srv.shutdown_event.wait(timeout=5.0)

            srv.add_route("POST", "/token", _hang_tok)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            err_box: list[BrokerError] = []

            def _fetch() -> None:
                try:
                    client.get_access_token()
                except BrokerError as exc:
                    err_box.append(exc)

            th = threading.Thread(target=_fetch)
            th.start()
            self.assertTrue(entered.wait(timeout=3.0))
            client.abort_active()
            th.join(timeout=3.0)
            self.assertFalse(th.is_alive())
            self.assertEqual(len(err_box), 1)
            self.assertEqual(err_box[0].error_class, "auth_error")

            # 2) Post-close _acquire_conn() and get_access_token() open zero
            # sockets and raise BrokerError("server_shutdown", ...).
            client.close()
            with mock.patch(
                "colab_mcp.upstream_colab.open_connection"
            ) as open_spy:
                with self.assertRaises(BrokerError) as acq_ctx:
                    client._acquire_conn()
                self.assertEqual(acq_ctx.exception.error_class,
                                 "server_shutdown")
                with self.assertRaises(BrokerError) as tok_ctx:
                    client.get_access_token()
                self.assertEqual(tok_ctx.exception.error_class,
                                 "server_shutdown")
                open_spy.assert_not_called()

        # 3) Oversized ADC token response (> MAX_TOKEN_RESPONSE_BYTES) and
        # invalid expires_in (0, -60, 86401) raise auth_error.
        with FakeUpstreamServer() as srv:
            big = b'{"access_token":"' + (b"a" * MAX_TOKEN_RESPONSE_BYTES)
            big += b'"}'
            srv.add_raw_route("POST", "/token", 200, big)
            client2 = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as big_ctx:
                    client2.get_access_token()
                self.assertEqual(big_ctx.exception.error_class, "auth_error")
                self.assertIn(
                    str(MAX_TOKEN_RESPONSE_BYTES), big_ctx.exception.message
                )

                for bad_exp in (0, -60, 86401):
                    srv.add_json_route(
                        "POST",
                        "/token",
                        200,
                        {"access_token": "ya29.badexp", "expires_in": bad_exp},
                    )
                    with self.assertRaises(BrokerError) as exp_ctx:
                        client2.get_access_token()
                    self.assertEqual(
                        exp_ctx.exception.error_class, "auth_error"
                    )
                    self.assertIn("expires_in", exp_ctx.exception.message)
            finally:
                client2.close()

    def test_sse_byte_span_parsing_edge_cases(self) -> None:
        # extract_sse_data strips ASCII and Unicode whitespace after "data:".
        other, data = extract_sse_data(
            "event: message\ndata: \t\u00a0{\"ok\": 1}\ndata:\n:comment"
        )
        self.assertEqual(other, ["event: message", ":comment"])
        self.assertEqual(data, ['{"ok": 1}', ""])

        sc = SecretScrubber()
        sc.register_secret("top-secret-header-val")

        # Multi-line data: with Unicode whitespace and non-data header lines.
        multi = (
            b"event: message\n"
            b'data: {"a":\n'
            b"data: \xc2\xa0\xe3\x80\x801}\n"
            b"id: 7"
        )
        out_m, parsed_m, trunc_m = process_sse_frame(multi, False, scrubber=sc)
        self.assertIs(out_m, multi)
        self.assertEqual(parsed_m, {"a": 1})
        self.assertFalse(trunc_m)
        self.assertEqual(parse_sse_events(multi + b"\n\n"), [{"a": 1}])

        # Secret in non-data header triggers rebuild and redaction.
        hdr_dirty = (
            b'event: top-secret-header-val\ndata: {"a": 1}'
        )
        out_hd, parsed_hd, _ = process_sse_frame(
            hdr_dirty, False, scrubber=sc
        )
        self.assertNotIn(b"top-secret-header-val", out_hd)
        self.assertIn(b"event: [REDACTED]", out_hd)
        self.assertEqual(parsed_hd, {"a": 1})

        # Empty data:, data-less, and non-JSON frames with/without scrubber.
        for raw_frame in (b"data:\n", b"data:   ", b": keepalive", b"data: x"):
            out_no_sc, p_no_sc, _ = process_sse_frame(raw_frame, False, None)
            self.assertIs(out_no_sc, raw_frame)
            self.assertIsNone(p_no_sc)
            out_sc, p_sc, _ = process_sse_frame(raw_frame, False, scrubber=sc)
            self.assertIs(out_sc, raw_frame)
            self.assertIsNone(p_sc)

        dirty_non_json = b"data: not-json top-secret-header-val"
        out_nj, parsed_nj, _ = process_sse_frame(
            dirty_non_json, False, scrubber=sc
        )
        self.assertIsNone(parsed_nj)
        self.assertNotIn(b"top-secret-header-val", out_nj)
        self.assertIn(b"[REDACTED]", out_nj)

        dirty_dataless = b"comment: top-secret-header-val"
        out_dl, parsed_dl, _ = process_sse_frame(
            dirty_dataless, False, scrubber=sc
        )
        self.assertIsNone(parsed_dl)
        self.assertNotIn(b"top-secret-header-val", out_dl)

        # Malformed UTF-8 in data: and fallback frames uses errors="replace".
        bad_utf8_json = b'data: {"msg": "\xff\xfe"}'
        out_bu, parsed_bu, _ = process_sse_frame(
            bad_utf8_json, False, scrubber=sc
        )
        self.assertIs(out_bu, bad_utf8_json)
        self.assertEqual(parsed_bu, {"msg": "\ufffd\ufffd"})
        self.assertEqual(
            parse_sse_events(bad_utf8_json + b"\n\n"),
            [{"msg": "\ufffd\ufffd"}],
        )

        bad_utf8_lead = b"data: \xc2 top-secret-header-val"
        out_bl, parsed_bl, _ = process_sse_frame(
            bad_utf8_lead, False, scrubber=sc
        )
        self.assertIsNone(parsed_bl)
        self.assertIn("\ufffd".encode("utf-8"), out_bl)
        self.assertNotIn(b"top-secret-header-val", out_bl)

    def test_sse_large_unicode_frame_bounded_memory(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("secret-token-value-123456")
        payload_text = ("a" * (1024 * 1024)) + "\U0001f600"
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"structuredContent": {"stdout": payload_text}},
        }
        frame = b"data: " + json.dumps(msg, ensure_ascii=False).encode("utf-8")

        tracemalloc.start()
        try:
            out_frame, parsed, did_trunc = process_sse_frame(
                frame, True, scrubber=sc
            )
            _, peak_proc = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(did_trunc)
        self.assertIsNotNone(parsed)
        self.assertLess(len(out_frame), len(frame))
        # 1 MiB ASCII + 1 emoji is 4 MiB in UCS-4; byte-span decode + chunked
        # scrub keeps peak well under 14 MiB (vs ~28+ MiB before).
        self.assertLess(peak_proc, 14 * 1024 * 1024)

        raw = frame + b"\n\n"
        tracemalloc.start()
        try:
            events = parse_sse_events(raw)
            _, peak_parse = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(events), 1)
        self.assertLess(peak_parse, 16 * 1024 * 1024)
