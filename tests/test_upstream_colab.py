"""Unit tests for laughing_octo_spork.upstream_colab and http_transport."""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import ssl
import sys
import threading
import time
import unittest
from typing import Any
from unittest import mock

from laughing_octo_spork.config import BrokerError, ColabAdcConfig
from laughing_octo_spork.http_transport import ChunkedDecoder
from laughing_octo_spork.scrub import SecretScrubber
from laughing_octo_spork.sse import SseFrameBuffer, process_sse_frame
from laughing_octo_spork import upstream_colab
from laughing_octo_spork.upstream_colab import (
    _JSON_RECURSION_DEPTH_CACHE,
    UPSTREAM_CONNECT_TIMEOUT_S,
    UpstreamColabClient,
    _extract_runtime_info,
    _probe_json_recursion_depth,
    _redact_connection_tokens,
    _redact_json_text,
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


def _probe_test_json_recursion_limit(ceiling: int = 250000) -> int:
    """Find smallest JSON object round-trip depth raising RecursionError."""
    def _exceeds(depth: int) -> bool:
        pad = depth - 1
        try:
            parsed = json.loads('{"a":' * pad + "{}" + "}" * pad)
            json.dumps(parsed, ensure_ascii=False)
        except RecursionError:
            return True
        return False

    lo = 0
    hi = 1
    while hi < ceiling and not _exceeds(hi):
        lo = hi
        hi = min(ceiling, hi * 2)
    if not _exceeds(hi):
        raise AssertionError(
            f"json round-trip did not raise RecursionError up to {ceiling}"
        )
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _exceeds(mid):
            hi = mid
        else:
            lo = mid
    return hi


def _probe_test_json_loads_recursion_limit(ceiling: int = 250000) -> int:
    """Find smallest JSON array depth raising RecursionError in json.loads."""
    def _exceeds(depth: int) -> bool:
        try:
            json.loads("[" * depth + "1" + "]" * depth)
        except RecursionError:
            return True
        return False

    lo = 0
    hi = 1
    while hi < ceiling and not _exceeds(hi):
        lo = hi
        hi = min(ceiling, hi * 2)
    if not _exceeds(hi):
        raise AssertionError(
            f"json.loads did not raise RecursionError up to {ceiling}"
        )
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _exceeds(mid):
            hi = mid
        else:
            lo = mid
    return hi


class TestUpstreamColab(unittest.TestCase):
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

        for bad_chunk in (
            b"ZZZZ\r\n",
            b"1_0\r\n",
            b"+5\r\n",
            b"0x5\r\n",
            b"  5\r\nhello\r\n0\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"5;ext\nbar\r\nhello\r\n0\r\n\r\n",
            b"0\r\nX-T: a\nb\r\n\r\n",
        ):
            with self.assertRaises(http.client.HTTPException):
                ChunkedDecoder().feed(bad_chunk)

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
            try:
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
                self.assertEqual(
                    mcp_hdrs[2]["authorization"], "Bearer ya29.tok-2"
                )
            finally:
                client.close()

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
                try:
                    with self.assertRaises(BrokerError) as ctx:
                        client.forward_jsonrpc(
                            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                            request_id="req-e",
                        )
                    self.assertEqual(ctx.exception.error_class, expected)
                finally:
                    client.close()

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
            try:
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
                url2, tok2 = client.get_runtime_connection_info(
                    "rt-2", "req-2"
                )
                self.assertEqual(
                    (url2, tok2), ("https://rt2.example", "proxy-tok-text")
                )

                # isError and missing/incomplete connectionInfo include id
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
            finally:
                client.close()

    def test_parser_failures_and_scrubbed_timeout(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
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
            try:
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
                    "laughing_octo_spork.upstream_colab.open_connection",
                    return_value=(fake_conn, "/mcp"),
                ):
                    with self.assertRaises(BrokerError) as to_ctx:
                        c2.forward_jsonrpc(
                            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                            request_id="req-to-scrub",
                        )
                self.assertEqual(
                    to_ctx.exception.error_class, "upstream_timeout"
                )
                self.assertNotIn("colab-secret-tok", to_ctx.exception.message)
            finally:
                c2.close()

    def test_default_clock_is_monotonic(self) -> None:
        client = UpstreamColabClient(_adc(), SecretScrubber())
        self.assertIs(client._clock, time.monotonic)
        client.close()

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
            try:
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
                    r[2]["authorization"]
                    for r in srv.requests
                    if r[1] == "/mcp"
                ]
                self.assertEqual(
                    mcp_auths, ["Bearer ya29.tok-1", "Bearer ya29.tok-2"]
                )
            finally:
                client.close()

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
            try:
                with self.assertRaises(BrokerError) as ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        request_id="req-401-fail",
                    )
                self.assertEqual(ctx.exception.error_class, "token_expired")
                self.assertEqual(ctx.exception.http_status, 401)
                self.assertEqual(refresh_calls[0], 2)
                self.assertEqual(mcp_calls[0], 2)
                self.assertEqual(client._auth._access_token, "")
                self.assertEqual(client._auth._expires_at, 0.0)
            finally:
                client.close()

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
                "laughing_octo_spork.upstream_colab.open_connection",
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
        client._auth._access_token = "ya29.cached"
        client._auth._expires_at = 5000.0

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
            "laughing_octo_spork.upstream_colab.open_connection",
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
            "laughing_octo_spork.upstream_colab.open_connection",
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
            "laughing_octo_spork.upstream_colab.open_connection",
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
            "laughing_octo_spork.upstream_colab.open_connection",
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

    def test_ssl_eof_error_stale_socket_retry_and_boundaries(self) -> None:
        scrubber = SecretScrubber()
        client = UpstreamColabClient(
            _adc(),
            scrubber,
            mcp_url="https://colab.example/mcp",
            token_url="https://colab.example/token",
        )
        client._auth._access_token = "ya29.cached"
        client._auth._expires_at = time.monotonic() + 3600.0
        try:
            ok_resp = mock.MagicMock()
            ok_resp.status = 200
            ok_resp.will_close = True
            ok_resp.length = 2
            ok_resp.getheaders.return_value = [
                ("Content-Type", "application/json")
            ]
            ok_resp.read.return_value = b"{}"
            ok_conn = mock.MagicMock()
            ok_conn.getresponse.return_value = ok_resp

            # Pre-write ssl.SSLEOFError on reused socket retries create_runtime.
            stale_pre = mock.MagicMock()
            stale_pre.request.side_effect = ssl.SSLEOFError("pre-write EOF")
            client._release_conn(stale_pre, reusable=True)
            with mock.patch(
                "laughing_octo_spork.upstream_colab.open_connection",
                return_value=(ok_conn, "/mcp"),
            ) as open_pre:
                st, _, _, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "create_runtime", "arguments": {}},
                    },
                    request_id="req-eof-pre",
                )
            self.assertEqual(st, 200)
            open_pre.assert_called_once()
            stale_pre.close.assert_called_once()

            # Post-write ssl.SSLEOFError on reused socket retries tools/list.
            stale_ro = mock.MagicMock()
            stale_ro.getresponse.side_effect = ssl.SSLEOFError("ro EOF")
            client._release_conn(stale_ro, reusable=True)
            with mock.patch(
                "laughing_octo_spork.upstream_colab.open_connection",
                return_value=(ok_conn, "/mcp"),
            ) as open_ro:
                st2, _, _, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    request_id="req-eof-ro",
                )
            self.assertEqual(st2, 200)
            open_ro.assert_called_once()
            stale_ro.close.assert_called_once()

            # Post-write ssl.SSLEOFError does NOT retry mutating create_runtime.
            stale_mut = mock.MagicMock()
            stale_mut.getresponse.side_effect = ssl.SSLEOFError("mut EOF")
            client._release_conn(stale_mut, reusable=True)
            with mock.patch(
                "laughing_octo_spork.upstream_colab.open_connection",
                return_value=(ok_conn, "/mcp"),
            ) as open_mut:
                with self.assertRaises(BrokerError) as mut_ctx:
                    client.forward_jsonrpc(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "create_runtime",
                                "arguments": {},
                            },
                        },
                        request_id="req-eof-mut",
                    )
            self.assertEqual(mut_ctx.exception.error_class, "upstream_error")
            open_mut.assert_not_called()
            stale_mut.close.assert_called_once()

            # Fresh socket ssl.SSLEOFError must NOT retry even for tools/list.
            fresh_fail = mock.MagicMock()
            fresh_fail.getresponse.side_effect = ssl.SSLEOFError("fresh EOF")
            with mock.patch(
                "laughing_octo_spork.upstream_colab.open_connection",
                return_value=(fresh_fail, "/mcp"),
            ) as open_fresh:
                with self.assertRaises(BrokerError) as fresh_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                        request_id="req-eof-fresh",
                    )
            self.assertEqual(fresh_ctx.exception.error_class, "upstream_error")
            open_fresh.assert_called_once()
            fresh_fail.close.assert_called_once()

            # Aborted pool must NOT retry ssl.SSLEOFError on reused socket.
            aborted_conn = mock.MagicMock()

            def _abort_then_eof() -> None:
                client.abort_active()
                raise ssl.SSLEOFError("aborted EOF")

            aborted_conn.getresponse.side_effect = _abort_then_eof
            client._release_conn(aborted_conn, reusable=True)
            with mock.patch(
                "laughing_octo_spork.upstream_colab.open_connection",
                return_value=(ok_conn, "/mcp"),
            ) as open_abort:
                with self.assertRaises(BrokerError) as abort_ctx:
                    client.forward_jsonrpc(
                        {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                        request_id="req-eof-abort",
                    )
            self.assertEqual(abort_ctx.exception.error_class, "upstream_error")
            open_abort.assert_not_called()
            aborted_conn.close.assert_called_once()
        finally:
            client.close()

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
                    "laughing_octo_spork.upstream_colab.MAX_RESPONSE_BYTES", 128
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
                    "laughing_octo_spork.sse.MAX_SSE_FRAME_BYTES", 128
                ):
                    orig_cls = SseFrameBuffer
                    with mock.patch(
                        "laughing_octo_spork.sse_relay.SseFrameBuffer",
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

    def test_connect_and_read_timeouts_and_clamping(self) -> None:
        scrubber = SecretScrubber()
        client = UpstreamColabClient(
            _adc(),
            scrubber,
            mcp_url="http://127.0.0.1:9/mcp",
            token_url="http://127.0.0.1:9/token",
            timeout_s=660.0,
            connect_timeout_s=12.0,
        )
        self.assertEqual(client._connect_timeout_s, 12.0)
        client._auth._access_token = "ya29.cached"
        client._auth._expires_at = time.monotonic() + 3600.0

        ok_resp = mock.MagicMock()
        ok_resp.status = 200
        ok_resp.will_close = False
        ok_resp.length = 2
        ok_resp.getheaders.return_value = [("Content-Type", "application/json")]
        ok_resp.read.return_value = b"{}"
        fresh_conn = mock.MagicMock()
        fresh_conn.sock = mock.MagicMock()
        fresh_conn.getresponse.return_value = ok_resp

        with mock.patch(
            "laughing_octo_spork.upstream_colab.open_connection",
            return_value=(fresh_conn, "/mcp"),
        ) as open_spy:
            st, _, _, _, _ = client.forward_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                request_id="req-to-split",
            )
        self.assertEqual(st, 200)
        open_spy.assert_called_once_with("http://127.0.0.1:9/mcp", 12.0)
        fresh_conn.connect.assert_called_once()
        fresh_conn.sock.settimeout.assert_called_with(660.0)

        # Reused socket reapplies read timeout without calling connect().
        fresh_conn.connect.reset_mock()
        fresh_conn.sock.settimeout.reset_mock()
        st2, _, _, _, _ = client.forward_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            request_id="req-to-reused",
        )
        self.assertEqual(st2, 200)
        fresh_conn.connect.assert_not_called()
        fresh_conn.sock.settimeout.assert_called_once_with(660.0)
        client.close()

        # Connect timeout failure maps to upstream_timeout and releases conn.
        client_fail = UpstreamColabClient(
            _adc(),
            scrubber,
            mcp_url="http://127.0.0.1:9/mcp",
            token_url="http://127.0.0.1:9/token",
            timeout_s=5.0,
        )
        # Default UPSTREAM_CONNECT_TIMEOUT_S clamps to smaller timeout_s.
        self.assertEqual(UPSTREAM_CONNECT_TIMEOUT_S, 30)
        self.assertEqual(client_fail._connect_timeout_s, 5.0)
        client_fail._auth._access_token = "ya29.cached"
        client_fail._auth._expires_at = time.monotonic() + 3600.0
        bad_conn = mock.MagicMock()
        bad_conn.connect.side_effect = TimeoutError("connect timed out")
        with mock.patch(
            "laughing_octo_spork.upstream_colab.open_connection",
            return_value=(bad_conn, "/mcp"),
        ):
            with self.assertRaises(BrokerError) as err_ctx:
                client_fail.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                    request_id="req-conn-to",
                )
        self.assertEqual(err_ctx.exception.error_class, "upstream_timeout")
        bad_conn.close.assert_called_once()
        self.assertEqual(len(client_fail._pool._active_conns), 0)
        client_fail.close()

    def test_pooled_liveness_probe_recovers_execute_code_after_peer_fin(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        client_ports: list[int] = []
        close_peer = threading.Event()

        with FakeUpstreamServer(keep_alive=True) as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.live"}
            )

            def _mcp(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                body = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)
                req.wfile.flush()
                if len(client_ports) == 1:
                    # Wait until client pools the socket, then idle-close it.
                    close_peer.wait(timeout=3.0)
                    req.close_connection = True

            srv.add_route("POST", "/mcp", _mcp)
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                st1, _, _, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    request_id="req-fin-1",
                )
                self.assertEqual(st1, 200)
                self.assertEqual(len(client._pool), 1)
                close_peer.set()
                # Give server handler a moment to finish and send TCP FIN.
                time.sleep(0.05)

                # Non-idempotent execute_code must discard dead pooled socket
                # before writing and succeed on a fresh TCP connection.
                st2, _, body2, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "execute_code", "arguments": {}},
                    },
                    request_id="req-fin-2",
                )
                self.assertEqual(st2, 200)
                self.assertEqual(
                    body2, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
                )
                self.assertEqual(len(client_ports), 2)
                self.assertEqual(len(set(client_ports)), 2)
            finally:
                close_peer.set()
                client.close()

    def test_scrubbed_upstream_redacts_connection_info_token(self) -> None:
        scrubber = SecretScrubber()
        tok1 = "INERT-COLAB-PROXY-TOKEN-987654321"
        tok2 = "INERT-LIST-RUNTIME-TOKEN-11223344"
        tok_sse = "INERT-BUFFERED-SSE-TOKEN-55667788"
        short_tok = "ab12"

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
                # 1. Direct get_runtime redacts structuredContent, JSON text,
                #    and duplicate mentions via register_secret before scrub.
                rt_inner = {
                    "name": "runtimes/test-1",
                    "state": "RUNNING",
                    "connectionInfo": {
                        "url": "https://rt.example",
                        "token": tok1,
                    },
                }
                srv.add_json_route(
                    "POST",
                    "/mcp",
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "structuredContent": rt_inner,
                            "content": [
                                {"type": "text", "text": json.dumps(rt_inner)},
                                {"type": "text", "text": f"plain echo {tok1}"},
                            ],
                        },
                    },
                )
                _, _, body, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "get_runtime",
                            "arguments": {"name": "runtimes/test-1"},
                        },
                    },
                    request_id="req-get-rt",
                )
                assert body is not None
                dumped = json.dumps(body)
                self.assertNotIn(tok1, dumped)
                self.assertEqual(
                    body["result"]["structuredContent"]["connectionInfo"][
                        "token"
                    ],
                    "[REDACTED]",
                )
                self.assertEqual(
                    body["result"]["structuredContent"]["connectionInfo"][
                        "url"
                    ],
                    "https://rt.example",
                )
                self.assertEqual(
                    scrubber.scrub_text(f"later {tok1}"), "later [REDACTED]"
                )

                # 2. Internal get_runtime_connection_info still returns raw tok.
                url, raw_tok = client.get_runtime_connection_info(
                    "runtimes/test-1", "req-internal-rt"
                )
                self.assertEqual(url, "https://rt.example")
                self.assertEqual(raw_tok, tok1)

                # 3. list_runtimes (runtimes[]), short (<6 char) token, null
                #    and non-dict connectionInfo, and plain text content.
                list_inner = {
                    "runtimes": [
                        {
                            "name": "runtimes/r1",
                            "connectionInfo": {
                                "url": "https://r1",
                                "token": tok2,
                            },
                        },
                        {
                            "name": "runtimes/r2",
                            "connectionInfo": {
                                "url": "https://r2",
                                "token": short_tok,
                            },
                        },
                        {"name": "runtimes/r3", "connectionInfo": None},
                        {"name": "runtimes/r4", "connectionInfo": "pending"},
                    ]
                }
                srv.add_json_route(
                    "POST",
                    "/mcp",
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "structuredContent": list_inner,
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(list_inner),
                                },
                                {
                                    "type": "text",
                                    "text": "{not valid json connectionInfo",
                                },
                            ],
                        },
                    },
                )
                _, _, list_body, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "list_runtimes", "arguments": {}},
                    },
                    request_id="req-list-rt",
                )
                assert list_body is not None
                list_dumped = json.dumps(list_body)
                self.assertNotIn(tok2, list_dumped)
                self.assertNotIn(short_tok, list_dumped)
                rts = list_body["result"]["structuredContent"]["runtimes"]
                self.assertEqual(
                    rts[0]["connectionInfo"]["token"], "[REDACTED]"
                )
                self.assertEqual(
                    rts[1]["connectionInfo"]["token"], "[REDACTED]"
                )
                self.assertIsNone(rts[2]["connectionInfo"])
                self.assertEqual(rts[3]["connectionInfo"], "pending")

                # 4. Buffered SSE response redacts connectionInfo.token too.
                def _buffered_sse(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    ev = {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "result": {
                            "structuredContent": {
                                "connectionInfo": {
                                    "url": "https://sse-rt",
                                    "token": tok_sse,
                                }
                            }
                        },
                    }
                    payload = (
                        f"data: {json.dumps(ev)}\n\n".encode("utf-8")
                    )
                    req.send_response(200)
                    req.send_header("Content-Type", "text/event-stream")
                    req.send_header("Content-Length", str(len(payload)))
                    req.end_headers()
                    req.wfile.write(payload)
                    req.wfile.flush()

                srv.add_route("POST", "/mcp", _buffered_sse)
                _, _, sse_body, _, _ = client.forward_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_runtime", "arguments": {}},
                    },
                    request_id="req-sse-rt",
                )
                assert sse_body is not None
                self.assertNotIn(tok_sse, json.dumps(sse_body))
                self.assertEqual(
                    sse_body["result"]["structuredContent"]["connectionInfo"][
                        "token"
                    ],
                    "[REDACTED]",
                )
            finally:
                client.close()

    def test_get_runtime_error_scrubs_secret_past_300_chars(self) -> None:
        scrubber = SecretScrubber()
        secret = "rt-boundary-secret-0123456789abcdef"
        scrubber.register_secret(secret)
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "isError": True,
                        "detail": ("x" * 255) + secret + "tail",
                    },
                },
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as ctx:
                    client.get_runtime_connection_info("rt-1", "req-b")
                self.assertNotIn("rt-boundary-secret", ctx.exception.message)
                self.assertIn("[REDACTED]", ctx.exception.message)
            finally:
                client.close()

    def test_upstream_http_error_scrubs_pem_longer_than_2048_bytes(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        pem_body = "MIIE" + ("A" * 3000) + "ZZZZ"
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            f"{pem_body}\n"
            "-----END RSA PRIVATE KEY-----"
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_raw_route(
                "POST",
                "/mcp",
                500,
                f"leaked key: {pem}".encode("utf-8"),
                "text/plain",
            )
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
                        request_id="req-pem-500",
                    )
                self.assertNotIn("MIIE", ctx.exception.message)
                self.assertNotIn("BEGIN RSA PRIVATE KEY", ctx.exception.message)
                self.assertIn("[REDACTED]", ctx.exception.message)
            finally:
                client.close()

    def test_prose_wrapped_json_connection_info_token_redacted(self) -> None:
        scrubber = SecretScrubber()
        tok = "rt-prose-wrapped-secret-987654"
        prose = (
            'bad { prefix Runtime info: '
            f'{{"connectionInfo": {{"token": "{tok}"}}}} (done)'
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [{"type": "text", "text": prose}]
                    },
                },
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                _, _, body, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-prose",
                )
                assert body is not None
                out_text = body["result"]["content"][0]["text"]
                self.assertNotIn(tok, out_text)
                self.assertIn("bad { prefix Runtime info:", out_text)
                self.assertIn("[REDACTED]", out_text)
                self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")
            finally:
                client.close()

    def test_unicode_escaped_connection_info_key_redacted(self) -> None:
        scrubber = SecretScrubber()
        tok = "rt-unicode-escaped-secret-7777"
        escaped = (
            r'{"connection\u0049nfo": {"url": "https://x", '
            f'"token": "{tok}"}}}}'
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.a"}
            )
            srv.add_json_route(
                "POST",
                "/mcp",
                200,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [{"type": "text", "text": escaped}]
                    },
                },
            )
            client = UpstreamColabClient(
                _adc(),
                scrubber,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                _, _, body, _, _ = client.forward_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
                    request_id="req-unicode-esc",
                )
                assert body is not None
                out_text = body["result"]["content"][0]["text"]
                self.assertNotIn(tok, out_text)
                self.assertIn("[REDACTED]", out_text)
                self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")
            finally:
                client.close()

    def test_redact_embedded_json_linear_scaling_adversarial(self) -> None:
        scrubber = SecretScrubber()
        tok = "rt-nested-unclosed-secret-1234"
        payloads = [
            "[" * 16000 + " connectionInfo",
            "{" * 16000 + " connectionInfo",
            '[{"a": 1},' * 2000 + ' "connectionInfo"',
            ("{'k': [1, 2], 'v': {'x': 3}}\n" * 18000) + "connectionInfo",
            ('{"event": "log", "data": {"n": 1}}\n' * 15000)
            + "connectionInfo",
        ]
        for payload in payloads:
            t0 = time.monotonic()
            self.assertIsNone(_redact_json_text(payload, scrubber))
            self.assertLess(time.monotonic() - t0, 1.0)

        nested_unclosed = (
            '{"connectionInfo": {"a": ' * 4000
            + f'{{"connectionInfo": {{"token": "{tok}"}}}}'
        )
        t0 = time.monotonic()
        out = _redact_json_text(nested_unclosed, scrubber)
        self.assertLess(time.monotonic() - t0, 1.0)
        assert out is not None
        self.assertNotIn(tok, out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

        unicode_nonmatch_payloads = [
            '{"\\u0061\\u0062\\u0063": {"x": 1}}\n' * 15000,
            '{"\\u0063onnectionX": {"x": 1}}\n' * 15000,
            '{"\\u0074est": "value"}\n' * 15000,
        ]
        for payload in unicode_nonmatch_payloads:
            t0 = time.monotonic()
            self.assertIsNone(_redact_json_text(payload, scrubber))
            self.assertLess(time.monotonic() - t0, 1.0)

        tok_u = "rt-unicode-unclosed-secret-5678"
        unicode_nested_unclosed = (
            '{"\\u0063onnectionInfo": {"a": ' * 4000
            + f'{{"\\u0063onnection\\u0049nfo": {{"token": "{tok_u}"}}}}'
        )
        t0 = time.monotonic()
        out_u = _redact_json_text(unicode_nested_unclosed, scrubber)
        self.assertLess(time.monotonic() - t0, 1.0)
        assert out_u is not None
        self.assertNotIn(tok_u, out_u)
        self.assertIn("[REDACTED]", out_u)
        self.assertEqual(scrubber.scrub_text(tok_u), "[REDACTED]")

    def test_prose_wrapped_unicode_escaped_keys_redacted(self) -> None:
        scrubber = SecretScrubber()
        tok1 = "rt-prose-uni-conn-1111"
        tok2 = "rt-prose-uni-mixed-2222"
        tok3 = "rt-prose-uni-text-3333"
        tok4 = "rt-prose-uni-both-4444"
        inner_plain = json.dumps({"connectionInfo": {"token": tok3}})
        inner_uni = (
            'inner {"\\u0063onnection\\u0049nf\\u006F": '
            f'{{"\\u0074oken": "{tok4}"}}}} tail'
        )
        prose = (
            'prefix {"\\u0063onnectionInfo": '
            f'{{"token": "{tok1}"}}}} '
            'mid {"c\\u006fnnecti\\u006Fn\\u0049nf\\u006f": '
            f'{{"\\u0074oken": "{tok2}"}}}} '
            f'doc1 {{"t\\u0065xt": {json.dumps(inner_plain)}}} '
            f'doc2 {{"\\u0074e\\u0078t": {json.dumps(inner_uni)}}} end'
        )
        out = _redact_json_text(prose, scrubber)
        assert out is not None
        for tok in (tok1, tok2, tok3, tok4):
            self.assertNotIn(tok, out)
            self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")
        self.assertEqual(out.count("[REDACTED]"), 4)
        self.assertIn("prefix ", out)
        self.assertIn(" end", out)

    def test_redact_embedded_json_edge_cases(self) -> None:
        scrubber = SecretScrubber()
        tok1 = "rt-multi-first-secret-1111"
        tok2 = 'rt-brace}quote"slash\\-2222'
        tok3 = "rt-double-encoded-secret-3333"
        short_tok = "ab"
        tok2_json = json.dumps(tok2)
        double_inner = json.dumps({"connectionInfo": {"token": tok3}})
        prose = (
            'unmatched " quote and { brace prefix '
            f'{{"connectionInfo": {{"token": "{tok1}"}}}} middle '
            f'{{"connectionInfo": {{"url": "https://x/a}}b", '
            f'"token": {tok2_json}}}}} '
            f'nested text {{"text": {json.dumps(double_inner)}}} '
            f'short {{"connectionInfo": {{"token": "{short_tok}"}}}} tail'
        )
        out = _redact_json_text(prose, scrubber)
        assert out is not None
        self.assertNotIn(tok1, out)
        self.assertNotIn(tok2, out)
        self.assertNotIn(tok3, out)
        self.assertNotIn(f'"token": "{short_tok}"', out)
        self.assertEqual(out.count("[REDACTED]"), 4)
        self.assertEqual(scrubber.scrub_text(tok1), "[REDACTED]")
        self.assertEqual(scrubber.scrub_text(tok2), "[REDACTED]")
        self.assertEqual(scrubber.scrub_text(tok3), "[REDACTED]")

    def test_redact_connection_tokens_deep_nesting_no_recursion_error(
        self,
    ) -> None:
        scrubber = SecretScrubber()
        tok_obj = "rt-deep-nested-obj-secret-4444"
        leaf: dict[str, Any] = {"connectionInfo": {"token": tok_obj}}
        nested: Any = leaf
        for i in range(2100):
            nested = [nested] if i % 2 else {"child": nested}
        self.assertTrue(_redact_connection_tokens(nested, scrubber))
        self.assertEqual(leaf["connectionInfo"]["token"], "[REDACTED]")
        self.assertEqual(scrubber.scrub_text(tok_obj), "[REDACTED]")

        tok_str = "rt-deep-nested-str-secret-5555"
        deep_json = (
            "[" * 2100
            + f'{{"connectionInfo": {{"token": "{tok_str}"}}}}'
            + "]" * 2100
        )
        out = _redact_json_text(deep_json, scrubber)
        assert out is not None
        self.assertNotIn(tok_str, out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(scrubber.scrub_text(tok_str), "[REDACTED]")

    def test_unmatched_text_quote_does_not_skip_following_redaction(
        self,
    ) -> None:
        inner = json.dumps({"connectionInfo": {"token": "rt-unmatched-3"}})
        cases = (
            (
                'prefix "text": "unterminated prose '
                '{"connectionInfo": {"token": "rt-unmatched-1"}}',
                "rt-unmatched-1",
            ),
            (
                'line1 "text": "truncated\n'
                'line2 {"connectionInfo": {"token": "rt-unmatched-2"}}',
                "rt-unmatched-2",
            ),
            (
                f'log "text": "oops {{"text": {json.dumps(inner)}}}',
                "rt-unmatched-3",
            ),
        )
        for payload, tok in cases:
            scrubber = SecretScrubber()
            out = _redact_json_text(payload, scrubber)
            assert out is not None
            self.assertNotIn(tok, out)
            self.assertIn("[REDACTED]", out)
            self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

    def test_redact_embedded_json_deep_nesting_bounds_and_inner_tokens(
        self,
    ) -> None:
        _JSON_RECURSION_DEPTH_CACHE.clear()
        limit = _probe_test_json_recursion_limit()
        target = limit + 100
        n_obj = target // 2 + 1
        n_arr = target // 2 + 1
        scrubber = SecretScrubber()
        with mock.patch.object(
            upstream_colab,
            "_probe_json_recursion_depth",
            wraps=_probe_json_recursion_depth,
        ) as probe_spy:
            tok_obj = "rt-deep-obj-inner-secret-1111"
            deep_objs = (
                '{"connectionInfo": {"a": ' * n_obj
                + f'{{"connectionInfo": {{"token": "{tok_obj}"}}}}'
                + "}}" * n_obj
            )
            t0 = time.monotonic()
            out_obj = _redact_json_text(deep_objs, scrubber)
            self.assertLess(time.monotonic() - t0, 5.0)
            assert out_obj is not None
            self.assertNotIn(tok_obj, out_obj)
            self.assertIn("[REDACTED]", out_obj)
            self.assertEqual(scrubber.scrub_text(tok_obj), "[REDACTED]")

            tok_arr = "rt-deep-arr-inner-secret-2222"
            deep_arrs = (
                '{"connectionInfo": {"a": [' * n_arr
                + f'{{"connectionInfo": {{"token": "{tok_arr}"}}}}'
                + "]}}" * n_arr
            )
            t0 = time.monotonic()
            out_arr = _redact_json_text(deep_arrs, scrubber)
            self.assertLess(time.monotonic() - t0, 5.0)
            assert out_arr is not None
            self.assertNotIn(tok_arr, out_arr)
            self.assertIn("[REDACTED]", out_arr)
            self.assertEqual(scrubber.scrub_text(tok_arr), "[REDACTED]")

            # Unmatched '[' and stray ']' inside one object must not inflate
            # sibling depth or block redaction after recursion_fail_depth is
            # set.
            tok_sib = "rt-deep-sibling-secret-3333"
            sibling_payload = (
                '{"connectionInfo": {"a": ' * n_obj
                + '{"connectionInfo": {"token": "rt-deep-sibling-trigger"}}'
                + "}}" * n_obj
                + ' {"connectionInfo": {"bad": '
                + "[" * target
                + '}, "connectionInfo": {"token": "'
                + tok_sib
                + '", "stray": "x"}} ]]]'
            )
            t0 = time.monotonic()
            out_sib = _redact_json_text(sibling_payload, scrubber)
            self.assertLess(time.monotonic() - t0, 5.0)
            assert out_sib is not None
            self.assertNotIn(tok_sib, out_sib)
            self.assertIn("[REDACTED]", out_sib)
            self.assertEqual(scrubber.scrub_text(tok_sib), "[REDACTED]")

            # End-to-end SSE frame redaction for deeply nested object/array
            # text.
            for tok_sse, inner_text in (
                (
                    "rt-deep-sse-obj-4444",
                    '{"connectionInfo": {"a": ' * n_obj
                    + '{"connectionInfo": {"token": "rt-deep-sse-obj-4444"}}'
                    + "}}" * n_obj,
                ),
                (
                    "rt-deep-sse-arr-5555",
                    '{"connectionInfo": {"a": [' * n_arr
                    + '{"connectionInfo": {"token": "rt-deep-sse-arr-5555"}}'
                    + "]}}" * n_arr,
                ),
            ):
                sse_scrubber = SecretScrubber()
                frame_obj = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [{"type": "text", "text": inner_text}]
                    },
                }
                raw_frame = (
                    f"data: {json.dumps(frame_obj)}".encode("utf-8")
                )
                t0 = time.monotonic()
                out_frame, _, _ = process_sse_frame(
                    raw_frame,
                    False,
                    sse_scrubber,
                    redact_payload=lambda o: _redact_connection_tokens(
                        o, sse_scrubber
                    ),
                )
                self.assertLess(time.monotonic() - t0, 5.0)
                decoded = out_frame.decode("utf-8")
                self.assertNotIn(tok_sse, decoded)
                self.assertIn("[REDACTED]", decoded)
                self.assertEqual(
                    sse_scrubber.scrub_text(tok_sse), "[REDACTED]"
                )

            self.assertGreaterEqual(probe_spy.call_count, 1)

    def test_redact_embedded_json_closed_nested_invalid_early_errors(
        self,
    ) -> None:
        cases = (
            ("rt-early-err-1", '{"connectionInfo": {!"a": ', 2500),
            (
                "rt-early-err-50",
                '{"connectionInfo": {"pad": "' + "x" * 38 + '", !"a": ',
                1500,
            ),
            (
                "rt-early-err-300",
                '{"connectionInfo": {"pad": "' + "x" * 288 + '", !"a": ',
                800,
            ),
        )
        for tok, prefix, count in cases:
            scrubber = SecretScrubber()
            payload = (
                prefix * count
                + f'{{"connectionInfo": {{"token": "{tok}"}}}}'
                + "}}" * count
            )
            t0 = time.monotonic()
            out = _redact_json_text(payload, scrubber)
            self.assertLess(time.monotonic() - t0, 1.0)
            assert out is not None
            self.assertNotIn(tok, out)
            self.assertIn("[REDACTED]", out)
            self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

    def test_redact_embedded_json_probe_boundary_valid_objects(self) -> None:
        # Place string, keyword, number, and \uXXXX escapes across byte 256.
        cases = (
            (
                "rt-bound-str-1111",
                '{"pad": "' + "a" * 300 + '", "token": "rt-bound-str-1111"}',
            ),
            (
                "rt-bound-kw-2222",
                '{"pad": "' + "a" * 238 + '", "ok": true, "no": false, '
                '"nil": null, "token": "rt-bound-kw-2222"}',
            ),
            (
                "rt-bound-num-3333",
                '{"pad": "' + "a" * 239 + '", "n": 1e-10, '
                '"token": "rt-bound-num-3333"}',
            ),
            (
                "rt-bound-uni-4444",
                '{"pad": "' + "a" * 243 + '\\u0041", '
                '"\\u0074oken": "rt-bound-uni-4444"}',
            ),
        )
        for tok, obj_json in cases:
            self.assertGreater(len(obj_json), 256)
            scrubber = SecretScrubber()
            prose = f'prefix {{"connectionInfo": {obj_json}}} tail'
            out = _redact_json_text(prose, scrubber)
            assert out is not None
            self.assertNotIn(tok, out)
            self.assertIn("[REDACTED]", out)
            self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

    def test_probe_json_recursion_depth_cache(self) -> None:
        limit = _probe_test_json_recursion_limit()
        target = limit + 100
        n_obj = target // 2 + 1
        real_exceeds = upstream_colab._json_loads_exceeds_recursion

        _JSON_RECURSION_DEPTH_CACHE.clear()
        with mock.patch.object(
            upstream_colab,
            "_json_loads_exceeds_recursion",
            wraps=real_exceeds,
        ) as exceeds_spy:
            for idx in range(2):
                tok = f"rt-cache-secret-{idx}"
                payload = (
                    '{"connectionInfo": {"a": ' * n_obj
                    + f'{{"connectionInfo": {{"token": "{tok}"}}}}'
                    + "}}" * n_obj
                )
                scrubber = SecretScrubber()
                out = _redact_json_text(payload, scrubber)
                assert out is not None
                self.assertNotIn(tok, out)
                if idx == 0:
                    first_calls = exceeds_spy.call_count
                    self.assertGreater(first_calls, 0)
                else:
                    self.assertEqual(exceeds_spy.call_count, first_calls)

        # Smaller max_depth must not poison the cache on miss or hit.
        _JSON_RECURSION_DEPTH_CACHE.clear()
        self.assertEqual(_probe_json_recursion_depth(50), 50)
        self.assertEqual(_JSON_RECURSION_DEPTH_CACHE, {})
        cached_limit = _probe_json_recursion_depth(target)
        self.assertGreater(cached_limit, 50)
        self.assertLess(cached_limit, target)
        with mock.patch.object(
            upstream_colab,
            "_json_loads_exceeds_recursion",
            wraps=real_exceeds,
        ) as exceeds_spy:
            self.assertEqual(_probe_json_recursion_depth(50), 50)
            self.assertEqual(exceeds_spy.call_count, 0)
        self.assertEqual(
            _JSON_RECURSION_DEPTH_CACHE[sys.getrecursionlimit()], cached_limit
        )

        # Changing sys.setrecursionlimit must miss the old cache key.
        old_rec = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(old_rec + 50)
            with mock.patch.object(
                upstream_colab,
                "_json_loads_exceeds_recursion",
                wraps=real_exceeds,
            ) as exceeds_spy:
                probed = _probe_json_recursion_depth(target)
                self.assertGreater(probed, 50)
                self.assertLess(probed, target)
                self.assertGreater(exceeds_spy.call_count, 0)
        finally:
            sys.setrecursionlimit(old_rec)

        # Monkeypatched json.loads/json.dumps must bypass cache without
        # overwriting.
        real_loads = json.loads

        def _fake_loads(s: str, *args: Any, **kwargs: Any) -> Any:
            if s.count("{") >= 10:
                raise RecursionError("synthetic limit")
            return real_loads(s, *args, **kwargs)

        with mock.patch(
            "laughing_octo_spork.upstream_colab.json.loads", _fake_loads
        ):
            self.assertEqual(_probe_json_recursion_depth(25), 10)
        self.assertEqual(
            _JSON_RECURSION_DEPTH_CACHE[sys.getrecursionlimit()], cached_limit
        )

        real_dumps = json.dumps

        def _fake_dumps(obj: Any, *args: Any, **kwargs: Any) -> str:
            dumped = real_dumps(obj, *args, **kwargs)
            if dumped.count("{") >= 8:
                raise RecursionError("synthetic dumps limit")
            return dumped

        with mock.patch(
            "laughing_octo_spork.upstream_colab.json.dumps", _fake_dumps
        ):
            self.assertEqual(_probe_json_recursion_depth(25), 8)
        self.assertEqual(
            _JSON_RECURSION_DEPTH_CACHE[sys.getrecursionlimit()], cached_limit
        )

        # Cache is bounded to 16 entries and clears before inserting.
        _JSON_RECURSION_DEPTH_CACHE.clear()
        for key in range(1, 17):
            _JSON_RECURSION_DEPTH_CACHE[key] = 100
        _probe_json_recursion_depth(target)
        self.assertEqual(len(_JSON_RECURSION_DEPTH_CACHE), 1)
        self.assertIn(sys.getrecursionlimit(), _JSON_RECURSION_DEPTH_CACHE)

    def test_redact_json_text_dumps_recursion_error_fallback(self) -> None:
        scrubber = SecretScrubber()
        tok = "rt-dumps-recursion-fallback-9999"
        payload = json.dumps({"connectionInfo": {"token": tok}})
        real_dumps = json.dumps
        calls = 0

        def _flaky_dumps(obj: Any, *args: Any, **kwargs: Any) -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RecursionError("simulated dumps recursion")
            return real_dumps(obj, *args, **kwargs)

        with mock.patch(
            "laughing_octo_spork.upstream_colab.json.dumps", _flaky_dumps
        ):
            out = _redact_json_text(payload, scrubber)
        assert out is not None
        self.assertEqual(calls, 2)
        self.assertNotIn(tok, out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

    def test_overdeep_json_buffered_response_and_runtime_info(self) -> None:
        rec_limit = _probe_test_json_loads_recursion_limit()
        over_depth = rec_limit + 200
        over_json = "[" * over_depth + "1" + "]" * over_depth
        with self.assertRaises(RecursionError):
            json.loads(over_json)

        # _extract_runtime_info skips over-deep content text and continues.
        info = _extract_runtime_info(
            {
                "content": [
                    {"type": "text", "text": over_json},
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "connectionInfo": {
                                    "url": "https://rt.example",
                                    "token": "rt-ok-1",
                                }
                            }
                        ),
                    },
                ]
            }
        )
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["connectionInfo"]["token"], "rt-ok-1")
        self.assertIsNone(
            _extract_runtime_info(
                {"content": [{"type": "text", "text": over_json}]}
            )
        )

        # Buffered upstream JSON exceeding json.loads recursion limit maps
        # to BrokerError("upstream_error", ...).
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.deep"}
            )
            over_bytes = over_json.encode("utf-8")

            def _deep_json(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(over_bytes)))
                req.end_headers()
                req.wfile.write(over_bytes)

            srv.add_route("POST", "/mcp", _deep_json)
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
                        request_id="req-overdeep",
                    )
                self.assertEqual(ctx.exception.error_class, "upstream_error")
                self.assertIn(
                    "invalid Colab MCP JSON response", ctx.exception.message
                )
            finally:
                client.close()

    def test_oversized_int_parsing_and_redaction(self) -> None:
        big_int = "9" * 4301
        big_json = f'{{"big": {big_int}}}'
        with self.assertRaises(ValueError):
            json.loads(big_json)

        # 1) _extract_runtime_info skips oversized-int text and continues.
        info = _extract_runtime_info(
            {
                "content": [
                    {"type": "text", "text": big_json},
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "connectionInfo": {
                                    "url": "https://rt.example",
                                    "token": "rt-ok-bigint",
                                }
                            }
                        ),
                    },
                ]
            }
        )
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["connectionInfo"]["token"], "rt-ok-bigint")
        self.assertIsNone(
            _extract_runtime_info(
                {"content": [{"type": "text", "text": big_json}]}
            )
        )

        # 2) _redact_json_text catches ValueError on outer JSON and still
        # redacts sibling connectionInfo tokens via _redact_embedded_json.
        scrubber = SecretScrubber()
        tok1 = "colab-bigint-tok-1"
        outer_with_big = (
            f'{{"big": {big_int}, '
            f'"connectionInfo": {{"token": "{tok1}"}}}}'
        )
        redacted_outer = _redact_json_text(outer_with_big, scrubber)
        self.assertIsNotNone(redacted_outer)
        assert redacted_outer is not None
        self.assertNotIn(tok1, redacted_outer)
        self.assertIn("[REDACTED]", redacted_outer)

        # 3) _redact_embedded_json advances scan_pos safely on bare ValueError
        # inside a connectionInfo object so inner/following tokens redact,
        # while still tracking fail_pos on json.JSONDecodeError.
        tok2 = "colab-bigint-tok-2"
        embedded_big = (
            f'prefix "connectionInfo": {{"big": {big_int}, '
            f'"nested": {{"connectionInfo": {{"token": "{tok2}"}}}}}} suffix'
        )
        redacted_emb = upstream_colab._redact_embedded_json(
            embedded_big, scrubber
        )
        self.assertIsNotNone(redacted_emb)
        assert redacted_emb is not None
        self.assertNotIn(tok2, redacted_emb)
        self.assertIn("[REDACTED]", redacted_emb)

        # 4) _redact_embedded_text catches bare ValueError from json.loads
        # and returns (None, vstart + 1); double-encoded text with oversized
        # int still redacts embedded connectionInfo tokens.
        tok3 = "colab-bigint-tok-3"
        dbl_text = json.dumps(
            f'{{"big": {big_int}, "connectionInfo": {{"token": "{tok3}"}}}}'
        )
        repl, _ = upstream_colab._redact_embedded_text(dbl_text, 0, scrubber)
        self.assertIsNotNone(repl)
        assert repl is not None
        self.assertNotIn(tok3, repl)
        self.assertIn("[REDACTED]", repl)

        with mock.patch(
            "laughing_octo_spork.upstream_colab.json.loads",
            side_effect=ValueError("synthetic int limit"),
        ):
            res_none, next_pos = upstream_colab._redact_embedded_text(
                dbl_text, 0, scrubber
            )
        self.assertIsNone(res_none)
        self.assertEqual(next_pos, 1)

        # 5) _decode_buffered_response maps oversized-int JSON to BrokerError.
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.bigint"}
            )
            big_bytes = big_json.encode("utf-8")
            srv.add_raw_route("POST", "/mcp", 200, big_bytes)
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
                        request_id="req-bigint",
                    )
                self.assertEqual(ctx.exception.error_class, "upstream_error")
                self.assertIn(
                    "invalid Colab MCP JSON response", ctx.exception.message
                )
            finally:
                client.close()

        # 6) _find_oversized_int_pos handles positive, negative, quoted,
        # float, and custom sys.get_int_max_str_digits() limits.
        find_pos = upstream_colab._find_oversized_int_pos
        pos_json = f'{{"s": "{big_int}", "f": {big_int}.5, "n": {big_int}}}'
        self.assertEqual(
            find_pos(pos_json, 0, len(pos_json)),
            pos_json.rfind(big_int),
        )
        neg_ok = f'{{"n": -{"9" * 4300}}}'
        self.assertIsNone(find_pos(neg_ok, 0, len(neg_ok)))
        neg_big = f'{{"n": -{big_int}}}'
        self.assertEqual(
            find_pos(neg_big, 0, len(neg_big)),
            neg_big.index("-" + big_int),
        )
        quoted_and_floats = (
            f'{{"q": "a\\"{big_int}", "f1": {big_int}.25, '
            f'"f2": {big_int}e-2, "f3": -{big_int}E+3}}'
        )
        self.assertIsNone(
            find_pos(quoted_and_floats, 0, len(quoted_and_floats))
        )

        orig_limit = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(0)
            self.assertIsNone(find_pos(pos_json, 0, len(pos_json)))
            sys.set_int_max_str_digits(640)
            custom_json = f'{{"ok": {"9" * 640}, "bad": {"9" * 641}}}'
            self.assertEqual(
                find_pos(custom_json, 0, len(custom_json)),
                custom_json.index('"bad": ') + len('"bad": '),
            )
        finally:
            sys.set_int_max_str_digits(orig_limit)

    def test_redact_embedded_json_oversized_int_linear_scaling(self) -> None:
        big_int = "9" * 4301
        real_loads = upstream_colab._loads_json_object_span
        for label, bad_literal in (("pos", big_int), ("neg", f"-{big_int}")):
            scrubber = SecretScrubber()
            tok_before = f"rt-bigint-{label}-before"
            tok_after = f"rt-bigint-{label}-after"
            count = 300
            pad = "x" * 700
            prefix = f'{{"connectionInfo": {{"p": "{pad}", "a": '
            suffix = "}}"
            payload = (
                prefix * count
                + f'{{"connectionInfo": {{"token": "{tok_before}"}}, '
                + f'"big": {bad_literal}, '
                + f'"after": {{"connectionInfo": {{"token": "{tok_after}"}}}}}}'
                + suffix * count
            )
            with mock.patch.object(
                upstream_colab,
                "_loads_json_object_span",
                wraps=real_loads,
            ) as loads_spy:
                t0 = time.monotonic()
                out = _redact_json_text(payload, scrubber)
                elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
            self.assertLessEqual(loads_spy.call_count, 4)
            assert out is not None
            self.assertNotIn(tok_before, out)
            self.assertNotIn(tok_after, out)
            self.assertIn("[REDACTED]", out)
            self.assertEqual(scrubber.scrub_text(tok_before), "[REDACTED]")
            self.assertEqual(scrubber.scrub_text(tok_after), "[REDACTED]")

        # Multiple oversized ints left-to-right and synthetic ValueError.
        scrubber_multi = SecretScrubber()
        tok_mid = "rt-bigint-multi-mid"
        tok_end = "rt-bigint-multi-end"
        multi_payload = (
            'prefix {"connectionInfo": {"a": '
            f'{{"connectionInfo": {{"big": {big_int}}}}}, '
            f'"mid": {{"connectionInfo": {{"token": "{tok_mid}"}}}}, '
            f'"b": {{"connectionInfo": {{"big2": -{big_int}}}}}, '
            f'"end": {{"connectionInfo": {{"token": "{tok_end}"}}}}}}}}'
        )
        out_multi = _redact_json_text(multi_payload, scrubber_multi)
        assert out_multi is not None
        self.assertNotIn(tok_mid, out_multi)
        self.assertNotIn(tok_end, out_multi)

        # Synthetic ValueError without an oversized int falls back safely.
        tok_syn = "rt-bigint-synth-inner"
        synth_payload = (
            'prefix {"connectionInfo": {"a": 1, '
            f'"inner": {{"connectionInfo": {{"token": "{tok_syn}"}}}}}}}}'
        )
        call_idx = 0

        def _fail_outer_once(val: str, vstart: int, vend: int) -> Any:
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                raise ValueError("synthetic value error")
            return real_loads(val, vstart, vend)

        scrubber_syn = SecretScrubber()
        with mock.patch.object(
            upstream_colab,
            "_loads_json_object_span",
            side_effect=_fail_outer_once,
        ):
            out_syn = upstream_colab._redact_embedded_json(
                synth_payload, scrubber_syn
            )
        assert out_syn is not None
        self.assertNotIn(tok_syn, out_syn)
        self.assertIn("[REDACTED]", out_syn)

    def test_redact_embedded_json_oversized_floats_and_digit_strings(
        self,
    ) -> None:
        big_digits = "9" * 5000
        # Place oversized float endings (digit, '.', 'e', 'e+', 'e-') right
        # across the 8192-char prefix probe boundary in _loads_json_object_span.
        cases = (
            (
                "rt-big-str-1111",
                f'{{"s": "{big_digits}", "token": "rt-big-str-1111"}}',
                None,
            ),
            (
                "rt-big-flt-digit",
                '{"p": "' + "a" * 3500 + '", "n": ' + big_digits + '.5, '
                '"token": "rt-big-flt-digit"}',
                "9",
            ),
            (
                "rt-big-flt-dot",
                '{"p": "' + "a" * 3176 + '", "n": ' + big_digits + '.5, '
                '"token": "rt-big-flt-dot"}',
                ".",
            ),
            (
                "rt-big-flt-exp",
                '{"p": "' + "a" * 3176 + '", "n": ' + big_digits + 'e-2, '
                '"token": "rt-big-flt-exp"}',
                "e",
            ),
            (
                "rt-big-flt-sign",
                '{"p": "' + "a" * 3175 + '", "n": ' + big_digits + 'e+2, '
                '"token": "rt-big-flt-sign"}',
                "+",
            ),
        )
        for tok, obj_json, boundary_ch in cases:
            if boundary_ch is not None:
                self.assertEqual(obj_json[8191], boundary_ch)
            scrubber = SecretScrubber()
            prose = f'prefix {{"connectionInfo": {obj_json}}} tail'
            out = _redact_json_text(prose, scrubber)
            assert out is not None, f"failed to redact {tok}"
            self.assertNotIn(tok, out)
            self.assertIn("[REDACTED]", out)
            self.assertEqual(scrubber.scrub_text(tok), "[REDACTED]")

    def test_get_runtime_connection_info_rejects_malformed_urls_and_scrubs(
        self,
    ) -> None:
        bad_urls = (
            "https://[::1/path",
            "https://rt.example:99999",
            "https://rt.example:notaport",
            "https://",
            "https:///path",
            "ftp://rt.example",
        )
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST", "/token", 200, {"access_token": "ya29.badurl"}
            )
            for idx, bad_url in enumerate(bad_urls):
                scrubber = SecretScrubber()
                proxy_tok = f"proxy-tok-malformed-{idx}"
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
                                    "url": bad_url,
                                    "token": proxy_tok,
                                }
                            }
                        },
                    },
                )
                client = UpstreamColabClient(
                    _adc(),
                    scrubber,
                    mcp_url=f"{srv.url}/mcp",
                    token_url=f"{srv.url}/token",
                )
                try:
                    with self.assertRaises(BrokerError) as ctx:
                        client.get_runtime_connection_info(
                            f"rt-bad-{idx}", f"req-bad-{idx}"
                        )
                    self.assertEqual(
                        ctx.exception.error_class, "upstream_error"
                    )
                    self.assertNotIn(proxy_tok, ctx.exception.message)
                    if bad_url in ("https://", "https:///path"):
                        self.assertEqual(
                            ctx.exception.message, "invalid URL: missing host"
                        )
                    self.assertNotIn(proxy_tok, scrubber.scrub_text(proxy_tok))
                finally:
                    client.close()

            # Even if connectionInfo.url embeds the proxy token in a malformed
            # port, register_secret runs first and the error message scrubs it.
            scrubber_leak = SecretScrubber()
            leaked_tok = "proxy-tok-embedded-in-port"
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
                                "url": f"https://rt.example:{leaked_tok}",
                                "token": leaked_tok,
                            }
                        }
                    },
                },
            )
            client_leak = UpstreamColabClient(
                _adc(),
                scrubber_leak,
                mcp_url=f"{srv.url}/mcp",
                token_url=f"{srv.url}/token",
            )
            try:
                with self.assertRaises(BrokerError) as l_ctx:
                    client_leak.get_runtime_connection_info(
                        "rt-leak", "req-leak"
                    )
                self.assertEqual(l_ctx.exception.error_class, "upstream_error")
                self.assertNotIn(leaked_tok, l_ctx.exception.message)
                self.assertNotIn(
                    leaked_tok, scrubber_leak.scrub_text(leaked_tok)
                )
            finally:
                client_leak.close()
