"""Unit tests for laughing_octo_spork.contents_api."""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import ssl
import threading
import time
import unittest
from unittest import mock

from laughing_octo_spork import contents_api
from laughing_octo_spork.config import BrokerError
from laughing_octo_spork.http_transport import open_host_connection
from laughing_octo_spork.scrub import SecretScrubber
from tests.helpers import FakeUpstreamServer


class TestContentsApi(unittest.TestCase):
    def setUp(self) -> None:
        contents_api.close_contents_pool()
        self.addCleanup(contents_api.close_contents_pool)

    def test_ensure_dir_tolerates_409_and_201(self) -> None:
        sc = SecretScrubber()
        dir_route = "/api/contents/content/.laughing-octo-spork"
        file_route = f"{dir_route}/gcp-token"
        for mkdir_status in (201, 409):
            with FakeUpstreamServer() as srv:
                file_calls = [0]

                def _put_file(
                    req: http.server.BaseHTTPRequestHandler,
                    _raw: bytes,
                    calls: list[int] = file_calls,
                ) -> None:
                    calls[0] += 1
                    status = 404 if calls[0] == 1 else 201
                    req.send_response(status)
                    req.send_header("Content-Type", "application/json")
                    req.send_header("Content-Length", "2")
                    req.end_headers()
                    req.wfile.write(b"{}")

                srv.add_route("PUT", file_route, _put_file)
                srv.add_json_route("PUT", dir_route, mkdir_status, {})
                verified = contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-1",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.dir-tok",
                    sc,
                )
                self.assertFalse(verified)
                self.assertEqual(len(srv.requests), 3)
                self.assertEqual(srv.requests[1][1], dir_route)
                hdrs = srv.requests[1][2]
                body = json.loads(srv.requests[1][3].decode("utf-8"))
                self.assertEqual(hdrs["x-colab-runtime-proxy-token"], "ptok-1")
                self.assertEqual(body, {"type": "directory"})
                file_hdrs = srv.requests[2][2]
                file_body = json.loads(srv.requests[2][3].decode("utf-8"))
                self.assertEqual(
                    file_hdrs["x-colab-runtime-proxy-token"], "ptok-1"
                )
                self.assertEqual(
                    file_body,
                    {
                        "type": "file",
                        "format": "text",
                        "content": "ya29.dir-tok",
                    },
                )

    def test_put_file_raw_token_and_mode_verified_false(self) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                201,
                {},
            )
            verified = contents_api.ensure_dir_and_put_file(
                srv.url,
                "proxy-secret-xyz",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.raw-token-value",
                sc,
            )
            self.assertFalse(verified)
            hdrs = srv.requests[0][2]
            self.assertEqual(
                hdrs["x-colab-runtime-proxy-token"], "proxy-secret-xyz"
            )
            body = json.loads(srv.requests[0][3].decode("utf-8"))
            self.assertEqual(body["type"], "file")
            self.assertEqual(body["format"], "text")
            self.assertEqual(body["content"], "ya29.raw-token-value")

    def test_error_mapping_does_not_leak_secrets(self) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            for code, cls in (
                (401, "token_expired"),
                (403, "policy_rejected"),
                (404, "runtime_not_found"),
                (500, "upstream_error"),
            ):
                srv.add_json_route(
                    "PUT",
                    "/api/contents/content/.laughing-octo-spork/github-token",
                    code,
                    {"secret": "ghs_leakme"},
                )
                srv.add_json_route(
                    "PUT",
                    "/api/contents/content/.laughing-octo-spork",
                    code,
                    {"secret": "ghs_leakme"},
                )
                with self.assertRaises(BrokerError) as ctx:
                    contents_api.ensure_dir_and_put_file(
                        srv.url,
                        "proxy-secret-xyz",
                        "content/.laughing-octo-spork",
                        "content/.laughing-octo-spork/github-token",
                        "ghs_leakme",
                        sc,
                    )
                self.assertEqual(ctx.exception.error_class, cls)
                self.assertNotIn("ghs_leakme", ctx.exception.message)
                self.assertNotIn("proxy-secret-xyz", ctx.exception.message)
                if code == 401:
                    self.assertIn("proxy token expired", ctx.exception.message)
                elif code == 404:
                    self.assertIn("not found", ctx.exception.message)

    def test_timeout_scrubbing_and_unsupported_scheme(self) -> None:
        sc = SecretScrubber()
        sc.register_secret("super-secret-proxy-tok")
        with self.assertRaises(BrokerError) as s_ctx:
            contents_api.ensure_dir_and_put_file(
                "ftp://example.invalid",
                "ptok",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.tok",
                sc,
            )
        self.assertEqual(s_ctx.exception.error_class, "upstream_error")

        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "timed out with super-secret-proxy-tok"
        )
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=fake_conn,
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "super-secret-proxy-tok",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.tok",
                    sc,
                )
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("super-secret-proxy-tok", t_ctx.exception.message)
        fake_conn.sock.settimeout.assert_called_once_with(
            contents_api.READ_TIMEOUT_S
        )
        fake_conn.close.assert_called_once()

    def test_ensure_dir_and_put_file_warm_single_request_and_conn(
        self,
    ) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                201,
                {},
            )
            with mock.patch(
                "laughing_octo_spork.contents_api.open_host_connection",
                wraps=open_host_connection,
            ) as open_spy:
                verified = contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-warm",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.warm-tok",
                    sc,
                )
            self.assertFalse(verified)
            self.assertEqual(open_spy.call_count, 1)
            self.assertEqual(len(srv.requests), 1)
            self.assertEqual(
                srv.requests[0][1],
                "/api/contents/content/.laughing-octo-spork/gcp-token",
            )

    def test_ensure_dir_and_put_file_cold_404_reuses_connection(self) -> None:
        sc = SecretScrubber()
        dir_created = [False]
        client_ports: list[int] = []

        with FakeUpstreamServer(keep_alive=True) as srv:
            def _put_file(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(req.client_address[1])
                status = 201 if dir_created[0] else 404
                body = b"{}"
                req.send_response(status)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            def _put_dir(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(req.client_address[1])
                dir_created[0] = True
                body = b"{}"
                req.send_response(201)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                _put_file,
            )
            srv.add_route(
                "PUT", "/api/contents/content/.laughing-octo-spork", _put_dir
            )
            with mock.patch(
                "laughing_octo_spork.contents_api.open_host_connection",
                wraps=open_host_connection,
            ) as open_spy:
                verified = contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-cold",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.cold-tok",
                    sc,
                )
            self.assertFalse(verified)
            self.assertEqual(open_spy.call_count, 1)
            self.assertEqual(len(srv.requests), 3)
            self.assertEqual(len(set(client_ports)), 1)

    def test_ensure_dir_and_put_file_cold_500_recovers_and_real_500_raises(
        self,
    ) -> None:
        sc = SecretScrubber()
        dir_created = [False]
        client_ports: list[int] = []

        with FakeUpstreamServer(keep_alive=True) as srv:
            def _put_file_recover(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(req.client_address[1])
                status = 201 if dir_created[0] else 500
                body = b"{}"
                req.send_response(status)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            def _put_dir_ok(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(req.client_address[1])
                dir_created[0] = True
                body = b"{}"
                req.send_response(201)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            file_route = (
                "/api/contents/content/.laughing-octo-spork/gcp-token"
            )
            dir_route = "/api/contents/content/.laughing-octo-spork"
            srv.add_route("PUT", file_route, _put_file_recover)
            srv.add_route("PUT", dir_route, _put_dir_ok)
            with mock.patch(
                "laughing_octo_spork.contents_api.open_host_connection",
                wraps=open_host_connection,
            ) as open_spy:
                verified = contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-cold500",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.cold500-tok",
                    sc,
                )
            self.assertFalse(verified)
            self.assertEqual(open_spy.call_count, 1)
            self.assertEqual(len(srv.requests), 3)
            self.assertEqual(len(set(client_ports)), 1)

            # Persistent 500 on retry after mkdir 409 still raises.
            srv.add_json_route("PUT", file_route, 500, {})
            srv.add_json_route("PUT", dir_route, 409, {})
            with self.assertRaises(BrokerError) as retry_ctx:
                contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-persist500",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.persist500-tok",
                    sc,
                )
            self.assertEqual(retry_ctx.exception.error_class, "upstream_error")
            self.assertEqual(retry_ctx.exception.http_status, 500)

            # 500 from mkdir itself also raises.
            srv.add_json_route("PUT", file_route, 500, {})
            srv.add_json_route("PUT", dir_route, 500, {})
            with self.assertRaises(BrokerError) as mkdir_ctx:
                contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-mkdir500",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.mkdir500-tok",
                    sc,
                )
            self.assertEqual(mkdir_ctx.exception.error_class, "upstream_error")
            self.assertEqual(mkdir_ctx.exception.http_status, 500)

    def test_ensure_dir_and_put_file_reconnects_on_close_and_reset(
        self,
    ) -> None:
        sc = SecretScrubber()
        dir_created = [False]
        with FakeUpstreamServer() as srv:
            def _put_file(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                status = 201 if dir_created[0] else 404
                body = b"{}"
                req.send_response(status)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(body)

            def _put_dir(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                dir_created[0] = True
                body = b"{}"
                req.send_response(201)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(body)

            srv.add_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/github-token",
                _put_file,
            )
            srv.add_route(
                "PUT", "/api/contents/content/.laughing-octo-spork", _put_dir
            )
            with mock.patch(
                "laughing_octo_spork.contents_api.open_host_connection",
                wraps=open_host_connection,
            ) as open_spy:
                verified = contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-close",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/github-token",
                    "ghs_tok_close",
                    sc,
                )
            self.assertFalse(verified)
            self.assertEqual(open_spy.call_count, 3)

        # Simulate silent socket reset between keep-alive requests.
        c1 = mock.MagicMock()
        c2 = mock.MagicMock()
        r1 = mock.MagicMock(status=404, will_close=False)
        r1.read.return_value = b"{}"
        r2 = mock.MagicMock(status=201, will_close=False)
        r2.read.return_value = b"{}"
        r3 = mock.MagicMock(status=201, will_close=False)
        r3.read.return_value = b"{}"
        c1.getresponse.side_effect = [
            r1,
            http.client.RemoteDisconnected("closed"),
        ]
        c2.getresponse.side_effect = [r2, r3]
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            side_effect=[c1, c2],
        ):
            verified2 = contents_api.ensure_dir_and_put_file(
                "http://127.0.0.1:9999",
                "ptok-reset",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.reset-tok",
                sc,
            )
        self.assertFalse(verified2)
        c1.close.assert_called()
        c2.close.assert_not_called()
        contents_api.close_contents_pool()
        c2.close.assert_called_once()

    def test_ensure_dir_and_put_file_dead_runtime_404_scrubs_secrets(
        self,
    ) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                404,
                {"err": "ya29.dead-secret"},
            )
            srv.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork",
                404,
                {"err": "ptok-dead-secret"},
            )
            with self.assertRaises(BrokerError) as ctx:
                contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-dead-secret",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.dead-secret",
                    sc,
                )
        self.assertEqual(ctx.exception.error_class, "runtime_not_found")
        self.assertNotIn("ya29.dead-secret", ctx.exception.message)
        self.assertNotIn("ptok-dead-secret", ctx.exception.message)

    def test_ensure_dir_and_put_file_closes_replacement_on_reconnect_error(
        self,
    ) -> None:
        sc = SecretScrubber()

        # Branch 1: non-reusable first response (will_close=True), then
        # replacement connection fails during _send_put.
        c1 = mock.MagicMock()
        c2 = mock.MagicMock()
        r1 = mock.MagicMock(status=404, will_close=True)
        r1.read.return_value = b"{}"
        c1.getresponse.return_value = r1
        c2.getresponse.side_effect = ConnectionResetError(
            "reset ptok-leak-1 ya29.tok-leak-1"
        )
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            side_effect=[c1, c2],
        ):
            with self.assertRaises(BrokerError) as ctx1:
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "ptok-leak-1",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.tok-leak-1",
                    sc,
                )
        self.assertEqual(ctx1.exception.error_class, "upstream_error")
        self.assertNotIn("ptok-leak-1", ctx1.exception.message)
        self.assertNotIn("ya29.tok-leak-1", ctx1.exception.message)
        c1.close.assert_called()
        c2.close.assert_called_once()

        # Branch 2: reusable first response, stale-socket retry opens a
        # replacement connection which also fails during _send_put.
        c3 = mock.MagicMock()
        c4 = mock.MagicMock()
        r3 = mock.MagicMock(status=404, will_close=False)
        r3.read.return_value = b"{}"
        c3.getresponse.side_effect = [
            r3,
            http.client.RemoteDisconnected("stale"),
        ]
        c4.getresponse.side_effect = BrokenPipeError(
            "broken ptok-leak-2 ghs_tok-leak-2"
        )
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            side_effect=[c3, c4],
        ):
            with self.assertRaises(BrokerError) as ctx2:
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "ptok-leak-2",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/github-token",
                    "ghs_tok-leak-2",
                    sc,
                )
        self.assertEqual(ctx2.exception.error_class, "upstream_error")
        self.assertNotIn("ptok-leak-2", ctx2.exception.message)
        self.assertNotIn("ghs_tok-leak-2", ctx2.exception.message)
        c3.close.assert_called()
        c4.close.assert_called_once()
        self.assertEqual(len(contents_api._CONTENTS_POOL), 0)

    def test_cross_call_keep_alive_pooling_and_close_eviction(self) -> None:
        sc = SecretScrubber()
        client_ports: list[int] = []
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _put_ok(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                body = b"{}"
                req.send_response(201)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                _put_ok,
            )
            for _ in range(3):
                contents_api.ensure_dir_and_put_file(
                    srv.url,
                    "ptok-pool",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.pool-tok",
                    sc,
                )
            self.assertEqual(len(client_ports), 3)
            self.assertEqual(len(set(client_ports)), 1)
            self.assertEqual(len(contents_api._CONTENTS_POOL), 1)
            contents_api.close_contents_pool()
            self.assertEqual(len(contents_api._CONTENTS_POOL), 0)

        # Connection: close response is not pooled.
        with FakeUpstreamServer(keep_alive=False) as srv:
            srv.add_json_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                201,
                {},
            )
            contents_api.ensure_dir_and_put_file(
                srv.url,
                "ptok-close",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.close-tok",
                sc,
            )
            self.assertEqual(len(contents_api._CONTENTS_POOL), 0)

    def test_stale_bad_status_line_retries_and_resp_closed_on_error(
        self,
    ) -> None:
        sc = SecretScrubber()
        key = ("http", "127.0.0.1", 9999)
        stale_conn = mock.MagicMock()
        stale_conn.sock = mock.MagicMock()
        stale_conn.getresponse.side_effect = http.client.BadStatusLine("")
        fresh_conn = mock.MagicMock()
        fresh_conn.sock = mock.MagicMock()
        fresh_resp = mock.MagicMock(status=201, will_close=True)
        fresh_resp.read.return_value = b"{}"
        fresh_resp.getheader.return_value = "close"
        fresh_conn.getresponse.return_value = fresh_resp
        contents_api._CONTENTS_POOL.release(key, stale_conn, True)
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=fresh_conn,
        ) as open_spy:
            contents_api.ensure_dir_and_put_file(
                "http://127.0.0.1:9999",
                "ptok-bsl",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.bsl",
                sc,
            )
        open_spy.assert_called_once()
        stale_conn.close.assert_called_once()
        fresh_resp.close.assert_called_once()

        # Response is closed in finally even when read() raises.
        err_conn = mock.MagicMock()
        err_conn.sock = mock.MagicMock()
        err_resp = mock.MagicMock(status=201, will_close=False)
        err_resp.read.side_effect = OSError("boom")
        err_conn.getresponse.return_value = err_resp
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=err_conn,
        ):
            with self.assertRaises(BrokerError) as ctx:
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "ptok-err",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.err",
                    sc,
                )
        self.assertEqual(ctx.exception.error_class, "upstream_error")
        err_resp.close.assert_called_once()
        err_conn.close.assert_called_once()

    def test_ssl_eof_error_stale_retry_and_boundaries(self) -> None:
        sc = SecretScrubber()
        key = ("https", "rt.example", 443)

        # Reused pooled socket raising ssl.SSLEOFError retries once.
        stale_conn = mock.MagicMock()
        stale_conn.sock = mock.MagicMock()
        stale_conn.getresponse.side_effect = ssl.SSLEOFError("EOF occurred")
        fresh_conn = mock.MagicMock()
        fresh_conn.sock = mock.MagicMock()
        fresh_resp = mock.MagicMock(status=201, will_close=True)
        fresh_resp.read.return_value = b"{}"
        fresh_resp.getheader.return_value = "close"
        fresh_conn.getresponse.return_value = fresh_resp
        contents_api._CONTENTS_POOL.release(key, stale_conn, True)
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=fresh_conn,
        ) as open_spy:
            verified = contents_api.ensure_dir_and_put_file(
                "https://rt.example",
                "ptok-eof",
                "content/.laughing-octo-spork",
                "content/.laughing-octo-spork/gcp-token",
                "ya29.eof",
                sc,
            )
        self.assertFalse(verified)
        open_spy.assert_called_once()
        stale_conn.close.assert_called_once()
        fresh_resp.close.assert_called_once()

        # Fresh socket raising ssl.SSLEOFError must NOT retry.
        fresh_fail = mock.MagicMock()
        fresh_fail.sock = mock.MagicMock()
        fresh_fail.getresponse.side_effect = ssl.SSLEOFError("fresh EOF")
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=fresh_fail,
        ) as open_fresh:
            with self.assertRaises(BrokerError) as fresh_ctx:
                contents_api.ensure_dir_and_put_file(
                    "https://rt.example",
                    "ptok-eof-fresh",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.eof-fresh",
                    sc,
                )
        self.assertEqual(fresh_ctx.exception.error_class, "upstream_error")
        open_fresh.assert_called_once()
        fresh_fail.close.assert_called_once()

        # Aborted pool must NOT retry ssl.SSLEOFError on a reused socket.
        aborted_conn = mock.MagicMock()
        aborted_conn.sock = mock.MagicMock()

        def _abort_then_eof() -> None:
            contents_api.abort_contents_connections()
            raise ssl.SSLEOFError("aborted EOF")

        aborted_conn.getresponse.side_effect = _abort_then_eof
        contents_api._CONTENTS_POOL.release(key, aborted_conn, True)
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection"
        ) as open_aborted:
            with self.assertRaises(BrokerError) as abort_ctx:
                contents_api.ensure_dir_and_put_file(
                    "https://rt.example",
                    "ptok-eof-abort",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.eof-abort",
                    sc,
                )
        self.assertEqual(abort_ctx.exception.error_class, "upstream_error")
        open_aborted.assert_not_called()
        aborted_conn.close.assert_called_once()

    def test_abort_contents_connections_unblocks_and_suppresses_retry(
        self,
    ) -> None:
        sc = SecretScrubber()
        entered = threading.Event()
        calls = [0]
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _hang(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                calls[0] += 1
                entered.set()
                srv.shutdown_event.wait(timeout=10.0)

            srv.add_route(
                "PUT",
                "/api/contents/content/.laughing-octo-spork/gcp-token",
                _hang,
            )
            err_holder: list[BrokerError] = []

            def _worker() -> None:
                try:
                    contents_api.ensure_dir_and_put_file(
                        srv.url,
                        "ptok-hang",
                        "content/.laughing-octo-spork",
                        "content/.laughing-octo-spork/gcp-token",
                        "ya29.hang",
                        sc,
                    )
                except BrokerError as exc:
                    err_holder.append(exc)

            th = threading.Thread(target=_worker)
            th.start()
            try:
                self.assertTrue(entered.wait(timeout=3.0))
                t0 = time.monotonic()
                contents_api.abort_contents_connections()
                th.join(timeout=3.0)
                self.assertFalse(th.is_alive())
                self.assertLess(time.monotonic() - t0, 2.0)
            finally:
                srv.shutdown_event.set()
                th.join(timeout=3.0)
        self.assertEqual(calls[0], 1)
        self.assertEqual(len(err_holder), 1)
        self.assertEqual(err_holder[0].error_class, "upstream_error")

    def test_ensure_dir_and_put_file_timeout_recovery_mkdir_and_retry(
        self,
    ) -> None:
        sc = SecretScrubber()
        for timeout_phase in ("mkdir", "retry_put"):
            contents_api.close_contents_pool()
            dir_created = [False]
            file_calls = [0]
            dir_calls = [0]
            release_hang = threading.Event()
            with FakeUpstreamServer(keep_alive=True) as srv:
                def _send_json(
                    req: http.server.BaseHTTPRequestHandler, status: int
                ) -> None:
                    body = b"{}"
                    req.send_response(status)
                    req.send_header("Content-Type", "application/json")
                    req.send_header("Content-Length", str(len(body)))
                    req.end_headers()
                    req.wfile.write(body)

                def _put_file(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    file_calls[0] += 1
                    if not dir_created[0]:
                        _send_json(req, 404)
                        return
                    if timeout_phase == "retry_put" and file_calls[0] == 2:
                        release_hang.wait(timeout=3.0)
                        return
                    _send_json(req, 201)

                def _put_dir(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    dir_calls[0] += 1
                    if timeout_phase == "mkdir" and dir_calls[0] == 1:
                        release_hang.wait(timeout=3.0)
                        return
                    dir_created[0] = True
                    _send_json(req, 201)

                srv.add_route(
                    "PUT",
                    "/api/contents/content/.laughing-octo-spork/gcp-token",
                    _put_file,
                )
                srv.add_route(
                    "PUT",
                    "/api/contents/content/.laughing-octo-spork",
                    _put_dir,
                )
                try:
                    with mock.patch.object(
                        contents_api, "READ_TIMEOUT_S", 0.15
                    ):
                        with self.assertRaises(BrokerError) as t_ctx:
                            contents_api.ensure_dir_and_put_file(
                                srv.url,
                                "ptok-timeout",
                                "content/.laughing-octo-spork",
                                "content/.laughing-octo-spork/gcp-token",
                                "ya29.timeout-tok",
                                sc,
                            )
                    self.assertEqual(
                        t_ctx.exception.error_class, "upstream_timeout"
                    )
                    self.assertEqual(len(contents_api._CONTENTS_POOL), 0)

                    # Subsequent call recovers cleanly on a fresh connection.
                    verified = contents_api.ensure_dir_and_put_file(
                        srv.url,
                        "ptok-timeout",
                        "content/.laughing-octo-spork",
                        "content/.laughing-octo-spork/gcp-token",
                        "ya29.timeout-tok",
                        sc,
                    )
                    self.assertFalse(verified)
                finally:
                    release_hang.set()

    def test_put_on_conn_abort_message_has_single_prefix(self) -> None:
        sc = SecretScrubber()
        c1 = mock.MagicMock()
        r1 = mock.MagicMock(status=404, will_close=True)
        r1.read.return_value = b"{}"

        def _abort_on_first_resp() -> mock.MagicMock:
            contents_api.abort_contents_connections()
            return r1

        c1.getresponse.side_effect = _abort_on_first_resp
        with mock.patch(
            "laughing_octo_spork.contents_api.open_host_connection",
            return_value=c1,
        ):
            with self.assertRaises(BrokerError) as ctx:
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "ptok-abort",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.abort-tok",
                    sc,
                )
        self.assertEqual(ctx.exception.error_class, "upstream_error")
        self.assertEqual(
            ctx.exception.message, "Contents API error: connection aborted"
        )

    def test_encode_target_rejects_traversal_and_control_chars(self) -> None:
        for bad in ("", "/", "a/../b", "a/./b", "a//b", "a/\x00b", "a/\nb"):
            with self.assertRaises(BrokerError) as ctx:
                contents_api._encode_target("", bad)
            self.assertEqual(ctx.exception.error_class, "policy_rejected")

    def test_reconnect_failure_releases_old_conn_only_once(self) -> None:
        sc = SecretScrubber()
        old_conn = mock.MagicMock(spec=http.client.HTTPConnection)
        released: list[http.client.HTTPConnection] = []

        def _track_release(
            _key: object, conn: http.client.HTTPConnection, _reusable: bool
        ) -> None:
            released.append(conn)

        with (
            mock.patch.object(
                contents_api,
                "_acquire_conn",
                return_value=(old_conn, True),
            ),
            mock.patch.object(
                contents_api,
                "_send_put",
                side_effect=http.client.RemoteDisconnected("gone"),
            ),
            mock.patch.object(
                contents_api,
                "_open_connected",
                side_effect=OSError("reconnect failed"),
            ),
            mock.patch.object(
                contents_api,
                "_release_conn",
                side_effect=_track_release,
            ),
        ):
            with self.assertRaises(BrokerError):
                contents_api.ensure_dir_and_put_file(
                    "http://127.0.0.1:9999",
                    "ptok-once",
                    "content/.laughing-octo-spork",
                    "content/.laughing-octo-spork/gcp-token",
                    "ya29.once-tok",
                    sc,
                )
        self.assertEqual(released, [old_conn])

    def test_malformed_and_hostless_urls_fail_closed_without_dialing(
        self,
    ) -> None:
        bad_urls = (
            "https://[::1/path",
            "https://rt.example:99999",
            "https://rt.example:notaport",
            "https://",
            "https:///path",
        )
        for bad_url in bad_urls:
            sc = SecretScrubber()
            proxy_tok = f"proxy-secret-{bad_url}"
            with (
                mock.patch(
                    "laughing_octo_spork.contents_api.open_host_connection"
                ) as open_mock,
                mock.patch("socket.create_connection") as dial_mock,
            ):
                with self.assertRaises(BrokerError) as e_ctx:
                    contents_api.ensure_dir_and_put_file(
                        bad_url,
                        proxy_tok,
                        "content/.laughing-octo-spork",
                        "content/.laughing-octo-spork/gcp-token",
                        "ya29.tok-value",
                        sc,
                    )
                self.assertEqual(e_ctx.exception.error_class, "upstream_error")
                if bad_url in ("https://", "https:///path"):
                    self.assertEqual(
                        e_ctx.exception.message, "invalid URL: missing host"
                    )
                open_mock.assert_not_called()
                dial_mock.assert_not_called()
            self.assertNotIn(proxy_tok, sc.scrub_text(proxy_tok))
