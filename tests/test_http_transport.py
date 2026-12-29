"""Unit tests for colab_mcp.http_transport."""

from __future__ import annotations

import http.client
import ssl
import threading
import unittest
from unittest import mock

from colab_mcp import http_transport
from colab_mcp.config import BrokerError


class TestHttpTransport(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_ctx = http_transport._DEFAULT_SSL_CONTEXT
        http_transport._DEFAULT_SSL_CONTEXT = None

    def tearDown(self) -> None:
        http_transport._DEFAULT_SSL_CONTEXT = self._orig_ctx

    def test_default_ssl_context_cached_repeated_and_concurrent(self) -> None:
        real_ctx = ssl.create_default_context()
        with mock.patch(
            "colab_mcp.http_transport.ssl.create_default_context",
            return_value=real_ctx,
        ) as create_mock:
            contexts: list[ssl.SSLContext] = []
            lock = threading.Lock()
            barrier = threading.Barrier(6)

            def _worker() -> None:
                barrier.wait()
                conn, _ = http_transport.open_connection(
                    "https://example.invalid/mcp", 5.0
                )
                assert isinstance(conn, http.client.HTTPSConnection)
                ctx = getattr(conn, "_context")
                assert isinstance(ctx, ssl.SSLContext)
                with lock:
                    contexts.append(ctx)

            threads = [threading.Thread(target=_worker) for _ in range(6)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)

            conn2 = http_transport.open_host_connection(
                "https", "example.invalid", 443, 5.0
            )
            assert isinstance(conn2, http.client.HTTPSConnection)
            ctx2 = getattr(conn2, "_context")
            assert isinstance(ctx2, ssl.SSLContext)
            contexts.append(ctx2)

        self.assertEqual(create_mock.call_count, 1)
        self.assertEqual(len(contexts), 7)
        for ctx in contexts:
            self.assertIs(ctx, real_ctx)
        self.assertEqual(real_ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(real_ctx.check_hostname)

    def test_ssl_context_override_http_and_invalid_scheme(self) -> None:
        custom_ctx = ssl.create_default_context()
        conn, path = http_transport.open_connection(
            "https://example.invalid:8443/v1?x=1",
            10.0,
            ssl_context=custom_ctx,
        )
        assert isinstance(conn, http.client.HTTPSConnection)
        self.assertIs(getattr(conn, "_context"), custom_ctx)
        self.assertEqual(path, "/v1?x=1")

        plain = http_transport.open_host_connection(
            "http", "127.0.0.1", 8080, 5.0
        )
        self.assertIs(type(plain), http.client.HTTPConnection)

        with self.assertRaises(BrokerError) as ctx:
            http_transport.open_connection(
                "ftp://example.invalid/a",
                5.0,
                scheme_error_class="auth_error",
                scheme_label="URL scheme",
            )
        self.assertEqual(ctx.exception.error_class, "auth_error")
        self.assertIn("URL scheme", ctx.exception.message)

    def test_read_bounded_enforces_length_and_stream_cap(self) -> None:
        ok_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        ok_resp.length = 4
        ok_resp.read.return_value = b"1234"
        self.assertEqual(
            http_transport.read_bounded(ok_resp, 4, "test"), b"1234"
        )
        ok_resp.read.assert_called_once_with(5)

        len_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        len_resp.length = 100
        with self.assertRaises(BrokerError) as l_ctx:
            http_transport.read_bounded(len_resp, 10, "test")
        self.assertEqual(l_ctx.exception.error_class, "upstream_error")
        len_resp.read.assert_not_called()

        chunked_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        chunked_resp.length = None
        chunked_resp.read.return_value = b"x" * 11
        with self.assertRaises(BrokerError) as c_ctx:
            http_transport.read_bounded(chunked_resp, 10, "test")
        self.assertEqual(c_ctx.exception.error_class, "upstream_error")
        chunked_resp.read.assert_called_once_with(11)
