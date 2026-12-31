"""Unit tests for laughing_octo_spork.http_transport."""

from __future__ import annotations

import http.client
import selectors
import socket
import ssl
import threading
import time
import unittest
from unittest import mock

from laughing_octo_spork import http_transport
from laughing_octo_spork.config import BrokerError


class TestHttpTransport(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_ctx = http_transport._DEFAULT_SSL_CONTEXT
        http_transport._DEFAULT_SSL_CONTEXT = None

    def tearDown(self) -> None:
        http_transport._DEFAULT_SSL_CONTEXT = self._orig_ctx

    def test_default_ssl_context_cached_repeated_and_concurrent(self) -> None:
        real_ctx = ssl.create_default_context()
        with mock.patch(
            "laughing_octo_spork.http_transport.ssl.create_default_context",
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

    def test_read_bounded_rejects_truncated_content_length(self) -> None:
        empty_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        empty_resp.length = 0
        empty_resp.read.return_value = b""
        self.assertEqual(
            http_transport.read_bounded(empty_resp, 10, "test"), b""
        )

        unset_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        unset_resp.length = None
        unset_resp.read.return_value = b"ok"
        self.assertEqual(
            http_transport.read_bounded(unset_resp, 10, "test"), b"ok"
        )

        short_resp = mock.MagicMock(spec=http.client.HTTPResponse)
        short_resp.length = 10
        short_resp.read.return_value = b"1234"
        with self.assertRaises(BrokerError) as s_ctx:
            http_transport.read_bounded(short_resp, 100, "test")
        self.assertEqual(s_ctx.exception.error_class, "upstream_error")
        self.assertIn("test", s_ctx.exception.message)
        self.assertIn("10", s_ctx.exception.message)
        self.assertIn("4", s_ctx.exception.message)

        partial_sse = b'data: {"partial":"frame"}\n\n\r\n'
        self.assertEqual(len(partial_sse), 29)
        for payload in (b"", partial_sse):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            port = srv.getsockname()[1]
            srv.listen(1)

            def _serve(
                body: bytes = payload, sock: socket.socket = srv
            ) -> None:
                client, _ = sock.accept()
                try:
                    client.recv(4096)
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Length: 500\r\n\r\n" + body
                    )
                finally:
                    client.close()

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("GET", "/")
                resp = conn.getresponse()
                try:
                    with self.assertRaises(BrokerError) as t_ctx:
                        http_transport.read_bounded(resp, 1024, "loopback")
                    self.assertEqual(
                        t_ctx.exception.error_class, "upstream_error"
                    )
                    self.assertIn("loopback", t_ctx.exception.message)
                    self.assertIn("500", t_ctx.exception.message)
                    self.assertIn(
                        str(len(payload)), t_ctx.exception.message
                    )
                finally:
                    resp.close()
            finally:
                conn.close()
                th.join(timeout=5.0)
                srv.close()

    def test_is_connection_alive_tcp_tls_and_mock(self) -> None:
        # Mock or non-socket object passes through as alive.
        mock_conn = mock.MagicMock()
        mock_conn.sock = mock.MagicMock()
        self.assertTrue(http_transport.is_connection_alive(mock_conn))

        # Missing socket is dead.
        none_conn = mock.MagicMock()
        none_conn.sock = None
        self.assertFalse(http_transport.is_connection_alive(none_conn))

        # Plain TCP socketpair: healthy -> peer FIN -> closed fd.
        s1, s2 = socket.socketpair()
        try:
            conn = mock.MagicMock()
            conn.sock = s1
            self.assertTrue(http_transport.is_connection_alive(conn))
            s2.close()
            self.assertFalse(http_transport.is_connection_alive(conn))
            s1.close()
            self.assertFalse(http_transport.is_connection_alive(conn))
        finally:
            s1.close()
            s2.close()

        # SSLSocket with buffered unread data (pending() > 0) is not clean.
        tls_sock = mock.MagicMock(spec=ssl.SSLSocket)
        tls_sock.fileno.return_value = 3
        tls_sock.pending.return_value = 1
        tls_conn = mock.MagicMock()
        tls_conn.sock = tls_sock
        self.assertFalse(http_transport.is_connection_alive(tls_conn))

    def test_http_connection_pool_liveness_abort_and_reject_after_close(
        self,
    ) -> None:
        now = [100.0]
        pool = http_transport.HttpConnectionPool(
            max_per_host=2,
            max_hosts=2,
            idle_ttl_s=60.0,
            clock=lambda: now[0],
        )
        key = ("http", "127.0.0.1", 8080)

        # Pre-checkout liveness probe discards dead socket and returns live one.
        s_live1, s_live2 = socket.socketpair()
        s_dead1, s_dead2 = socket.socketpair()
        try:
            live_conn = mock.MagicMock()
            live_conn.sock = s_live1
            dead_conn = mock.MagicMock()
            dead_conn.sock = s_dead1
            pool.release(key, live_conn, True)
            pool.release(key, dead_conn, True)
            self.assertEqual(len(pool), 2)
            s_dead2.close()  # peer sends FIN
            got = pool.acquire(key)
            self.assertIs(got, live_conn)
            dead_conn.close.assert_called_once()
            self.assertEqual(len(pool), 0)
        finally:
            s_live1.close()
            s_live2.close()
            s_dead1.close()
            s_dead2.close()

        # Active tracking + abort_active bumps generation and aborts sockets.
        active_conn = mock.MagicMock()
        active_sock = mock.MagicMock()
        active_conn.sock = active_sock
        gen = pool.abort_generation
        pool.register_active(active_conn)
        self.assertFalse(pool.was_aborted(gen))
        pool.abort_active()
        self.assertTrue(pool.was_aborted(gen))
        active_sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        active_conn.close.assert_not_called()

        # reject_after_close=True rejects releases and returns None on acquire.
        closed_pool = http_transport.HttpConnectionPool(
            reject_after_close=True,
        )
        c1 = mock.MagicMock()
        c1.sock = mock.MagicMock()
        closed_pool.release(key, c1, True)
        self.assertEqual(len(closed_pool), 1)
        closed_pool.close()
        self.assertTrue(closed_pool.is_closed)
        c1.close.assert_called_once()
        c2 = mock.MagicMock()
        c2.sock = mock.MagicMock()
        closed_pool.release(key, c2, True)
        c2.close.assert_called_once()
        with self.assertRaises(BrokerError) as err_ctx:
            closed_pool.acquire(key)
        self.assertEqual(err_ctx.exception.error_class, "server_shutdown")

    def test_is_connection_alive_and_release_reject_non_idle_http_conn(
        self,
    ) -> None:
        cs_req_sent = getattr(http.client, "_CS_REQ_SENT")
        cs_idle = getattr(http.client, "_CS_IDLE")
        s1, s2 = socket.socketpair()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 8080)
            conn.sock = s1
            self.assertTrue(http_transport.is_connection_alive(conn))

            # Non-idle HTTPConnection (e.g. timed-out _CS_REQ_SENT) is rejected.
            setattr(conn, "_HTTPConnection__state", cs_req_sent)
            self.assertFalse(http_transport.is_connection_alive(conn))

            # Reset to idle, then attach an open unread response.
            setattr(conn, "_HTTPConnection__state", cs_idle)
            open_resp = mock.MagicMock()
            open_resp.isclosed.return_value = False
            setattr(conn, "_HTTPConnection__response", open_resp)
            self.assertFalse(http_transport.is_connection_alive(conn))

            # Closed response on an idle connection is healthy again.
            open_resp.isclosed.return_value = True
            self.assertTrue(http_transport.is_connection_alive(conn))
        finally:
            s1.close()
            s2.close()

        # HttpConnectionPool.release rejects non-idle HTTPConnection and
        # closes it immediately without pooling.
        s3, s4 = socket.socketpair()
        try:
            pool = http_transport.HttpConnectionPool()
            key = ("http", "127.0.0.1", 8080)
            dirty = http.client.HTTPConnection("127.0.0.1", 8080)
            dirty.sock = s3
            setattr(dirty, "_HTTPConnection__state", cs_req_sent)
            pool.release(key, dirty, True)
            self.assertEqual(len(pool), 0)
            self.assertIsNone(dirty.sock)
        finally:
            s3.close()
            s4.close()

    def test_release_does_not_pool_socket_aborted_during_liveness_probe(
        self,
    ) -> None:
        s1, s2 = socket.socketpair()
        try:
            pool = http_transport.HttpConnectionPool()
            key = ("http", "127.0.0.1", 8080)
            conn = http.client.HTTPConnection("127.0.0.1", 8080)
            conn.sock = s1
            pool.register_active(conn)

            orig_alive = http_transport.is_connection_alive

            def _alive_with_concurrent_abort(
                c: http.client.HTTPConnection,
            ) -> bool:
                ok = orig_alive(c)
                pool.abort_active()
                return ok

            with mock.patch.object(
                http_transport,
                "is_connection_alive",
                side_effect=_alive_with_concurrent_abort,
            ):
                pool.release(key, conn, True)
            self.assertEqual(len(pool), 0)
        finally:
            s1.close()
            s2.close()

    def test_pool_close_register_active_and_abort_wakes_selector(
        self,
    ) -> None:
        pool = http_transport.HttpConnectionPool(reject_after_close=True)
        key = ("http", "127.0.0.1", 8080)
        idle_conn = mock.MagicMock()
        idle_conn.sock = mock.MagicMock()
        pool.release(key, idle_conn, True)

        active_conn = mock.MagicMock()
        active_sock = mock.MagicMock()
        active_conn.sock = active_sock
        pool.register_active(active_conn)

        pool.close()
        self.assertTrue(pool.is_closed())
        idle_conn.close.assert_called_once()
        active_sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        active_conn.close.assert_not_called()

        rejected_conn = mock.MagicMock()
        rejected_conn.sock = mock.MagicMock()
        with self.assertRaises(BrokerError) as r_ctx:
            pool.register_active(rejected_conn)
        self.assertEqual(r_ctx.exception.error_class, "server_shutdown")
        rejected_conn.close.assert_called_once()

        # abort_http_conn wakes a blocked DefaultSelector.select() promptly
        # without closing the underlying fd out from under the worker.
        s1, s2 = socket.socketpair()
        sel = selectors.DefaultSelector()
        abort_conn = mock.MagicMock()
        abort_conn.sock = s1
        ready = threading.Event()

        def _trigger_abort() -> None:
            ready.wait(timeout=2.0)
            time.sleep(0.05)
            http_transport.abort_http_conn(abort_conn)

        th = threading.Thread(target=_trigger_abort, daemon=True)
        try:
            sel.register(s1, selectors.EVENT_READ)
            th.start()
            ready.set()
            t0 = time.monotonic()
            events = sel.select(timeout=2.0)
            elapsed = time.monotonic() - t0
            self.assertTrue(events)
            self.assertLess(elapsed, 1.0)
            self.assertGreaterEqual(s1.fileno(), 0)
        finally:
            th.join(timeout=5.0)
            sel.close()
            s1.close()
            s2.close()

    def test_malformed_urls_in_parse_pool_target_and_open_connection(
        self,
    ) -> None:
        from laughing_octo_spork.providers import _common
        from laughing_octo_spork.scrub import SecretScrubber

        for bad_url in (
            "https://[::1/path",
            "https://example.invalid:99999/path",
            "https://example.invalid:notaport/path",
        ):
            self.assertEqual(
                http_transport.parse_pool_target(bad_url), (None, "/")
            )

        self.assertEqual(
            http_transport.parse_pool_target("https:///path"), (None, "/path")
        )

        scrubber = SecretScrubber()
        for bad_url in (
            "https://[::1/path",
            "https://example.invalid:99999/path",
            "https://example.invalid:notaport/path",
            "https://",
            "https:///path",
            "http:///path",
        ):
            with self.assertRaises(BrokerError) as p_ctx:
                http_transport.parse_http_url(
                    bad_url, scheme_error_class="auth_error"
                )
            self.assertEqual(p_ctx.exception.error_class, "auth_error")

            with self.assertRaises(BrokerError) as o_ctx:
                http_transport.open_connection(
                    bad_url, 5.0, scheme_error_class="auth_error"
                )
            self.assertEqual(o_ctx.exception.error_class, "auth_error")

            with self.assertRaises(BrokerError) as r_ctx:
                _common.http_request(
                    "GET",
                    bad_url,
                    headers={},
                    scrubber=scrubber,
                    scheme_error_class="auth_error",
                )
            self.assertEqual(r_ctx.exception.error_class, "auth_error")

    def test_parse_http_url_valid_and_scheme_errors(self) -> None:
        self.assertEqual(
            http_transport.parse_http_url("HTTPS://RT.Example/v1?x=1"),
            ("https", "rt.example", 443, "/v1?x=1"),
        )
        self.assertEqual(
            http_transport.parse_http_url("http://127.0.0.1:8080"),
            ("http", "127.0.0.1", 8080, "/"),
        )
        self.assertEqual(
            http_transport.parse_http_url("https://[::1]/path"),
            ("https", "::1", 443, "/path"),
        )
        with self.assertRaises(BrokerError) as s_ctx:
            http_transport.parse_http_url(
                "ftp://rt.example/path", scheme_label="runtime scheme"
            )
        self.assertEqual(s_ctx.exception.error_class, "upstream_error")
        self.assertIn("runtime scheme", s_ctx.exception.message)
        with self.assertRaises(BrokerError) as h_ctx:
            http_transport.parse_http_url("https:///path")
        self.assertEqual(h_ctx.exception.error_class, "upstream_error")
        self.assertEqual(h_ctx.exception.message, "invalid URL: missing host")
