"""Unit tests for laughing_octo_spork.adc_auth."""

from __future__ import annotations

import gc
import http.server
import json
import sys
import threading
import unittest
import warnings
from typing import Any
from unittest import mock

from laughing_octo_spork import adc_auth
from laughing_octo_spork.adc_auth import MAX_TOKEN_RESPONSE_BYTES, AdcTokenCache
from laughing_octo_spork.config import BrokerError, ColabAdcConfig
from laughing_octo_spork.scrub import SecretScrubber
from laughing_octo_spork.upstream_colab import UpstreamColabClient
from tests.helpers import FakeUpstreamServer, overdeep_json_bytes


def _adc() -> ColabAdcConfig:
    return ColabAdcConfig(
        client_id="cid",
        client_secret="csec",
        refresh_token="rtok",
        quota_project_id="quota-p",
    )


class TestAdcAuth(unittest.TestCase):
    def test_cas_invalidation_preserves_newer_token(self) -> None:
        cache = AdcTokenCache(_adc(), SecretScrubber())
        cache._access_token = "ya29.tok-2"
        cache._expires_at = 5000.0
        cache.invalidate_access_token("ya29.tok-1")
        self.assertEqual(cache._access_token, "ya29.tok-2")
        self.assertEqual(cache._expires_at, 5000.0)
        cache.invalidate_access_token("ya29.tok-2")
        self.assertEqual(cache._access_token, "")
        self.assertEqual(cache._expires_at, 0.0)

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
            cache = AdcTokenCache(
                _adc(),
                scrubber,
                token_url=f"{srv.url}/token",
            )
            results: list[str] = []
            errors: list[Exception] = []

            def _worker() -> None:
                try:
                    results.append(cache.get_access_token())
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            self.assertTrue(started_refresh.wait(timeout=2.0))
            # _token_lock must not be held during network refresh.
            acquired = cache._token_lock.acquire(timeout=1.0)
            self.assertTrue(acquired)
            cache._token_lock.release()
            release_refresh.set()
            for t in threads:
                t.join(timeout=3.0)
            self.assertEqual(errors, [])
            self.assertEqual(refresh_calls[0], 1)
            self.assertEqual(results, ["ya29.coal-1"] * 4)

            # Leader refresh failure must share error across waiters (1 call),
            # emit zero ResourceWarnings, and allow subsequent recovery.
            cache.invalidate_access_token("ya29.coal-1")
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
                    cache.get_access_token()
                except BrokerError as exc:
                    fail_errors.append(exc)

            orig_await = adc_auth._await_refresh_flight
            waiters_lock = threading.Lock()
            waiters_count = 0
            waiters_joined = threading.Event()

            def _tracked_await(flight: adc_auth._RefreshFlight) -> str:
                nonlocal waiters_count
                with waiters_lock:
                    waiters_count += 1
                    if waiters_count == 2:
                        waiters_joined.set()
                return orig_await(flight)

            with (
                warnings.catch_warnings(record=True) as caught,
                mock.patch.object(
                    adc_auth,
                    "_await_refresh_flight",
                    side_effect=_tracked_await,
                ),
            ):
                warnings.simplefilter("always", ResourceWarning)
                fail_threads = [
                    threading.Thread(target=_fail_worker) for _ in range(3)
                ]
                started: list[threading.Thread] = []
                try:
                    for t in fail_threads:
                        t.start()
                        started.append(t)
                    self.assertTrue(fail_started.wait(timeout=2.0))
                    self.assertTrue(waiters_joined.wait(timeout=2.0))
                finally:
                    fail_release.set()
                    for t in started:
                        t.join(timeout=3.0)
                self.assertFalse(any(t.is_alive() for t in fail_threads))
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
            self.assertEqual(cache.get_access_token(), "ya29.recovered")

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
            cache = AdcTokenCache(
                _adc(),
                scrubber,
                token_url=f"{srv.url}/token",
            )
            sys.unraisablehook = _capture_unraisable
            try:
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", ResourceWarning)
                    errors: list[str] = []

                    def _worker() -> None:
                        try:
                            cache.get_access_token()
                        except BrokerError as exc:
                            errors.append(exc.error_class)

                    threads = [
                        threading.Thread(target=_worker) for _ in range(8)
                    ]
                    for th in threads:
                        th.start()
                    for th in threads:
                        th.join(timeout=5.0)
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
            with (
                mock.patch(
                    "laughing_octo_spork.upstream_colab.open_connection"
                ) as open_up,
                mock.patch(
                    "laughing_octo_spork.adc_auth.open_connection"
                ) as open_auth,
            ):
                with self.assertRaises(BrokerError) as acq_ctx:
                    client._acquire_conn()
                self.assertEqual(
                    acq_ctx.exception.error_class, "server_shutdown"
                )
                with self.assertRaises(BrokerError) as tok_ctx:
                    client.get_access_token()
                self.assertEqual(
                    tok_ctx.exception.error_class, "server_shutdown"
                )
                open_up.assert_not_called()
                open_auth.assert_not_called()

        # 3) Oversized ADC token response (> MAX_TOKEN_RESPONSE_BYTES), bad
        # JSON, and invalid expires_in (0, -60, 86401) raise auth_error.
        with FakeUpstreamServer() as srv:
            big = b'{"access_token":"' + (b"a" * MAX_TOKEN_RESPONSE_BYTES)
            big += b'"}'
            srv.add_raw_route("POST", "/token", 200, big)
            cache2 = AdcTokenCache(
                _adc(),
                scrubber,
                token_url=f"{srv.url}/token",
            )
            with self.assertRaises(BrokerError) as big_ctx:
                cache2.get_access_token()
            self.assertEqual(big_ctx.exception.error_class, "auth_error")
            self.assertIn(
                str(MAX_TOKEN_RESPONSE_BYTES), big_ctx.exception.message
            )

            for bad_tok in (
                b"\xff\xfe",
                b"[]",
                b'{"access_token": "ya29.x", "expires_in": true}',
                b'{"access_token": "ya29.x", "expires_in": "bad"}',
            ):
                srv.add_raw_route("POST", "/token", 200, bad_tok)
                with self.assertRaises(BrokerError) as bad_ctx:
                    cache2.get_access_token()
                self.assertEqual(bad_ctx.exception.error_class, "auth_error")

            for bad_exp in (0, -60, 86401):
                srv.add_json_route(
                    "POST",
                    "/token",
                    200,
                    {"access_token": "ya29.badexp", "expires_in": bad_exp},
                )
                with self.assertRaises(BrokerError) as exp_ctx:
                    cache2.get_access_token()
                self.assertEqual(
                    exp_ctx.exception.error_class, "auth_error"
                )
                self.assertIn("expires_in", exp_ctx.exception.message)

    def test_overdeep_oauth2_response_fails_leader_and_waiter(self) -> None:
        over_body = overdeep_json_bytes()
        # Python 3.14 C-stack recursion limit requires >64 KiB JSON nesting.
        response_cap = max(MAX_TOKEN_RESPONSE_BYTES, len(over_body) + 1024)
        scrubber = SecretScrubber()
        entered = threading.Event()
        release = threading.Event()

        def _slow_overdeep(
            req: http.server.BaseHTTPRequestHandler, _raw: bytes
        ) -> None:
            entered.set()
            release.wait(timeout=5)
            req.send_response(200)
            req.send_header("Content-Type", "application/json")
            req.send_header("Content-Length", str(len(over_body)))
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(over_body)

        with FakeUpstreamServer() as srv:
            srv.add_route("POST", "/token", _slow_overdeep)
            cache = AdcTokenCache(
                _adc(),
                scrubber,
                token_url=f"{srv.url}/token",
            )
            errors: list[Exception] = []

            def _call() -> None:
                try:
                    cache.get_access_token()
                except Exception as exc:
                    errors.append(exc)

            waiter_joined = threading.Event()
            from laughing_octo_spork import adc_auth as adc_mod

            orig_await = adc_mod._await_refresh_flight

            def _tracked_await(flight: Any) -> str:
                waiter_joined.set()
                return orig_await(flight)

            leader = threading.Thread(target=_call)
            waiter = threading.Thread(target=_call)
            with (
                mock.patch(
                    "laughing_octo_spork.adc_auth.MAX_TOKEN_RESPONSE_BYTES",
                    response_cap,
                ),
                mock.patch(
                    "laughing_octo_spork.adc_auth._await_refresh_flight",
                    side_effect=_tracked_await,
                ),
            ):
                leader.start()
                self.assertTrue(entered.wait(timeout=5))
                waiter.start()
                self.assertTrue(waiter_joined.wait(timeout=5))
                release.set()
                leader.join(timeout=5)
                waiter.join(timeout=5)
            self.assertEqual(len(srv.requests), 1)
            self.assertEqual(len(errors), 2)
            for err in errors:
                self.assertIsInstance(err, BrokerError)
                assert isinstance(err, BrokerError)
                self.assertEqual(err.error_class, "auth_error")
                self.assertIn("bad ADC token JSON", err.message)

    def test_adc_error_wording_by_status_and_transport(self) -> None:
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            cache = AdcTokenCache(
                _adc(),
                scrubber,
                token_url=f"{srv.url}/token",
            )
            for status in (400, 401, 403):
                srv.add_raw_route("POST", "/token", status, b"invalid_grant")
                with self.assertRaises(BrokerError) as ctx:
                    cache.get_access_token()
                self.assertEqual(ctx.exception.error_class, "auth_error")
                self.assertEqual(ctx.exception.http_status, status)
                self.assertIn(
                    "(re-authenticate colab_adc.json)", ctx.exception.message
                )

            for status in (429, 500, 503):
                srv.add_raw_route("POST", "/token", status, b"try again")
                with self.assertRaises(BrokerError) as ctx:
                    cache.get_access_token()
                self.assertEqual(ctx.exception.error_class, "auth_error")
                self.assertEqual(ctx.exception.http_status, status)
                self.assertNotIn(
                    "(re-authenticate colab_adc.json)", ctx.exception.message
                )
                self.assertIn("retry", ctx.exception.message.lower())

        # Timeout and transport errors omit re-authentication guidance while
        # preserving error_class == "auth_error".
        cache2 = AdcTokenCache(
            _adc(), scrubber, token_url="http://127.0.0.1:9999/token"
        )
        for exc, expected_substr in (
            (TimeoutError("read timed out"), "timed out"),
            (OSError("connection refused"), "transport error"),
        ):
            fake_conn = mock.MagicMock()
            fake_conn.request.side_effect = exc
            with mock.patch(
                "laughing_octo_spork.adc_auth.open_connection",
                return_value=(fake_conn, "/token"),
            ):
                with self.assertRaises(BrokerError) as ctx:
                    cache2.get_access_token()
            self.assertEqual(ctx.exception.error_class, "auth_error")
            self.assertNotIn(
                "(re-authenticate colab_adc.json)", ctx.exception.message
            )
            self.assertIn(expected_substr, ctx.exception.message)

    def test_adc_error_scrubs_secret_spanning_truncation_boundary(self) -> None:
        scrubber = SecretScrubber()
        secret = "adc-boundary-secret-0123456789abcdef"
        scrubber.register_secret(secret)
        payload = ("x" * 290 + secret + "tail").encode("utf-8")
        with FakeUpstreamServer() as srv:
            srv.add_raw_route("POST", "/token", 400, payload)
            cache = AdcTokenCache(
                _adc(), scrubber, token_url=f"{srv.url}/token"
            )
            with self.assertRaises(BrokerError) as ctx:
                cache.get_access_token()
            self.assertNotIn("adc-boundary-secret", ctx.exception.message)
            self.assertIn("[REDACTED]", ctx.exception.message)

    def test_oversized_int_oauth2_response_raises_auth_error(self) -> None:
        oversized = ('{"expires_in": ' + ("9" * 4301) + "}").encode("utf-8")
        scrubber = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_raw_route("POST", "/token", 200, oversized)
            cache = AdcTokenCache(
                _adc(), scrubber, token_url=f"{srv.url}/token"
            )
            with self.assertRaises(BrokerError) as ctx:
                cache.get_access_token()
            self.assertEqual(ctx.exception.error_class, "auth_error")
            self.assertIn("bad ADC token JSON", ctx.exception.message)
