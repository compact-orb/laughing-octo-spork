"""Unit tests for colab_mcp.contents_api."""

from __future__ import annotations

import json
import socket
import unittest
from unittest import mock

from colab_mcp import contents_api
from colab_mcp.config import BrokerError
from colab_mcp.scrub import SecretScrubber
from tests.helpers import FakeUpstreamServer


class TestContentsApi(unittest.TestCase):
    def test_ensure_dir_tolerates_409_and_201(self) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "PUT", "/api/contents/content/.colab-broker", 201, {}
            )
            contents_api.ensure_dir(
                srv.url, "ptok-1", "content/.colab-broker", sc
            )
            srv.add_json_route(
                "PUT", "/api/contents/content/.colab-broker", 409, {}
            )
            contents_api.ensure_dir(
                srv.url, "ptok-1", "content/.colab-broker", sc
            )
            hdrs = srv.requests[0][2]
            body = json.loads(srv.requests[0][3].decode("utf-8"))
            self.assertEqual(hdrs["x-colab-runtime-proxy-token"], "ptok-1")
            self.assertEqual(body, {"type": "directory"})

    def test_put_file_raw_token_and_mode_verified_false(self) -> None:
        sc = SecretScrubber()
        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "PUT", "/api/contents/content/.colab-broker/gcp-token", 201, {}
            )
            verified = contents_api.put_file(
                srv.url,
                "proxy-secret-xyz",
                "content/.colab-broker/gcp-token",
                "ya29.raw-token-value",
                sc,
            )
            self.assertFalse(verified)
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
                    "/api/contents/content/.colab-broker/github-token",
                    code,
                    {"secret": "ghs_leakme"},
                )
                with self.assertRaises(BrokerError) as ctx:
                    contents_api.put_file(
                        srv.url,
                        "proxy-secret-xyz",
                        "content/.colab-broker/github-token",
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
            contents_api.ensure_dir(
                "ftp://example.invalid", "ptok", "content/.colab-broker", sc
            )
        self.assertEqual(s_ctx.exception.error_class, "upstream_error")

        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "timed out with super-secret-proxy-tok"
        )
        with mock.patch(
            "colab_mcp.contents_api.open_host_connection",
            return_value=fake_conn,
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                contents_api.ensure_dir(
                    "http://127.0.0.1:9999",
                    "super-secret-proxy-tok",
                    "content/.colab-broker",
                    sc,
                )
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("super-secret-proxy-tok", t_ctx.exception.message)
        fake_conn.sock.settimeout.assert_called_once_with(
            contents_api.READ_TIMEOUT_S
        )
        fake_conn.close.assert_called_once()
