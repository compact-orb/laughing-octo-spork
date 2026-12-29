"""Unit tests for colab_mcp.contents_api."""

from __future__ import annotations

import json
import unittest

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
