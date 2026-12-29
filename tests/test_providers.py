"""Unit tests for colab_mcp.providers (gcp, github, bunny_s3)."""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import json
import socket
import unittest
import urllib.parse
from typing import Any
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from colab_mcp.config import (
    BrokerError,
    BunnyS3Config,
    GcpSaConfig,
    GitHubAppConfig,
    _validate_rsa_pem,
)
from colab_mcp.providers import _common, bunny_s3, gcp, github
from colab_mcp.scrub import SecretScrubber
from tests.helpers import FakeUpstreamServer, cached_rsa_keypair_pem


def _decode_jwt_claims(token: str) -> dict[str, object]:
    payload = token.split(".")[1]
    pad = "=" * (-len(payload) % 4)
    decoded: object = json.loads(
        base64.urlsafe_b64decode(payload + pad).decode("utf-8")
    )
    assert isinstance(decoded, dict)
    claims: dict[str, object] = {str(k): v for k, v in decoded.items()}
    return claims


class TestProviders(unittest.TestCase):
    priv_pem: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.priv_pem, _ = cached_rsa_keypair_pem()

    def setUp(self) -> None:
        self.scrubber = SecretScrubber()

    def _gcp_cfg(self) -> GcpSaConfig:
        return GcpSaConfig(
            project_id="sandbox-1",
            client_email="sa@sandbox-1.iam.gserviceaccount.com",
            private_key_pem=self.priv_pem,
            token_uri="https://oauth2.googleapis.com/token",
        )

    def _github_cfg(self) -> GitHubAppConfig:
        return GitHubAppConfig(
            app_id="12345",
            installation_id="67890",
            private_key_pem=self.priv_pem,
        )

    def _s3_cfg(self) -> BunnyS3Config:
        return BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="ak",
            secret_access_key="sk",
        )

    def test_gcp_jwt_and_mint(self) -> None:
        cfg = self._gcp_cfg()
        jwt_str = gcp.build_jwt_assertion(cfg, now_s=1000)
        claims = _decode_jwt_claims(jwt_str)
        self.assertEqual(claims["iss"], cfg.client_email)
        self.assertEqual(claims["scope"], gcp.GCP_COMPUTE_SCOPE)
        self.assertEqual(claims["iat"], 940)
        self.assertEqual(claims["exp"], 4540)

        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST",
                "/token",
                200,
                {"access_token": "ya29.gcp-tok", "expires_in": 3600},
            )
            res = gcp.mint_token(
                cfg, self.scrubber, token_uri_override=f"{srv.url}/token"
            )
            self.assertEqual(res["token"], "ya29.gcp-tok")
            self.assertTrue(res["token_fingerprint"].startswith("sha256:"))
            self.assertEqual(
                res["env"]["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"],
                "/content/.colab-broker/gcp-token",
            )
            body = urllib.parse.parse_qs(srv.requests[0][3].decode("utf-8"))
            self.assertEqual(
                body["grant_type"],
                ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            )

    def test_gcp_error_paths_and_scrubbed_timeout(self) -> None:
        cfg = self._gcp_cfg()
        with self.assertRaises(BrokerError) as s_ctx:
            gcp.mint_token(
                cfg, self.scrubber, token_uri_override="ftp://bad.invalid/tok"
            )
        self.assertEqual(s_ctx.exception.error_class, "auth_error")

        self.scrubber.register_secret("gcp-secret-leak")
        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "timeout gcp-secret-leak"
        )
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/token"),
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                gcp.mint_token(
                    cfg, self.scrubber, token_uri_override="http://x/token"
                )
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("gcp-secret-leak", t_ctx.exception.message)

        fake_conn.getresponse.side_effect = OSError("conn reset")
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/token"),
        ):
            with self.assertRaises(BrokerError) as n_ctx:
                gcp.mint_token(
                    cfg, self.scrubber, token_uri_override="http://x/token"
                )
        self.assertEqual(n_ctx.exception.error_class, "upstream_error")

        with FakeUpstreamServer() as srv:
            for code, cls in (
                (400, "auth_error"),
                (401, "auth_error"),
                (403, "policy_rejected"),
                (429, "quota_exceeded"),
                (504, "upstream_timeout"),
                (500, "upstream_error"),
            ):
                srv.add_json_route("POST", "/token", code, {"err": code})
                with self.assertRaises(BrokerError) as ctx:
                    gcp.mint_token(
                        cfg,
                        self.scrubber,
                        token_uri_override=f"{srv.url}/token",
                    )
                self.assertEqual(ctx.exception.error_class, cls)

            def _raw_handler(
                payload: bytes,
            ) -> Any:
                def _h(
                    req: http.server.BaseHTTPRequestHandler, _raw: bytes
                ) -> None:
                    req.send_response(200)
                    req.send_header("Content-Length", str(len(payload)))
                    req.end_headers()
                    req.wfile.write(payload)

                return _h

            for bad_body in (
                b"{not-json",
                b"\xff\xfe",
                b"[1, 2]",
                b'{"expires_in": 3600}',
                b'{"access_token": "ya29.ok", "expires_in": "nan"}',
                b'{"access_token": "ya29.ok", "expires_in": true}',
                b'{"access_token": "ya29.ok", "expires_in": Infinity}',
                b'{"access_token": "ya29.ok", "expires_in": NaN}',
                b'{"access_token": "ya29.ok", "expires_in": 0}',
                b'{"access_token": "ya29.ok", "expires_in": -5}',
                b'{"access_token": "ya29.ok", "expires_in": 86401}',
                b'{"access_token": "ya29.ok", "expires_in": 10000000000000000}',
            ):
                srv.add_route("POST", "/token", _raw_handler(bad_body))
                with self.assertRaises(BrokerError) as b_ctx:
                    gcp.mint_token(
                        cfg,
                        self.scrubber,
                        token_uri_override=f"{srv.url}/token",
                    )
                self.assertEqual(b_ctx.exception.error_class, "upstream_error")

    def test_github_allowlist_and_mint(self) -> None:
        cfg = self._github_cfg()
        self.assertEqual(
            github.validate_permissions(None)["workflows"], "write"
        )
        for bad in (
            {"administration": "read"},
            {"secrets": "write"},
            {"environments": "read"},
            {"actions": "write"},
            {"packages": "read"},
            {"metadata": "write"},
        ):
            with self.assertRaises(BrokerError) as ctx:
                github.validate_permissions(bad)
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
            if "metadata" in bad:
                self.assertIn("read", ctx.exception.message)
            else:
                self.assertIn("contents", ctx.exception.message)

        jwt_str = github.build_app_jwt(cfg, now_s=2000)
        claims = _decode_jwt_claims(jwt_str)
        self.assertEqual(claims["iss"], "12345")
        self.assertEqual(claims["iat"], 1940)
        self.assertEqual(claims["exp"], 2540)

        with FakeUpstreamServer() as srv:
            srv.add_json_route(
                "POST",
                "/app/installations/67890/access_tokens",
                201,
                {
                    "token": "ghs_testtok123",
                    "expires_at": "2026-12-29T10:00:00Z",
                    "permissions": github.DEFAULT_PERMISSIONS,
                },
            )
            res = github.mint_token(
                cfg,
                self.scrubber,
                repositories=["example"],
                api_base=srv.url,
            )
            self.assertEqual(res["token"], "ghs_testtok123")
            self.assertIn("GH_TOKEN", res["setup"])
            self.assertIn("/content/.colab-broker/github-token", res["setup"])
            hdrs = srv.requests[0][2]
            self.assertEqual(hdrs["user-agent"], github.USER_AGENT)
            self.assertEqual(
                hdrs["x-github-api-version"], github.GITHUB_API_VERSION
            )

    def test_github_error_paths_and_scrubbed_timeout(self) -> None:
        cfg = self._github_cfg()
        with self.assertRaises(BrokerError) as r_ctx:
            github.mint_token(cfg, self.scrubber, repositories=[""])
        self.assertEqual(r_ctx.exception.error_class, "policy_rejected")

        with self.assertRaises(BrokerError) as s_ctx:
            github.mint_token(cfg, self.scrubber, api_base="ftp://bad.invalid")
        self.assertEqual(s_ctx.exception.error_class, "auth_error")

        self.scrubber.register_secret("gh-secret-leak")
        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "timeout gh-secret-leak"
        )
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/app/installations/67890/access_tokens"),
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                github.mint_token(cfg, self.scrubber, api_base="http://x")
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("gh-secret-leak", t_ctx.exception.message)

        fake_conn.getresponse.side_effect = OSError("net down")
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/app/installations/67890/access_tokens"),
        ):
            with self.assertRaises(BrokerError) as n_ctx:
                github.mint_token(cfg, self.scrubber, api_base="http://x")
        self.assertEqual(n_ctx.exception.error_class, "upstream_error")

        path = "/app/installations/67890/access_tokens"
        with FakeUpstreamServer() as srv:
            for code, cls in (
                (401, "auth_error"),
                (403, "policy_rejected"),
                (404, "runtime_not_found"),
                (429, "quota_exceeded"),
                (504, "upstream_timeout"),
                (500, "upstream_error"),
            ):
                srv.add_json_route("POST", path, code, {"message": "fail"})
                with self.assertRaises(BrokerError) as ctx:
                    github.mint_token(cfg, self.scrubber, api_base=srv.url)
                self.assertEqual(ctx.exception.error_class, cls)

            for bad_body in (
                b"{bad",
                b"\xff\xfe",
                b"[]",
                b'{"expires_at": "2026-12-29T10:00:00Z"}',
                b'{"token": "ghs_123", "repositories": "not-a-list"}',
            ):
                def _raw(
                    req: http.server.BaseHTTPRequestHandler,
                    _body: bytes,
                    b: bytes = bad_body,
                ) -> None:
                    req.send_response(201)
                    req.send_header("Content-Length", str(len(b)))
                    req.end_headers()
                    req.wfile.write(b)

                srv.add_route("POST", path, _raw)
                with self.assertRaises(BrokerError) as b_ctx:
                    github.mint_token(cfg, self.scrubber, api_base=srv.url)
                self.assertEqual(b_ctx.exception.error_class, "upstream_error")

    def test_bunny_sigv4_deterministic_and_bounds(self) -> None:
        cfg = BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="AKIDTEST",
            secret_access_key="SECRETKEYTEST",
        )
        fixed = dt.datetime(2026, 12, 29, 0, 0, 0, tzinfo=dt.timezone.utc)
        r1 = bunny_s3.presign(
            cfg, self.scrubber, "dir/file 1.bin", "PUT", 900, now=fixed
        )
        r2 = bunny_s3.presign(
            cfg, self.scrubber, "dir/file 1.bin", "PUT", 900, now=fixed
        )
        self.assertEqual(r1["url"], r2["url"])
        self.assertIn(
            "https://sg-s3.storage.bunnycdn.com/my-zone/dir/file%201.bin?",
            r1["url"],
        )
        self.assertIn(
            "X-Amz-Signature="
            "d16f0bc8dcf0f80984b52f85848d5cbca0feff89f09b08b8ef271560b202ca15",
            r1["url"],
        )
        for bad_key in ("", "/abs", "a/../b", "a\x00b", "a\nb"):
            with self.assertRaises(BrokerError) as ctx:
                bunny_s3.validate_key(bad_key)
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
        with self.assertRaises(BrokerError):
            bunny_s3.presign(cfg, self.scrubber, "ok", "DELETE", 900)
        with self.assertRaises(BrokerError):
            bunny_s3.presign(cfg, self.scrubber, "ok", "GET", 3601)
        with self.assertRaises(BrokerError) as int_ctx:
            bunny_s3.presign(cfg, self.scrubber, "ok", "GET", True)
        self.assertIn("must be an integer", int_ctx.exception.message)

    def test_bunny_list_and_xml_errors(self) -> None:
        cfg = self._s3_cfg()
        with FakeUpstreamServer() as srv:
            def _ok(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                xml = (
                    b'<?xml version="1.0" encoding="UTF-8"?>'
                    b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/">'
                    b"<Contents><Key>a.txt</Key><Size>12</Size>"
                    b'<ETag>"abc"</ETag>'
                    b"<LastModified>2026-12-29T00:00:00Z</LastModified>"
                    b"</Contents>"
                    b"<NextContinuationToken>tok2</NextContinuationToken>"
                    b"</ListBucketResult>"
                )
                req.send_response(200)
                req.send_header("Content-Type", "application/xml")
                req.send_header("Content-Length", str(len(xml)))
                req.end_headers()
                req.wfile.write(xml)

            srv.add_route("GET", "/my-zone", _ok)
            res = bunny_s3.list_objects(
                cfg,
                self.scrubber,
                prefix="dir/",
                continuation_token="ct-1",
                endpoint_override=srv.url,
            )
            self.assertEqual(res["objects"][0]["key"], "a.txt")
            self.assertEqual(res["objects"][0]["etag"], "abc")
            self.assertEqual(res["next_continuation_token"], "tok2")
            qs = urllib.parse.parse_qs(
                urllib.parse.urlparse(srv.requests[-1][1]).query
            )
            self.assertEqual(qs["prefix"], ["dir/"])
            self.assertEqual(qs["continuation-token"], ["ct-1"])

            for code, xml_code, expected in (
                (404, "NoSuchBucket", "runtime_not_found"),
                (403, "AccessDenied", "policy_rejected"),
                (429, "SlowDown", "quota_exceeded"),
            ):
                def _err(
                    req: http.server.BaseHTTPRequestHandler,
                    _raw: bytes,
                    c: int = code,
                    xc: str = xml_code,
                ) -> None:
                    xml = (
                        f"<Error><Code>{xc}</Code><Message>m</Message></Error>"
                    ).encode()
                    req.send_response(c)
                    req.send_header("Content-Type", "application/xml")
                    req.send_header("Content-Length", str(len(xml)))
                    req.end_headers()
                    req.wfile.write(xml)

                srv.add_route("GET", "/my-zone", _err)
                with self.assertRaises(BrokerError) as ctx:
                    bunny_s3.list_objects(
                        cfg, self.scrubber, endpoint_override=srv.url
                    )
                self.assertEqual(ctx.exception.error_class, expected)
                self.assertIn(f"HTTP {code}", ctx.exception.message)

            for bad_xml in (
                b"<broken",
                b"<ListBucketResult><Contents><Key>a</Key>"
                b"<Size>NaN</Size></Contents></ListBucketResult>",
            ):
                def _bad(
                    req: http.server.BaseHTTPRequestHandler,
                    _raw: bytes,
                    b: bytes = bad_xml,
                ) -> None:
                    req.send_response(200)
                    req.send_header("Content-Length", str(len(b)))
                    req.end_headers()
                    req.wfile.write(b)

                srv.add_route("GET", "/my-zone", _bad)
                with self.assertRaises(BrokerError) as x_ctx:
                    bunny_s3.list_objects(
                        cfg, self.scrubber, endpoint_override=srv.url
                    )
                self.assertEqual(x_ctx.exception.error_class, "upstream_error")

            with self.assertRaises(BrokerError):
                bunny_s3.list_objects(
                    cfg, self.scrubber, limit=101, endpoint_override=srv.url
                )

        self.scrubber.register_secret("s3-secret-leak")
        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "s3 timeout s3-secret-leak"
        )
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/my-zone?list-type=2&max-keys=50"),
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                bunny_s3.list_objects(
                    cfg, self.scrubber, endpoint_override="http://127.0.0.1:9"
                )
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("s3-secret-leak", t_ctx.exception.message)

        fake_conn.getresponse.side_effect = OSError("s3 net error")
        with mock.patch(
            "colab_mcp.providers._common.open_connection",
            return_value=(fake_conn, "/my-zone?list-type=2&max-keys=50"),
        ):
            with self.assertRaises(BrokerError) as n_ctx:
                bunny_s3.list_objects(
                    cfg, self.scrubber, endpoint_override="http://127.0.0.1:9"
                )
        self.assertEqual(n_ctx.exception.error_class, "upstream_error")

    def test_gcp_jwt_scrubbed_on_upstream_error(self) -> None:
        cfg = self._gcp_cfg()
        with FakeUpstreamServer() as srv:
            def _echo_assertion(
                req: http.server.BaseHTTPRequestHandler, raw: bytes
            ) -> None:
                parsed = urllib.parse.parse_qs(raw.decode("utf-8"))
                sent_jwt = parsed["assertion"][0]
                body = f"bad assertion: {sent_jwt}".encode("utf-8")
                req.send_response(400)
                req.send_header("Content-Type", "text/plain")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/token", _echo_assertion)
            with self.assertRaises(BrokerError) as ctx:
                gcp.mint_token(
                    cfg, self.scrubber, token_uri_override=f"{srv.url}/token"
                )
            self.assertEqual(ctx.exception.error_class, "auth_error")
            sent = urllib.parse.parse_qs(
                srv.requests[0][3].decode("utf-8")
            )["assertion"][0]
            self.assertNotIn(sent, ctx.exception.message)
            self.assertIn("[REDACTED]", ctx.exception.message)

    def test_bunny_xml_error_scrubs_registered_secret(self) -> None:
        cfg = self._s3_cfg()
        secret_val = "s3-super-secret-value-123"
        self.scrubber.register_secret(secret_val)
        with FakeUpstreamServer() as srv:
            def _err(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                xml = (
                    f"<Error><Code>AccessDenied</Code>"
                    f"<Message>leaked {secret_val}</Message></Error>"
                ).encode("utf-8")
                req.send_response(403)
                req.send_header("Content-Type", "application/xml")
                req.send_header("Content-Length", str(len(xml)))
                req.end_headers()
                req.wfile.write(xml)

            srv.add_route("GET", "/my-zone", _err)
            with self.assertRaises(BrokerError) as ctx:
                bunny_s3.list_objects(
                    cfg, self.scrubber, endpoint_override=srv.url
                )
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
            self.assertNotIn(secret_val, ctx.exception.message)
            self.assertIn("[REDACTED]", ctx.exception.message)

    def test_unsupported_schemes_rejected_across_providers(self) -> None:
        gcp_cfg = self._gcp_cfg()
        gh_cfg = self._github_cfg()
        s3_cfg = self._s3_cfg()
        with self.assertRaises(BrokerError) as gcp_ctx:
            gcp.mint_token(
                gcp_cfg, self.scrubber, token_uri_override="ftp://example.com"
            )
        self.assertIn("unsupported scheme", gcp_ctx.exception.message)

        with self.assertRaises(BrokerError) as gh_ctx:
            github.mint_token(gh_cfg, self.scrubber, api_base="ftp://gh.local")
        self.assertIn("unsupported scheme", gh_ctx.exception.message)

        with self.assertRaises(BrokerError) as s3_ctx:
            bunny_s3.list_objects(
                s3_cfg, self.scrubber, endpoint_override="ftp://s3.local"
            )
        self.assertEqual(s3_ctx.exception.error_class, "upstream_error")
        self.assertIn("unsupported scheme", s3_ctx.exception.message)

    def test_non_dict_json_and_non_numeric_fields_raise_broker_error(
        self,
    ) -> None:
        gcp_cfg = self._gcp_cfg()
        gh_cfg = self._github_cfg()
        s3_cfg = self._s3_cfg()
        with FakeUpstreamServer() as srv:
            def _send_list(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                body = b'["not", "an", "object"]'
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("POST", "/gcp-list", _send_list)
            with self.assertRaises(BrokerError) as ctx:
                gcp.mint_token(
                    gcp_cfg,
                    self.scrubber,
                    token_uri_override=f"{srv.url}/gcp-list",
                )
            self.assertEqual(ctx.exception.error_class, "upstream_error")

            srv.add_route(
                "POST", "/app/installations/67890/access_tokens", _send_list
            )
            with self.assertRaises(BrokerError) as ctx:
                github.mint_token(gh_cfg, self.scrubber, api_base=srv.url)
            self.assertEqual(ctx.exception.error_class, "upstream_error")

            for bad_exp in ("not-a-number", True):
                srv.add_json_route(
                    "POST",
                    "/gcp-bad-exp",
                    200,
                    {"access_token": "ya29.tok", "expires_in": bad_exp},
                )
                with self.assertRaises(BrokerError) as ctx:
                    gcp.mint_token(
                        gcp_cfg,
                        self.scrubber,
                        token_uri_override=f"{srv.url}/gcp-bad-exp",
                    )
                self.assertEqual(ctx.exception.error_class, "upstream_error")

            def _bad_size(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                xml = (
                    b"<ListBucketResult>"
                    b"<Contents><Key>a.txt</Key><Size>NaN</Size></Contents>"
                    b"</ListBucketResult>"
                )
                req.send_response(200)
                req.send_header("Content-Type", "application/xml")
                req.send_header("Content-Length", str(len(xml)))
                req.end_headers()
                req.wfile.write(xml)

            srv.add_route("GET", "/my-zone", _bad_size)
            with self.assertRaises(BrokerError) as ctx:
                bunny_s3.list_objects(
                    s3_cfg, self.scrubber, endpoint_override=srv.url
                )
            self.assertEqual(ctx.exception.error_class, "upstream_error")

    def test_rsa_key_caching_preparsed_and_error_wrapping(self) -> None:
        _common._load_rsa_private_key_cached.cache_clear()
        with mock.patch(
            "colab_mcp.providers._common.load_pem_private_key",
            wraps=serialization.load_pem_private_key,
        ) as load_spy:
            key = _validate_rsa_pem(self.priv_pem, "test.pem")
            self.assertIsInstance(key, rsa.RSAPrivateKey)
            self.assertEqual(load_spy.call_count, 1)

            # Repeated PEM signing reuses cached key without reparsing.
            tok1 = _common.sign_rs256_jwt({"sub": "1"}, self.priv_pem)
            tok2 = _common.sign_rs256_jwt({"sub": "2"}, self.priv_pem)
            self.assertTrue(tok1 and tok2)
            self.assertEqual(load_spy.call_count, 1)

            # Pre-parsed configs sign directly without load_pem_private_key.
            gcp_cfg = GcpSaConfig(
                project_id="sandbox-1",
                client_email="sa@sandbox-1.iam.gserviceaccount.com",
                private_key_pem=self.priv_pem,
                token_uri="https://oauth2.googleapis.com/token",
                private_key=key,
            )
            gh_cfg = GitHubAppConfig(
                app_id="12345",
                installation_id="67890",
                private_key_pem=self.priv_pem,
                private_key=key,
            )
            self.assertEqual(
                len(gcp.build_jwt_assertion(gcp_cfg).split(".")), 3
            )
            self.assertEqual(len(github.build_app_jwt(gh_cfg).split(".")), 3)
            self.assertEqual(load_spy.call_count, 1)

        # Malformed PEM, encrypted PEM, and non-RSA key -> auth_error.
        enc_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                b"secret-pass"
            ),
        ).decode("ascii")
        ec_pem = (
            ec.generate_private_key(ec.SECP256R1())
            .private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            .decode("ascii")
        )
        for bad_pem in ("not-a-pem", enc_pem, ec_pem):
            with self.assertRaises(BrokerError) as ctx:
                _common.sign_rs256_jwt({"sub": "x"}, bad_pem, key_label="test")
            self.assertEqual(ctx.exception.error_class, "auth_error")

    def test_bunny_namespaced_xml_oversized_and_status_fallbacks(self) -> None:
        sc = self.scrubber
        ns = "http://s3.amazonaws.com/doc/2006-03-01/"
        for status, xml_code, expected_cls, hint_part in (
            (403, "AccessDenied", "policy_rejected", "access_key_id"),
            (404, "NoSuchBucket", "runtime_not_found", "bucket and region"),
            (503, "SlowDown", "quota_exceeded", "retry with backoff"),
        ):
            default_ns = (
                f'<Error xmlns="{ns}"><Code>{xml_code}</Code>'
                "<Message>denied</Message></Error>"
            ).encode("utf-8")
            prefixed_ns = (
                f'<s3:Error xmlns:s3="{ns}"><s3:Code>{xml_code}</s3:Code>'
                "<s3:Message>denied</s3:Message></s3:Error>"
            ).encode("utf-8")
            plain = (
                f"<Error><Code>{xml_code}</Code>"
                "<Message>denied</Message></Error>"
            ).encode("utf-8")
            e_def = bunny_s3._parse_xml_error(default_ns, status, sc)
            e_pre = bunny_s3._parse_xml_error(prefixed_ns, status, sc)
            e_pln = bunny_s3._parse_xml_error(plain, status, sc)
            self.assertEqual(e_def.error_class, expected_cls)
            self.assertEqual(e_def.message, e_pln.message)
            self.assertEqual(e_pre.message, e_pln.message)
            self.assertIn(hint_part, e_def.message)

        # Oversized message is scrubbed and truncated to 300 chars.
        sc.register_secret("top-s3-secret")
        long_msg = "top-s3-secret " + ("x" * 500)
        long_xml = (
            f'<Error xmlns="{ns}"><Code>AccessDenied</Code>'
            f"<Message>{long_msg}</Message></Error>"
        ).encode("utf-8")
        err_long = bunny_s3._parse_xml_error(long_xml, 403, sc)
        self.assertEqual(err_long.error_class, "policy_rejected")
        self.assertNotIn("top-s3-secret", err_long.message)
        self.assertIn("[REDACTED]", err_long.message)
        self.assertIn("access_key_id", err_long.message)
        # Prefix "S3 HTTP 403 AccessDenied: " + 300 chars + " (<hint>)"
        prefix = "S3 HTTP 403 AccessDenied: "
        suffix = f" ({bunny_s3._XML_ERROR_HINTS['AccessDenied']})"
        self.assertTrue(err_long.message.startswith(prefix))
        self.assertTrue(err_long.message.endswith(suffix))
        mid = err_long.message[len(prefix):-len(suffix)]
        self.assertEqual(len(mid), 300)

        # Non-XML / malformed 429, 504, and 500 fallbacks.
        for status, expected_cls in (
            (429, "quota_exceeded"),
            (504, "upstream_timeout"),
            (500, "upstream_error"),
        ):
            e_raw = bunny_s3._parse_xml_error(b"<html>proxy</html>", status, sc)
            self.assertEqual(e_raw.error_class, expected_cls)
            self.assertEqual(e_raw.message, f"S3 HTTP {status}")

        # Explicit XML <Code> keeps priority over HTTP 429 status fallback.
        e_prio = bunny_s3._parse_xml_error(
            b"<Error><Code>AccessDenied</Code><Message>m</Message></Error>",
            429,
            sc,
        )
        self.assertEqual(e_prio.error_class, "policy_rejected")

    def test_provider_http_request_enforces_max_response_bytes(self) -> None:
        from colab_mcp.providers._common import http_request

        with FakeUpstreamServer() as srv:
            def _big(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                body = b"x" * 512
                req.send_response(200)
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)

            srv.add_route("GET", "/big", _big)
            with self.assertRaises(BrokerError) as ctx:
                http_request(
                    "GET",
                    f"{srv.url}/big",
                    headers={},
                    scrubber=self.scrubber,
                    max_response_bytes=128,
                )
            self.assertEqual(ctx.exception.error_class, "upstream_error")
            self.assertIn("128", ctx.exception.message)
