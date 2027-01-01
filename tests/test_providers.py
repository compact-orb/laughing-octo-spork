"""Unit tests for laughing_octo_spork.providers (gcp, github, s3)."""

from __future__ import annotations

import base64
import datetime as dt
import http.client
import http.server
import json
import socket
import ssl
import threading
import time
import unittest
import urllib.parse
from typing import Any, cast
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from laughing_octo_spork.config import (
    BrokerError,
    S3Config,
    GcpSaConfig,
    GitHubAppConfig,
    _validate_rsa_pem,
)
from laughing_octo_spork.http_transport import HttpConnectionPool
from laughing_octo_spork.providers import _common, gcp, github, s3
from laughing_octo_spork.scrub import SecretScrubber
from tests.helpers import (
    FakeUpstreamServer,
    cached_rsa_keypair_pem,
    overdeep_json_bytes,
    unsupported_oid_pkcs8_pem,
)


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
        _common.close_provider_pool()
        self.addCleanup(_common.close_provider_pool)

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

    def _s3_cfg(self) -> S3Config:
        return S3Config(
            endpoint_url="https://s3.example.com",
            region="us-east-1",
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
                "/content/.laughing-octo-spork/gcp-token",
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
            "laughing_octo_spork.providers._common.open_connection",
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
            "laughing_octo_spork.providers._common.open_connection",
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
                srv.add_raw_route("POST", "/token", 200, bad_body)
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
        self.assertEqual(
            github.validate_permissions(
                {"contents": "read", "metadata": "read"}
            ),
            {"contents": "read", "metadata": "read"},
        )
        with self.assertRaises(BrokerError) as empty_ctx:
            github.validate_permissions({})
        self.assertEqual(empty_ctx.exception.error_class, "policy_rejected")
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
            self.assertIn(
                "/content/.laughing-octo-spork/github-token", res["setup"]
            )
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
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fake_conn, "/app/installations/67890/access_tokens"),
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                github.mint_token(cfg, self.scrubber, api_base="http://x")
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("gh-secret-leak", t_ctx.exception.message)

        fake_conn.getresponse.side_effect = OSError("net down")
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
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
                srv.add_raw_route("POST", path, 201, bad_body)
                with self.assertRaises(BrokerError) as b_ctx:
                    github.mint_token(cfg, self.scrubber, api_base=srv.url)
                self.assertEqual(b_ctx.exception.error_class, "upstream_error")

    def test_overdeep_provider_json_raises_upstream_error(self) -> None:
        over_body = overdeep_json_bytes()
        self.assertLess(len(over_body), _common.MAX_PROVIDER_RESPONSE_BYTES)

        with self.assertRaises(BrokerError) as p_ctx:
            _common.parse_json_object(over_body, "test provider")
        self.assertEqual(p_ctx.exception.error_class, "upstream_error")
        self.assertIn("bad test provider JSON", p_ctx.exception.message)

        gcp_cfg = self._gcp_cfg()
        gh_cfg = self._github_cfg()
        gh_path = "/app/installations/67890/access_tokens"
        with FakeUpstreamServer() as srv:
            srv.add_raw_route("POST", "/token", 200, over_body)
            with self.assertRaises(BrokerError) as g_ctx:
                gcp.mint_token(
                    gcp_cfg,
                    self.scrubber,
                    token_uri_override=f"{srv.url}/token",
                )
            self.assertEqual(g_ctx.exception.error_class, "upstream_error")
            self.assertIn("bad GCP token JSON", g_ctx.exception.message)

            srv.add_raw_route("POST", gh_path, 201, over_body)
            with self.assertRaises(BrokerError) as h_ctx:
                github.mint_token(gh_cfg, self.scrubber, api_base=srv.url)
            self.assertEqual(h_ctx.exception.error_class, "upstream_error")
            self.assertIn("bad GitHub token JSON", h_ctx.exception.message)

    def test_oversized_int_provider_json_raises_upstream_error(self) -> None:
        oversized = ('{"big": ' + ("9" * 4301) + "}").encode("utf-8")

        with self.assertRaises(BrokerError) as p_ctx:
            _common.parse_json_object(oversized, "test provider")
        self.assertEqual(p_ctx.exception.error_class, "upstream_error")
        self.assertIn("bad test provider JSON", p_ctx.exception.message)

        gcp_cfg = self._gcp_cfg()
        gh_cfg = self._github_cfg()
        gh_path = "/app/installations/67890/access_tokens"
        with FakeUpstreamServer() as srv:
            srv.add_raw_route("POST", "/token", 200, oversized)
            with self.assertRaises(BrokerError) as g_ctx:
                gcp.mint_token(
                    gcp_cfg,
                    self.scrubber,
                    token_uri_override=f"{srv.url}/token",
                )
            self.assertEqual(g_ctx.exception.error_class, "upstream_error")
            self.assertIn("bad GCP token JSON", g_ctx.exception.message)

            srv.add_raw_route("POST", gh_path, 201, oversized)
            with self.assertRaises(BrokerError) as h_ctx:
                github.mint_token(gh_cfg, self.scrubber, api_base=srv.url)
            self.assertEqual(h_ctx.exception.error_class, "upstream_error")
            self.assertIn("bad GitHub token JSON", h_ctx.exception.message)

    def test_s3_sigv4_deterministic_and_bounds(self) -> None:
        cfg = S3Config(
            endpoint_url="https://s3.example.com",
            region="us-east-1",
            bucket="my-zone",
            access_key_id="AKIDTEST",
            secret_access_key="SECRETKEYTEST",
        )
        fixed = dt.datetime(2026, 12, 29, 0, 0, 0, tzinfo=dt.timezone.utc)
        r1 = s3.presign(
            cfg, self.scrubber, "dir/file 1.bin", "PUT", 900, now=fixed
        )
        r2 = s3.presign(
            cfg, self.scrubber, "dir/file 1.bin", "PUT", 900, now=fixed
        )
        self.assertEqual(r1["url"], r2["url"])
        self.assertIn(
            "https://s3.example.com/my-zone/dir/file%201.bin?",
            r1["url"],
        )
        self.assertIn(
            "X-Amz-Signature="
            "75b83e1c21a763272006b58a20650806ced7145d5c9f8d429559ffd7c401c3e3",
            r1["url"],
        )
        prefixed_cfg = S3Config(
            endpoint_url="https://s3.example.com:9000/prefix/",
            region="us-east-1",
            bucket="my-zone",
            access_key_id="AKIDTEST",
            secret_access_key="SECRETKEYTEST",
        )
        rp = s3.presign(
            prefixed_cfg,
            self.scrubber,
            "dir/file 1.bin",
            "PUT",
            900,
            now=fixed,
        )
        self.assertIn(
            "https://s3.example.com:9000/prefix/my-zone/dir/file%201.bin?",
            rp["url"],
        )
        self.assertIn(
            "X-Amz-Signature="
            "4e940ba895a64d14799dc80461244224718e855af16a7342c2f237b0f78ba51f",
            rp["url"],
        )
        for bad_key in ("", "/abs", "a/../b", "a\x00b", "a\nb"):
            with self.assertRaises(BrokerError) as ctx:
                s3.validate_key(bad_key)
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
        rd = s3.presign(cfg, self.scrubber, "ok", "DELETE", 900, now=fixed)
        self.assertEqual(rd["method"], "DELETE")
        self.assertIn("X-Amz-Signature=", rd["url"])
        del_sig = rd["url"].split("X-Amz-Signature=", 1)[1]
        self.assertEqual(len(del_sig), 64)
        self.assertEqual(self.scrubber.scrub_text(del_sig), "[REDACTED]")
        with self.assertRaises(BrokerError):
            s3.presign(cfg, self.scrubber, "ok", "POST", 900)
        with self.assertRaises(BrokerError):
            s3.presign(cfg, self.scrubber, "ok", "GET", 3601)
        with self.assertRaises(BrokerError) as int_ctx:
            s3.presign(cfg, self.scrubber, "ok", "GET", True)
        self.assertIn("must be an integer", int_ctx.exception.message)

    def test_s3_list_and_xml_errors(self) -> None:
        cfg = self._s3_cfg()
        with FakeUpstreamServer() as srv:
            xml_ok = (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/">'
                b"<Contents><Key>a.txt</Key><Size>12</Size>"
                b'<ETag>"abc"</ETag>'
                b"<LastModified>2026-12-29T00:00:00Z</LastModified>"
                b"</Contents>"
                b"<NextContinuationToken>tok2</NextContinuationToken>"
                b"</ListBucketResult>"
            )
            srv.add_raw_route(
                "GET", "/my-zone", 200, xml_ok, "application/xml"
            )
            res = s3.list_objects(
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
                err_xml = (
                    f"<Error><Code>{xml_code}</Code><Message>m</Message>"
                    "</Error>"
                ).encode()
                srv.add_raw_route(
                    "GET", "/my-zone", code, err_xml, "application/xml"
                )
                with self.assertRaises(BrokerError) as ctx:
                    s3.list_objects(
                        cfg, self.scrubber, endpoint_override=srv.url
                    )
                self.assertEqual(ctx.exception.error_class, expected)
                self.assertIn(f"HTTP {code}", ctx.exception.message)

            for bad_xml in (
                b"<broken",
                b"<ListBucketResult><Contents><Key>a</Key>"
                b"<Size>NaN</Size></Contents></ListBucketResult>",
            ):
                srv.add_raw_route("GET", "/my-zone", 200, bad_xml)
                with self.assertRaises(BrokerError) as x_ctx:
                    s3.list_objects(
                        cfg, self.scrubber, endpoint_override=srv.url
                    )
                self.assertEqual(x_ctx.exception.error_class, "upstream_error")

            for bad_limit in (101, True, cast(Any, "5")):
                with self.assertRaises(BrokerError) as lim_ctx:
                    s3.list_objects(
                        cfg,
                        self.scrubber,
                        limit=bad_limit,
                        endpoint_override=srv.url,
                    )
                self.assertEqual(
                    lim_ctx.exception.error_class, "policy_rejected"
                )

            with self.assertRaises(BrokerError) as ftp_ctx:
                s3.list_objects(
                    cfg, self.scrubber, endpoint_override="ftp://s3.local"
                )
            self.assertEqual(ftp_ctx.exception.error_class, "upstream_error")
            self.assertIn("unsupported scheme", ftp_ctx.exception.message)

        self.scrubber.register_secret("s3-secret-leak")
        fake_conn = mock.MagicMock()
        fake_conn.sock = mock.MagicMock()
        fake_conn.getresponse.side_effect = socket.timeout(
            "s3 timeout s3-secret-leak"
        )
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fake_conn, "/my-zone?list-type=2&max-keys=50"),
        ):
            with self.assertRaises(BrokerError) as t_ctx:
                s3.list_objects(
                    cfg, self.scrubber, endpoint_override="http://127.0.0.1:9"
                )
        self.assertEqual(t_ctx.exception.error_class, "upstream_timeout")
        self.assertNotIn("s3-secret-leak", t_ctx.exception.message)

        fake_conn.getresponse.side_effect = OSError("s3 net error")
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fake_conn, "/my-zone?list-type=2&max-keys=50"),
        ):
            with self.assertRaises(BrokerError) as n_ctx:
                s3.list_objects(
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

    def test_s3_xml_error_scrubs_registered_secret(self) -> None:
        cfg = self._s3_cfg()
        secret_val = "s3-super-secret-value-123"
        self.scrubber.register_secret(secret_val)
        with FakeUpstreamServer() as srv:
            xml = (
                f"<Error><Code>AccessDenied</Code>"
                f"<Message>leaked {secret_val}</Message></Error>"
            ).encode("utf-8")
            srv.add_raw_route("GET", "/my-zone", 403, xml, "application/xml")
            with self.assertRaises(BrokerError) as ctx:
                s3.list_objects(
                    cfg, self.scrubber, endpoint_override=srv.url
                )
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
            self.assertNotIn(secret_val, ctx.exception.message)
            self.assertIn("[REDACTED]", ctx.exception.message)

    def test_rsa_key_caching_preparsed_and_error_wrapping(self) -> None:
        _common._load_rsa_private_key_cached.cache_clear()
        with mock.patch(
            "laughing_octo_spork.providers._common.load_pem_private_key",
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
        unsupported_pem = unsupported_oid_pkcs8_pem()
        for bad_pem in ("not-a-pem", enc_pem, ec_pem, unsupported_pem):
            with self.assertRaises(BrokerError) as ctx:
                _common.load_rsa_private_key(bad_pem, key_label="test")
            self.assertEqual(ctx.exception.error_class, "auth_error")
            with self.assertRaises(BrokerError) as ctx:
                _common.sign_rs256_jwt({"sub": "x"}, bad_pem, key_label="test")
            self.assertEqual(ctx.exception.error_class, "auth_error")
        with self.assertRaises(BrokerError) as u_ctx:
            _common.load_rsa_private_key(unsupported_pem, key_label="test")
        self.assertIn("invalid private key PEM", u_ctx.exception.message)

    def test_s3_namespaced_xml_oversized_and_status_fallbacks(self) -> None:
        sc = self.scrubber
        ns = "http://s3.amazonaws.com/doc/2006-03-01/"
        for status, xml_code, expected_cls, hint_part in (
            (403, "AccessDenied", "policy_rejected", "access_key_id"),
            (
                404,
                "NoSuchBucket",
                "runtime_not_found",
                "endpoint_url, bucket, and region",
            ),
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
            e_def = s3._parse_xml_error(default_ns, status, sc)
            e_pre = s3._parse_xml_error(prefixed_ns, status, sc)
            e_pln = s3._parse_xml_error(plain, status, sc)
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
        err_long = s3._parse_xml_error(long_xml, 403, sc)
        self.assertEqual(err_long.error_class, "policy_rejected")
        self.assertNotIn("top-s3-secret", err_long.message)
        self.assertIn("[REDACTED]", err_long.message)
        self.assertIn("access_key_id", err_long.message)
        # Prefix "S3 HTTP 403 AccessDenied: " + 300 chars + " (<hint>)"
        prefix = "S3 HTTP 403 AccessDenied: "
        suffix = f" ({s3._XML_ERROR_HINTS['AccessDenied']})"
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
            e_raw = s3._parse_xml_error(b"<html>proxy</html>", status, sc)
            self.assertEqual(e_raw.error_class, expected_cls)
            self.assertEqual(e_raw.message, f"S3 HTTP {status}")

        # Empty <Message> omits ": " both with and without a hint.
        e_empty_hint = s3._parse_xml_error(
            b"<Error><Code>AccessDenied</Code><Message></Message></Error>",
            403,
            sc,
        )
        self.assertEqual(e_empty_hint.error_class, "policy_rejected")
        self.assertEqual(
            e_empty_hint.message,
            f"S3 HTTP 403 AccessDenied "
            f"({s3._XML_ERROR_HINTS['AccessDenied']})",
        )
        self.assertNotIn(": ", e_empty_hint.message)

        e_empty_plain = s3._parse_xml_error(
            b"<Error><Code>InternalError</Code><Message></Message></Error>",
            500,
            sc,
        )
        self.assertEqual(e_empty_plain.error_class, "upstream_error")
        self.assertEqual(e_empty_plain.message, "S3 HTTP 500 InternalError")

        # Explicit XML <Code> keeps priority over HTTP 429 status fallback.
        e_prio = s3._parse_xml_error(
            b"<Error><Code>AccessDenied</Code><Message>m</Message></Error>",
            429,
            sc,
        )
        self.assertEqual(e_prio.error_class, "policy_rejected")

    def test_provider_http_request_enforces_max_response_bytes(self) -> None:
        from laughing_octo_spork.providers._common import http_request

        with FakeUpstreamServer() as srv:
            srv.add_raw_route("GET", "/big", 200, b"x" * 512)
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

    def test_check_http_error_omits_colon_on_empty_or_whitespace_body(
        self,
    ) -> None:
        prefixes = {401: "GCP auth rejected"}
        for raw_body in (b"", b" \n\t "):
            for status, expected_msg in (
                (401, "GCP auth rejected"),
                (429, "GCP rate limited (HTTP 429)"),
                (504, "GCP endpoint timed out (HTTP 504)"),
                (500, "GCP endpoint HTTP 500"),
            ):
                with self.assertRaises(BrokerError) as ctx:
                    _common.check_http_error(
                        status,
                        raw_body,
                        self.scrubber,
                        label="GCP",
                        status_prefixes=prefixes,
                    )
                self.assertEqual(ctx.exception.message, expected_msg)
                self.assertFalse(ctx.exception.message.endswith(": "))

        with self.assertRaises(BrokerError) as non_empty:
            _common.check_http_error(
                500,
                b"  upstream boom \n",
                self.scrubber,
                label="GCP",
                status_prefixes=prefixes,
            )
        self.assertEqual(
            non_empty.exception.message,
            "GCP endpoint HTTP 500: upstream boom",
        )

    def test_host_connection_pool_lifo_eviction_ttl_and_close(self) -> None:
        now = [100.0]
        pool = HttpConnectionPool(
            max_per_host=2,
            max_hosts=2,
            idle_ttl_s=60.0,
            clock=lambda: now[0],
        )
        key_a = ("https", "a.example", 443)
        key_b = ("https", "b.example", 443)
        key_c = ("https", "c.example", 443)
        c1, c2, c3 = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()

        # LIFO acquire and FIFO per-host cap eviction.
        pool.release(key_a, c1, True)
        now[0] = 101.0
        pool.release(key_a, c2, True)
        now[0] = 102.0
        pool.release(key_a, c3, True)
        c1.close.assert_called_once()
        self.assertIs(pool.acquire(key_a), c3)
        self.assertIs(pool.acquire(key_a), c2)
        self.assertIsNone(pool.acquire(key_a))

        # Idle TTL expiry closes stale sockets.
        c4 = mock.MagicMock()
        now[0] = 200.0
        pool.release(key_a, c4, True)
        now[0] = 260.0
        self.assertIsNone(pool.acquire(key_a))
        c4.close.assert_called_once()

        # Max-hosts LRU eviction and close().
        cb, cc = mock.MagicMock(), mock.MagicMock()
        ca = mock.MagicMock()
        pool.release(key_a, ca, True)
        pool.release(key_b, cb, True)
        pool.release(key_c, cc, True)
        ca.close.assert_called_once()
        pool.close()
        cb.close.assert_called_once()
        cc.close.assert_called_once()

    def test_provider_pool_non_reusable_and_stale_retry_rules(self) -> None:
        # Connection: close and overflow never pool sockets.
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _close_route(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                req.send_response(200)
                req.send_header("Content-Length", "2")
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(b"ok")

            srv.add_route("GET", "/close", _close_route)
            st, body = _common.http_request(
                "GET", f"{srv.url}/close", headers={}, scrubber=self.scrubber
            )
            self.assertEqual((st, body), (200, b"ok"))
            self.assertEqual(len(_common._PROVIDER_POOL._hosts), 0)

        # Stale reused socket retries once for GET.
        key = ("http", "stale.invalid", 80)
        stale_get = mock.MagicMock()
        stale_get.sock = mock.MagicMock()
        stale_get.getresponse.side_effect = http.client.RemoteDisconnected(
            "gone"
        )
        fresh_get = mock.MagicMock()
        fresh_get.sock = mock.MagicMock()
        fresh_resp = mock.MagicMock(status=200, will_close=True)
        fresh_resp.length = 2
        fresh_resp.read.return_value = b"ok"
        fresh_resp.getheader.return_value = "close"
        fresh_get.getresponse.return_value = fresh_resp
        _common._PROVIDER_POOL.release(key, stale_get, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fresh_get, "/p"),
        ) as open_spy:
            st, data = _common.http_request(
                "GET",
                "http://stale.invalid/p",
                headers={},
                scrubber=self.scrubber,
            )
        self.assertEqual((st, data), (200, b"ok"))
        self.assertEqual(open_spy.call_count, 1)
        stale_get.close.assert_called_once()

        # Pre-write BrokenPipeError on reused socket retries POST once.
        stale_pre = mock.MagicMock()
        stale_pre.sock = mock.MagicMock()
        stale_pre.request.side_effect = BrokenPipeError("pre-write")
        _common._PROVIDER_POOL.release(key, stale_pre, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fresh_get, "/p"),
        ) as open_spy2:
            st, data = _common.http_request(
                "POST",
                "http://stale.invalid/p",
                headers={},
                body=b"{}",
                scrubber=self.scrubber,
            )
        self.assertEqual((st, data), (200, b"ok"))
        self.assertEqual(open_spy2.call_count, 1)
        stale_pre.close.assert_called_once()

        # Post-write RemoteDisconnected on POST must NOT retry.
        stale_post = mock.MagicMock()
        stale_post.sock = mock.MagicMock()
        stale_post.getresponse.side_effect = http.client.RemoteDisconnected(
            "after-write"
        )
        _common._PROVIDER_POOL.release(key, stale_post, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection"
        ) as open_spy3:
            with self.assertRaises(BrokerError) as err_ctx:
                _common.http_request(
                    "POST",
                    "http://stale.invalid/p",
                    headers={},
                    body=b"{}",
                    scrubber=self.scrubber,
                )
        self.assertEqual(err_ctx.exception.error_class, "upstream_error")
        open_spy3.assert_not_called()
        stale_post.close.assert_called_once()

    def test_provider_pool_ssl_eof_error_retry_and_boundaries(self) -> None:
        key = ("https", "stale.invalid", 443)
        fresh_conn = mock.MagicMock()
        fresh_conn.sock = mock.MagicMock()
        fresh_resp = mock.MagicMock(status=200, will_close=True)
        fresh_resp.length = 2
        fresh_resp.read.return_value = b"ok"
        fresh_resp.getheader.return_value = "close"
        fresh_conn.getresponse.return_value = fresh_resp

        # Reused socket ssl.SSLEOFError retries once for GET.
        stale_get = mock.MagicMock()
        stale_get.sock = mock.MagicMock()
        stale_get.getresponse.side_effect = ssl.SSLEOFError("get EOF")
        _common._PROVIDER_POOL.release(key, stale_get, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fresh_conn, "/p"),
        ) as open_get:
            st, data = _common.http_request(
                "GET",
                "https://stale.invalid/p",
                headers={},
                scrubber=self.scrubber,
            )
        self.assertEqual((st, data), (200, b"ok"))
        open_get.assert_called_once()
        stale_get.close.assert_called_once()

        # Pre-write ssl.SSLEOFError on reused socket retries POST once.
        stale_pre = mock.MagicMock()
        stale_pre.sock = mock.MagicMock()
        stale_pre.request.side_effect = ssl.SSLEOFError("pre-write EOF")
        _common._PROVIDER_POOL.release(key, stale_pre, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fresh_conn, "/p"),
        ) as open_pre:
            st, data = _common.http_request(
                "POST",
                "https://stale.invalid/p",
                headers={},
                body=b"{}",
                scrubber=self.scrubber,
            )
        self.assertEqual((st, data), (200, b"ok"))
        open_pre.assert_called_once()
        stale_pre.close.assert_called_once()

        # Post-write ssl.SSLEOFError on POST must NOT retry.
        stale_post = mock.MagicMock()
        stale_post.sock = mock.MagicMock()
        stale_post.getresponse.side_effect = ssl.SSLEOFError("post-write EOF")
        _common._PROVIDER_POOL.release(key, stale_post, True)
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection"
        ) as open_post:
            with self.assertRaises(BrokerError) as post_ctx:
                _common.http_request(
                    "POST",
                    "https://stale.invalid/p",
                    headers={},
                    body=b"{}",
                    scrubber=self.scrubber,
                )
        self.assertEqual(post_ctx.exception.error_class, "upstream_error")
        open_post.assert_not_called()
        stale_post.close.assert_called_once()

        # Fresh socket ssl.SSLEOFError must NOT retry even for GET.
        fresh_fail = mock.MagicMock()
        fresh_fail.sock = mock.MagicMock()
        fresh_fail.getresponse.side_effect = ssl.SSLEOFError("fresh EOF")
        with mock.patch(
            "laughing_octo_spork.providers._common.open_connection",
            return_value=(fresh_fail, "/p"),
        ) as open_fresh:
            with self.assertRaises(BrokerError) as fresh_ctx:
                _common.http_request(
                    "GET",
                    "https://stale.invalid/p",
                    headers={},
                    scrubber=self.scrubber,
                )
        self.assertEqual(fresh_ctx.exception.error_class, "upstream_error")
        open_fresh.assert_called_once()
        fresh_fail.close.assert_called_once()

    def test_s3_list_objects_reuses_keep_alive_connection(self) -> None:
        cfg = self._s3_cfg()
        client_ports: list[int] = []
        xml_body = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b"<ListBucketResult>"
            b"<IsTruncated>false</IsTruncated>"
            b"<Contents><Key>a.txt</Key><Size>3</Size>"
            b"<LastModified>2026-12-29T00:00:00Z</LastModified>"
            b"<ETag>&quot;abc&quot;</ETag></Contents>"
            b"</ListBucketResult>"
        )
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _s3_route(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                client_ports.append(int(req.client_address[1]))
                req.send_response(200)
                req.send_header("Content-Type", "application/xml")
                req.send_header("Content-Length", str(len(xml_body)))
                req.end_headers()
                req.wfile.write(xml_body)

            srv.add_route("GET", "/my-zone", _s3_route)
            for _ in range(5):
                res = s3.list_objects(
                    cfg,
                    self.scrubber,
                    endpoint_override=srv.url,
                )
                self.assertEqual(len(res["objects"]), 1)
            self.assertEqual(len(client_ports), 5)
            self.assertEqual(len(set(client_ports)), 1)
            _common.close_provider_pool()
            self.assertEqual(len(_common._PROVIDER_POOL._hosts), 0)

    def test_shared_http_status_classifier_and_scrub_error_body(self) -> None:
        from laughing_octo_spork.http_transport import (
            classify_http_status,
            map_http_error,
            scrub_error_body,
        )

        self.assertEqual(classify_http_status(401), "token_expired")
        self.assertEqual(
            classify_http_status(401, overrides={401: "auth_error"}),
            "auth_error",
        )
        self.assertEqual(classify_http_status(403), "policy_rejected")
        self.assertEqual(classify_http_status(404), "runtime_not_found")
        self.assertEqual(classify_http_status(429), "quota_exceeded")
        self.assertEqual(classify_http_status(504), "upstream_timeout")
        self.assertEqual(classify_http_status(502), "upstream_error")

        err = map_http_error(401, "bad auth", overrides={401: "auth_error"})
        self.assertEqual(err.error_class, "auth_error")
        self.assertEqual(err.http_status, 401)
        self.assertEqual(err.message, "bad auth")

        # Secret scrubbing happens before 300-character truncation.
        self.scrubber.register_secret("super-secret-value")
        raw = ("super-secret-value " + ("z" * 400)).encode("utf-8")
        scrubbed = scrub_error_body(raw, self.scrubber)
        self.assertEqual(len(scrubbed), 300)
        self.assertNotIn("super-secret-value", scrubbed)
        self.assertTrue(scrubbed.startswith("[REDACTED] "))

        # Non-XML 401/403/404 in S3 still fall back to upstream_error.
        for status in (401, 403, 404):
            s3_err = s3._parse_xml_error(
                b"<html>error</html>", status, self.scrubber
            )
            self.assertEqual(s3_err.error_class, "upstream_error")
            self.assertEqual(s3_err.message, f"S3 HTTP {status}")

    def test_provider_pool_liveness_probe_recovers_post_after_peer_fin(
        self,
    ) -> None:
        call_num = [0]
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _post_route(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                call_num[0] += 1
                body = b'{"ok": true}'
                req.send_response(200)
                req.send_header("Content-Type", "application/json")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)
                if call_num[0] == 1:
                    # Drop the TCP connection after replying (peer FIN)
                    # without sending Connection: close so client pools it.
                    req.close_connection = True

            srv.add_route("POST", "/mint", _post_route)
            st1, b1 = _common.http_request(
                "POST",
                f"{srv.url}/mint",
                headers={},
                body=b"{}",
                scrubber=self.scrubber,
            )
            self.assertEqual((st1, b1), (200, b'{"ok": true}'))
            # Wait briefly for the server's FIN to arrive on loopback.
            time.sleep(0.05)
            # Second POST probes liveness, discards dead socket, and succeeds.
            st2, b2 = _common.http_request(
                "POST",
                f"{srv.url}/mint",
                headers={},
                body=b"{}",
                scrubber=self.scrubber,
            )
            self.assertEqual((st2, b2), (200, b'{"ok": true}'))
            self.assertEqual(call_num[0], 2)

    def test_abort_provider_connections_unblocks_stalled_request(self) -> None:
        entered = threading.Event()
        calls = [0]
        with FakeUpstreamServer(keep_alive=True) as srv:
            def _hang(
                _req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                calls[0] += 1
                entered.set()
                srv.shutdown_event.wait(timeout=10.0)

            srv.add_route("GET", "/stall", _hang)
            errs: list[BrokerError] = []

            def _worker() -> None:
                try:
                    _common.http_request(
                        "GET",
                        f"{srv.url}/stall",
                        headers={},
                        scrubber=self.scrubber,
                    )
                except BrokerError as exc:
                    errs.append(exc)

            th = threading.Thread(target=_worker)
            th.start()
            try:
                self.assertTrue(entered.wait(timeout=3.0))
                t0 = time.monotonic()
                _common.abort_provider_connections()
                th.join(timeout=3.0)
                self.assertFalse(th.is_alive())
                self.assertLess(time.monotonic() - t0, 2.0)
            finally:
                srv.shutdown_event.set()
                th.join(timeout=3.0)
        self.assertEqual(calls[0], 1)
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].error_class, "upstream_error")

    def test_s3_list_objects_registers_ephemeral_signature(self) -> None:
        cfg = S3Config(
            endpoint_url="https://s3.example.com",
            region="us-east-1",
            bucket="my-zone",
            access_key_id="ak-list-sig",
            secret_access_key="sk-list-sig-secret",
        )
        captured_sig = [""]
        with FakeUpstreamServer() as srv:
            def _echo_sig(
                req: http.server.BaseHTTPRequestHandler, _raw: bytes
            ) -> None:
                auth = req.headers.get("Authorization", "")
                sig = auth.split("Signature=", 1)[1]
                captured_sig[0] = sig
                body = (
                    f"<Error><Code>SignatureDoesNotMatch</Code>"
                    f"<Message>bad sig {sig}</Message></Error>"
                ).encode("utf-8")
                req.send_response(403)
                req.send_header("Content-Type", "application/xml")
                req.send_header("Content-Length", str(len(body)))
                req.end_headers()
                req.wfile.write(body)
                req.wfile.flush()

            srv.add_route("GET", "/my-zone", _echo_sig)
            with self.assertRaises(BrokerError) as ctx:
                s3.list_objects(
                    cfg,
                    self.scrubber,
                    endpoint_override=srv.url,
                )
        self.assertTrue(captured_sig[0])
        self.assertNotIn(captured_sig[0], ctx.exception.message)
        self.assertIn("[REDACTED]", ctx.exception.message)

    def test_github_validate_repositories_rejects_owner_prefix_and_dots(
        self,
    ) -> None:
        self.assertEqual(
            github.validate_repositories(["  my-repo_1.0  "]),
            ["my-repo_1.0"],
        )
        for bad in (
            [],
            ["owner/repo"],
            ["../evil"],
            ["."],
            [".."],
            ["a/b/c"],
            ["bad name"],
        ):
            with self.assertRaises(BrokerError) as ctx:
                github.validate_repositories(bad)
            self.assertEqual(ctx.exception.error_class, "policy_rejected")
