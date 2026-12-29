"""Unit tests for colab_mcp.providers (gcp, github, bunny_s3)."""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import json
import unittest
import urllib.parse

from colab_mcp.config import (
    BrokerError,
    BunnyS3Config,
    GcpSaConfig,
    GitHubAppConfig,
)
from colab_mcp.providers import bunny_s3, gcp, github
from colab_mcp.scrub import SecretScrubber
from tests.helpers import FakeUpstreamServer, make_rsa_keypair_pem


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
    def setUp(self) -> None:
        self.priv_pem, _ = make_rsa_keypair_pem()
        self.scrubber = SecretScrubber()

    def test_gcp_jwt_and_mint(self) -> None:
        cfg = GcpSaConfig(
            project_id="sandbox-1",
            client_email="sa@sandbox-1.iam.gserviceaccount.com",
            private_key_pem=self.priv_pem,
            token_uri="https://oauth2.googleapis.com/token",
        )
        jwt_str = gcp.build_jwt_assertion(cfg, now_s=1000)
        claims = _decode_jwt_claims(jwt_str)
        self.assertEqual(claims["iss"], cfg.client_email)
        self.assertEqual(claims["scope"], gcp.GCP_COMPUTE_SCOPE)
        self.assertEqual(claims["exp"], 4600)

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

    def test_github_allowlist_and_mint(self) -> None:
        cfg = GitHubAppConfig(
            app_id="12345",
            installation_id="67890",
            private_key_pem=self.priv_pem,
        )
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
        # Signature matches reference AWS4-HMAC-SHA256 derivation.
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

    def test_bunny_list_and_xml_errors(self) -> None:
        cfg = BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="ak",
            secret_access_key="sk",
        )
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
                cfg, self.scrubber, endpoint_override=srv.url
            )
            self.assertEqual(res["objects"][0]["key"], "a.txt")
            self.assertEqual(res["objects"][0]["etag"], "abc")
            self.assertEqual(res["next_continuation_token"], "tok2")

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
            with self.assertRaises(BrokerError):
                bunny_s3.list_objects(
                    cfg, self.scrubber, limit=101, endpoint_override=srv.url
                )

    def test_gcp_jwt_scrubbed_on_upstream_error(self) -> None:
        cfg = GcpSaConfig(
            project_id="sandbox-1",
            client_email="sa@sandbox-1.iam.gserviceaccount.com",
            private_key_pem=self.priv_pem,
            token_uri="https://oauth2.googleapis.com/token",
        )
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
        cfg = BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="ak",
            secret_access_key="sk",
        )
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
        gcp_cfg = GcpSaConfig(
            project_id="sandbox-1",
            client_email="sa@sandbox-1.iam.gserviceaccount.com",
            private_key_pem=self.priv_pem,
            token_uri="https://oauth2.googleapis.com/token",
        )
        gh_cfg = GitHubAppConfig(
            app_id="12345",
            installation_id="67890",
            private_key_pem=self.priv_pem,
        )
        s3_cfg = BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="ak",
            secret_access_key="sk",
        )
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
        gcp_cfg = GcpSaConfig(
            project_id="sandbox-1",
            client_email="sa@sandbox-1.iam.gserviceaccount.com",
            private_key_pem=self.priv_pem,
            token_uri="https://oauth2.googleapis.com/token",
        )
        gh_cfg = GitHubAppConfig(
            app_id="12345",
            installation_id="67890",
            private_key_pem=self.priv_pem,
        )
        s3_cfg = BunnyS3Config(
            region="sg",
            bucket="my-zone",
            access_key_id="ak",
            secret_access_key="sk",
        )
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
