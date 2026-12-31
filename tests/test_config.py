"""Unit tests for laughing_octo_spork.config."""

from __future__ import annotations

import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from laughing_octo_spork.config import (
    ConfigError,
    _req_digits,
    load_config,
    parse_ascii_uint,
)
from tests.helpers import (
    cached_rsa_keypair_pem,
    overdeep_json_bytes,
    unsupported_oid_pkcs8_pem,
    write_json,
)


def _valid_adc() -> dict[str, str]:
    return {
        "type": "authorized_user",
        "client_id": "cid-123",
        "client_secret": "csec-123",
        "refresh_token": "rtok-123",
        "quota_project_id": "proj-1",
    }


class TestConfig(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.creds = os.path.join(self._tmp.name, "creds")
        self.state = os.path.join(self._tmp.name, "state")
        os.makedirs(self.creds)
        os.makedirs(self.state)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _env(self, **extra: str) -> dict[str, str]:
        env = {
            "LAUGHING_OCTO_SPORK_CREDENTIALS_DIR": self.creds,
            "LAUGHING_OCTO_SPORK_STATE_DIR": self.state,
        }
        env.update(extra)
        return env

    def test_missing_env_dirs_fails(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            load_config({})
        self.assertIn("LoadCredential", str(ctx.exception))
        with self.assertRaises(ConfigError):
            load_config({"LAUGHING_OCTO_SPORK_CREDENTIALS_DIR": self.creds})

    def test_missing_required_adc_fails(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            load_config(self._env())
        self.assertIn(self.creds, str(ctx.exception))
        self.assertIn("colab_adc.json", str(ctx.exception))

    def test_missing_quota_project_fails(self) -> None:
        adc = _valid_adc()
        del adc["quota_project_id"]
        write_json(os.path.join(self.creds, "colab_adc.json"), adc)
        with self.assertRaises(ConfigError) as ctx:
            load_config(self._env())
        self.assertIn("X-Goog-User-Project", str(ctx.exception))

    def test_optional_providers_unconfigured(self) -> None:
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        cfg = load_config(self._env())
        self.assertEqual(cfg.port, 8003)
        self.assertIsNone(cfg.gcp_sa)
        self.assertIsNone(cfg.github_app)
        self.assertIsNone(cfg.s3)

    def test_systemd_env_fallbacks(self) -> None:
        priv_pem, _ = cached_rsa_keypair_pem()
        # LoadCredential=laughing-octo-spork:<dir> flattens with ID_ prefix.
        prefixed_dir = os.path.join(self._tmp.name, "sys_prefixed")
        os.makedirs(prefixed_dir)
        prefix = "laughing-octo-spork_"
        write_json(
            os.path.join(prefixed_dir, f"{prefix}colab_adc.json"),
            _valid_adc(),
        )
        write_json(
            os.path.join(prefixed_dir, f"{prefix}gcp_sa.json"),
            {
                "type": "service_account",
                "project_id": "sandbox-p",
                "client_email": "sa@sandbox-p.iam.gserviceaccount.com",
                "private_key": priv_pem,
                "token_uri": "https://oauth2.googleapis.com/token",
            },
        )
        write_json(
            os.path.join(prefixed_dir, f"{prefix}github_app.json"),
            {"app_id": "11", "installation_id": "22"},
        )
        with open(
            os.path.join(prefixed_dir, f"{prefix}github_app.pem"),
            "w",
            encoding="utf-8",
        ) as fh:
            fh.write(priv_pem)
        write_json(
            os.path.join(prefixed_dir, f"{prefix}s3.json"),
            {
                "endpoint_url": "https://s3.example.com",
                "region": "us-east-1",
                "bucket": "zone-1",
                "access_key_id": "ak",
                "secret_access_key": "sk",
            },
        )
        cfg = load_config(
            {
                "CREDENTIALS_DIRECTORY": prefixed_dir,
                "STATE_DIRECTORY": self.state,
            }
        )
        self.assertEqual(cfg.credentials_dir, prefixed_dir)
        self.assertEqual(cfg.state_dir, self.state)
        self.assertIsNotNone(cfg.gcp_sa)
        self.assertIsNotNone(cfg.github_app)
        self.assertIsNotNone(cfg.s3)

        # Per-file LoadCredential= puts unprefixed files directly in the dir.
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        cfg_plain = load_config(
            {
                "CREDENTIALS_DIRECTORY": self.creds,
                "STATE_DIRECTORY": self.state,
            }
        )
        self.assertEqual(cfg_plain.credentials_dir, self.creds)
        self.assertIsNone(cfg_plain.gcp_sa)

        empty_dir = os.path.join(self._tmp.name, "sys_empty")
        os.makedirs(empty_dir)
        with self.assertRaises(ConfigError) as ctx:
            load_config(
                {
                    "CREDENTIALS_DIRECTORY": empty_dir,
                    "STATE_DIRECTORY": self.state,
                }
            )
        self.assertIn("colab_adc.json", str(ctx.exception))

    def test_unpaired_github_app_fails(self) -> None:
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        write_json(
            os.path.join(self.creds, "github_app.json"),
            {"app_id": "123", "installation_id": 456},
        )
        with self.assertRaises(ConfigError) as ctx:
            load_config(self._env())
        self.assertIn("github_app.pem", str(ctx.exception))
        self.assertNotIn("both exist or both omit", str(ctx.exception))

    def test_invalid_port_and_malformed_pem(self) -> None:
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        with self.assertRaises(ConfigError) as p1:
            load_config(self._env(LAUGHING_OCTO_SPORK_PORT="70000"))
        self.assertIn("1..65535", str(p1.exception))
        with self.assertRaises(ConfigError) as p2:
            load_config(self._env(LAUGHING_OCTO_SPORK_PORT="abc"))
        self.assertIn("1..65535", str(p2.exception))
        write_json(
            os.path.join(self.creds, "gcp_sa.json"),
            {
                "type": "service_account",
                "project_id": "p",
                "client_email": "a@b.iam.gserviceaccount.com",
                "private_key": "not-a-pem",
                "token_uri": "https://oauth2.googleapis.com/token",
            },
        )
        with self.assertRaises(ConfigError):
            load_config(self._env())

    def test_valid_full_config(self) -> None:
        priv_pem, _ = cached_rsa_keypair_pem()
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        write_json(
            os.path.join(self.creds, "gcp_sa.json"),
            {
                "type": "service_account",
                "project_id": "sandbox-p",
                "client_email": "sa@sandbox-p.iam.gserviceaccount.com",
                "private_key": priv_pem,
                "token_uri": "https://oauth2.googleapis.com/token",
            },
        )
        write_json(
            os.path.join(self.creds, "github_app.json"),
            {"app_id": 11, "installation_id": "22"},
        )
        with open(
            os.path.join(self.creds, "github_app.pem"), "w", encoding="utf-8"
        ) as fh:
            fh.write(priv_pem)
        write_json(
            os.path.join(self.creds, "s3.json"),
            {
                "endpoint_url": "https://s3.example.com/",
                "region": "us-east-1",
                "bucket": "zone-1",
                "access_key_id": "ak",
                "secret_access_key": "sk",
            },
        )
        cfg = load_config(self._env())
        self.assertIsNotNone(cfg.gcp_sa)
        self.assertIsNotNone(cfg.github_app)
        self.assertIsNotNone(cfg.s3)
        assert cfg.s3 is not None
        self.assertEqual(cfg.s3.endpoint_url, "https://s3.example.com")
        assert cfg.gcp_sa is not None
        assert cfg.github_app is not None
        self.assertIsInstance(cfg.gcp_sa.private_key, rsa.RSAPrivateKey)
        self.assertIsInstance(cfg.github_app.private_key, rsa.RSAPrivateKey)

    def test_non_rsa_key_raises_config_error(self) -> None:
        ec_pem = (
            ec.generate_private_key(ec.SECP256R1())
            .private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            .decode("ascii")
        )
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        write_json(
            os.path.join(self.creds, "gcp_sa.json"),
            {
                "type": "service_account",
                "project_id": "p",
                "client_email": "a@b.iam.gserviceaccount.com",
                "private_key": ec_pem,
                "token_uri": "https://oauth2.googleapis.com/token",
            },
        )
        with self.assertRaises(ConfigError) as ctx:
            load_config(self._env())
        self.assertIn("private key must be RSA", str(ctx.exception))

    def test_parse_ascii_uint_and_req_digits_reject_unicode(self) -> None:
        self.assertEqual(parse_ascii_uint("0"), 0)
        self.assertEqual(parse_ascii_uint("  42\t\n"), 42)
        huge_digits = "9" * 5000
        for bad in (
            "",
            "   ",
            "²",
            "٢",
            "-1",
            "12a",
            "\u00a042",
            huge_digits,
            "0" * 5000,
        ):
            self.assertIsNone(parse_ascii_uint(bad))

        self.assertEqual(
            _req_digits({"app_id": " 123 "}, "app_id", "github_app.json"),
            "123",
        )
        for bad_val in ("²", "٢", "", "   ", "0", 0, -5, True, huge_digits):
            with self.assertRaises(ConfigError):
                _req_digits(
                    {"app_id": bad_val}, "app_id", "github_app.json"
                )

    def test_port_and_s3_strict_validation(self) -> None:
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        for bad_port in ("8_0_0_3", "８００３", "+8003", "9" * 5000):
            with self.assertRaises(ConfigError):
                load_config(self._env(LAUGHING_OCTO_SPORK_PORT=bad_port))

        s3_path = os.path.join(self.creds, "s3.json")
        for bad_endpoint in (
            "",
            "http://s3.example.com",
            "https://",
            "https:///path",
            "https://[::1",
            "https://user:pass@s3.example.com",
            "https://s3.example.com?foo=bar",
            "https://s3.example.com#frag",
            "https://s3.example.com:notaport",
            "https://s3.example.com:99999",
        ):
            write_json(
                s3_path,
                {
                    "endpoint_url": bad_endpoint,
                    "region": "us-east-1",
                    "bucket": "zone-1",
                    "access_key_id": "ak",
                    "secret_access_key": "sk",
                },
            )
            with self.assertRaises(ConfigError):
                load_config(self._env())

        write_json(
            s3_path,
            {
                "endpoint_url": "https://s3.example.com:9000/prefix/",
                "region": "us-east-1",
                "bucket": "zone-1",
                "access_key_id": "ak",
                "secret_access_key": "sk",
            },
        )
        ok_cfg = load_config(self._env())
        assert ok_cfg.s3 is not None
        self.assertEqual(
            ok_cfg.s3.endpoint_url, "https://s3.example.com:9000/prefix"
        )

        for bad_region in ("sg/evil", "SG", "-sg", "sg-", "sg?x=1"):
            write_json(
                s3_path,
                {
                    "endpoint_url": "https://s3.example.com",
                    "region": bad_region,
                    "bucket": "zone-1",
                    "access_key_id": "ak",
                    "secret_access_key": "sk",
                },
            )
            with self.assertRaises(ConfigError):
                load_config(self._env())

        for bad_bucket in ("a/b", "a?b", "a#b", "a b", "..", "."):
            write_json(
                s3_path,
                {
                    "endpoint_url": "https://s3.example.com",
                    "region": "us-east-1",
                    "bucket": bad_bucket,
                    "access_key_id": "ak",
                    "secret_access_key": "sk",
                },
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(self._env())
            if bad_bucket in (".", ".."):
                self.assertIn("'.'", str(ctx.exception))
                self.assertIn("'..'", str(ctx.exception))

    def test_oversized_int_credential_file_raises_config_error(self) -> None:
        adc_path = os.path.join(self.creds, "colab_adc.json")
        oversized = ('{"big": ' + ("9" * 4301) + "}").encode("utf-8")
        with open(adc_path, "wb") as fh:
            fh.write(oversized)
        with self.assertRaises(ConfigError) as ctx:
            load_config(self._env())
        self.assertIn("colab_adc.json", str(ctx.exception))

    def test_non_utf8_and_overdeep_credential_files_raise_config_error(
        self,
    ) -> None:
        sentinel = "TOP_SECRET_CREDENTIAL_VALUE_999"
        adc_path = os.path.join(self.creds, "colab_adc.json")

        # 1) Non-UTF-8 colab_adc.json -> ConfigError naming file, no leak.
        with open(adc_path, "wb") as fh:
            fh.write(b"\xff\xfe" + sentinel.encode("ascii"))
        with self.assertRaises(ConfigError) as u_ctx:
            load_config(self._env())
        self.assertIn("colab_adc.json", str(u_ctx.exception))
        self.assertNotIn(sentinel, str(u_ctx.exception))

        # 2) Over-deep JSON nesting in colab_adc.json -> ConfigError.
        over_body = overdeep_json_bytes()
        with open(adc_path, "wb") as fh:
            fh.write(over_body)
        with self.assertRaises(ConfigError) as r_ctx:
            load_config(self._env())
        self.assertIn("colab_adc.json", str(r_ctx.exception))

        # 3) Binary DER github_app.pem -> ConfigError naming file, no leak.
        write_json(adc_path, _valid_adc())
        write_json(
            os.path.join(self.creds, "github_app.json"),
            {"app_id": "11", "installation_id": "22"},
        )
        priv_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        der_bytes = priv_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pem_path = os.path.join(self.creds, "github_app.pem")
        with open(pem_path, "wb") as fh:
            fh.write(der_bytes + sentinel.encode("ascii"))
        with self.assertRaises(ConfigError) as d_ctx:
            load_config(self._env())
        self.assertIn("github_app.pem", str(d_ctx.exception))
        self.assertNotIn(sentinel, str(d_ctx.exception))

        # 4) Systemd LoadCredential-prefixed binary DER github_app.pem.
        prefixed_dir = os.path.join(self._tmp.name, "sys_der")
        os.makedirs(prefixed_dir)
        prefix = "laughing-octo-spork_"
        write_json(
            os.path.join(prefixed_dir, f"{prefix}colab_adc.json"),
            _valid_adc(),
        )
        write_json(
            os.path.join(prefixed_dir, f"{prefix}github_app.json"),
            {"app_id": "11", "installation_id": "22"},
        )
        with open(
            os.path.join(prefixed_dir, f"{prefix}github_app.pem"), "wb"
        ) as fh:
            fh.write(der_bytes)
        with self.assertRaises(ConfigError) as s_ctx:
            load_config(
                {
                    "CREDENTIALS_DIRECTORY": prefixed_dir,
                    "STATE_DIRECTORY": self.state,
                }
            )
        self.assertIn(f"{prefix}github_app.pem", str(s_ctx.exception))

    def test_unsupported_algorithm_pem_raises_config_error(self) -> None:
        bad_pem = unsupported_oid_pkcs8_pem()
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())

        # 1) gcp_sa.json with unsupported-OID PKCS#8 PEM -> ConfigError.
        gcp_path = os.path.join(self.creds, "gcp_sa.json")
        write_json(
            gcp_path,
            {
                "type": "service_account",
                "project_id": "p",
                "client_email": "a@b.iam.gserviceaccount.com",
                "private_key": bad_pem,
                "token_uri": "https://oauth2.googleapis.com/token",
            },
        )
        with self.assertRaises(ConfigError) as g_ctx:
            load_config(self._env())
        self.assertIn("invalid private key PEM", str(g_ctx.exception))
        os.remove(gcp_path)

        # 2) github_app.pem with unsupported-OID PKCS#8 PEM -> ConfigError.
        write_json(
            os.path.join(self.creds, "github_app.json"),
            {"app_id": "11", "installation_id": "22"},
        )
        with open(
            os.path.join(self.creds, "github_app.pem"), "w", encoding="utf-8"
        ) as fh:
            fh.write(bad_pem)
        with self.assertRaises(ConfigError) as gh_ctx:
            load_config(self._env())
        self.assertIn("invalid private key PEM", str(gh_ctx.exception))

    def test_gcp_sa_token_uri_validation_and_trailing_slash(self) -> None:
        priv_pem, _ = cached_rsa_keypair_pem()
        write_json(os.path.join(self.creds, "colab_adc.json"), _valid_adc())
        gcp_path = os.path.join(self.creds, "gcp_sa.json")

        for bad_uri in (
            "http://oauth2.googleapis.com/token",
            "https://",
            "https:///token",
            "https://[::1/token",
            "https://oauth2.googleapis.com:notaport/token",
            "https://oauth2.googleapis.com:99999/token",
            "https://user:pass@oauth2.googleapis.com/token",
        ):
            write_json(
                gcp_path,
                {
                    "type": "service_account",
                    "project_id": "p",
                    "client_email": "a@b.iam.gserviceaccount.com",
                    "private_key": priv_pem,
                    "token_uri": bad_uri,
                },
            )
            with self.assertRaises(ConfigError):
                load_config(self._env())

        # Exact trailing slash is preserved for JWT aud signing.
        trailing_uri = "https://oauth2.googleapis.com/token/"
        write_json(
            gcp_path,
            {
                "type": "service_account",
                "project_id": "p",
                "client_email": "a@b.iam.gserviceaccount.com",
                "private_key": priv_pem,
                "token_uri": trailing_uri,
            },
        )
        cfg = load_config(self._env())
        assert cfg.gcp_sa is not None
        self.assertEqual(cfg.gcp_sa.token_uri, trailing_uri)
