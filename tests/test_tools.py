"""Unit tests for concurrent token injection in laughing_octo_spork.tools."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from typing import Any
from unittest import mock

from laughing_octo_spork.audit import AuditLogger
from laughing_octo_spork.config import (
    AppConfig,
    BrokerError,
    ColabAdcConfig,
    GcpSaConfig,
    GitHubAppConfig,
)
from laughing_octo_spork.dispatch import CONTROL_CONCURRENCY
from laughing_octo_spork.providers import github
from laughing_octo_spork.scrub import SecretScrubber
from laughing_octo_spork.tools import (
    CUSTOM_TOOL_MAP,
    ProviderAdapters,
    ToolContext,
    _run_inject_gcp_token,
    _run_inject_github_token,
    validate_tool_schema,
)
from tests.helpers import cached_rsa_keypair_pem


def _make_cfg(state_dir: str) -> AppConfig:
    priv = cached_rsa_keypair_pem()[0]
    return AppConfig(
        host="127.0.0.1",
        port=0,
        credentials_dir=state_dir,
        state_dir=state_dir,
        colab_adc=ColabAdcConfig("cid", "csec", "rtok", "qp"),
        gcp_sa=GcpSaConfig(
            "sandbox-1",
            "sa@sandbox-1.iam.gserviceaccount.com",
            priv,
            "https://oauth2.googleapis.com/token",
        ),
        github_app=GitHubAppConfig("1", "2", priv),
        s3=None,
    )


def _fake_gcp_minted(tok: str = "ya29.concurrent-gcp") -> dict[str, Any]:
    return {
        "token": tok,
        "project_id": "sandbox-1",
        "scope": "https://www.googleapis.com/auth/compute",
        "token_fingerprint": "sha256:gcp123456789",
        "expires_at": "2026-12-29T11:00:00Z",
        "env": {"CLOUDSDK_CORE_PROJECT": "sandbox-1"},
    }


def _fake_gh_minted(tok: str = "ghs_concurrent_gh") -> dict[str, Any]:
    return {
        "token": tok,
        "repositories": "all",
        "permissions": dict(github.DEFAULT_PERMISSIONS),
        "token_fingerprint": "sha256:gh1234567890",
        "expires_at": "2026-12-29T11:00:00Z",
        "setup": "export GH_TOKEN=...",
    }


class TestConcurrentTokenInjection(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.scrubber = SecretScrubber()
        self.audit = AuditLogger(self._tmp.name, self.scrubber)
        self.cfg = _make_cfg(self._tmp.name)

    def tearDown(self) -> None:
        self.audit.close()
        self._tmp.cleanup()

    def _ctx(
        self,
        upstream: Any,
        providers: ProviderAdapters,
    ) -> ToolContext:
        return ToolContext(
            config=self.cfg,
            scrubber=self.scrubber,
            audit=self.audit,
            upstream=upstream,
            providers=providers,
        )

    def test_gcp_and_github_lookup_and_mint_run_concurrently(self) -> None:
        for is_gcp in (True, False):
            barrier = threading.Barrier(2, timeout=2.0)
            upstream = mock.MagicMock()

            def _slow_lookup(*_a: Any, **_kw: Any) -> tuple[str, str]:
                barrier.wait()
                return "https://rt.example", "rt-proxy-tok"

            def _slow_gcp(*_a: Any, **_kw: Any) -> dict[str, Any]:
                barrier.wait()
                return _fake_gcp_minted()

            def _slow_gh(*_a: Any, **_kw: Any) -> dict[str, Any]:
                barrier.wait()
                return _fake_gh_minted()

            upstream.get_runtime_connection_info.side_effect = _slow_lookup
            writer = mock.MagicMock(return_value=False)
            ctx = self._ctx(
                upstream,
                ProviderAdapters(
                    mint_gcp_token=_slow_gcp,
                    mint_github_token=_slow_gh,
                    contents_ensure_dir_and_put_file=writer,
                ),
            )
            if is_gcp:
                out, summary = _run_inject_gcp_token(
                    ctx, {"runtime_id": "runtimes/1"}, "req-par-gcp"
                )
            else:
                out, summary = _run_inject_github_token(
                    ctx, {"runtime_id": "runtimes/1"}, "req-par-gh"
                )
            self.assertIn("token_fingerprint", out)
            self.assertIn("token_fingerprint", summary)
            writer.assert_called_once()

    def test_error_precedence_runtime_lookup_beats_mint_error(self) -> None:
        upstream = mock.MagicMock()
        upstream.get_runtime_connection_info.side_effect = BrokerError(
            "runtime_not_found", "runtime missing", 404
        )
        writer = mock.MagicMock()

        def _fail_mint(*_a: Any, **_kw: Any) -> dict[str, Any]:
            time.sleep(0.02)
            raise BrokerError("auth_error", "mint failed", 401)

        ctx = self._ctx(
            upstream,
            ProviderAdapters(
                mint_gcp_token=_fail_mint,
                mint_github_token=_fail_mint,
                contents_ensure_dir_and_put_file=writer,
            ),
        )
        for runner in (_run_inject_gcp_token, _run_inject_github_token):
            with self.assertRaises(BrokerError) as err_ctx:
                runner(ctx, {"runtime_id": "runtimes/missing"}, "req-both")
            self.assertEqual(err_ctx.exception.error_class, "runtime_not_found")
        writer.assert_not_called()

    def test_partial_failure_waits_and_scrubs_surviving_token(self) -> None:
        # Case 1: runtime lookup fails while mint succeeds -> minted token
        # must still be registered in scrubber and write skipped.
        mint_done = threading.Event()
        upstream = mock.MagicMock()
        upstream.get_runtime_connection_info.side_effect = BrokerError(
            "runtime_not_found", "missing runtime", 404
        )
        writer = mock.MagicMock()

        def _delayed_mint(*_a: Any, **_kw: Any) -> dict[str, Any]:
            time.sleep(0.03)
            mint_done.set()
            return _fake_gcp_minted("ya29.MUST_BE_SCRUBBED_SECRET")

        ctx = self._ctx(
            upstream,
            ProviderAdapters(
                mint_gcp_token=_delayed_mint,
                contents_ensure_dir_and_put_file=writer,
            ),
        )
        with self.assertRaises(BrokerError) as err_ctx:
            _run_inject_gcp_token(
                ctx, {"runtime_id": "runtimes/1"}, "req-partial-1"
            )
        self.assertEqual(err_ctx.exception.error_class, "runtime_not_found")
        self.assertEqual(
            err_ctx.exception.audit_summary,
            {
                "token_fingerprint": "sha256:gcp123456789",
                "expires_at": "2026-12-29T11:00:00Z",
            },
        )
        self.assertTrue(mint_done.is_set())
        writer.assert_not_called()
        scrubbed = self.scrubber.scrub_text(
            "leaked ya29.MUST_BE_SCRUBBED_SECRET here"
        )
        self.assertNotIn("ya29.MUST_BE_SCRUBBED_SECRET", scrubbed)

        # Partial minted dict copies only present keys without KeyError, and
        # non-BrokerError exceptions pass through untouched.
        upstream_part = mock.MagicMock()
        upstream_part.get_runtime_connection_info.side_effect = BrokerError(
            "runtime_not_found", "missing", 404
        )
        ctx_part = self._ctx(
            upstream_part,
            ProviderAdapters(
                mint_gcp_token=mock.MagicMock(
                    return_value={
                        "token": "ya29.partial",
                        "token_fingerprint": "sha256:onlyfp",
                    }
                ),
                contents_ensure_dir_and_put_file=writer,
            ),
        )
        with self.assertRaises(BrokerError) as part_ctx:
            _run_inject_gcp_token(
                ctx_part, {"runtime_id": "runtimes/1"}, "req-partial-fp"
            )
        self.assertEqual(
            part_ctx.exception.audit_summary,
            {"token_fingerprint": "sha256:onlyfp"},
        )

        upstream_rt = mock.MagicMock()
        upstream_rt.get_runtime_connection_info.side_effect = RuntimeError(
            "boom"
        )
        ctx_rt = self._ctx(
            upstream_rt,
            ProviderAdapters(
                mint_gcp_token=mock.MagicMock(return_value=_fake_gcp_minted()),
                contents_ensure_dir_and_put_file=writer,
            ),
        )
        with self.assertRaises(RuntimeError):
            _run_inject_gcp_token(
                ctx_rt, {"runtime_id": "runtimes/1"}, "req-partial-rt"
            )

        # Case 2: mint fails while runtime lookup succeeds -> runtime proxy
        # token must be registered in scrubber and write skipped.
        upstream2 = mock.MagicMock()
        upstream2.get_runtime_connection_info.return_value = (
            "https://rt.example",
            "rt-proxy-MUST-SCRUB",
        )
        ctx2 = self._ctx(
            upstream2,
            ProviderAdapters(
                mint_github_token=mock.MagicMock(
                    side_effect=BrokerError("auth_error", "gh fail", 401)
                ),
                contents_ensure_dir_and_put_file=writer,
            ),
        )
        with self.assertRaises(BrokerError) as err_ctx2:
            _run_inject_github_token(
                ctx2, {"runtime_id": "runtimes/1"}, "req-partial-2"
            )
        self.assertEqual(err_ctx2.exception.error_class, "auth_error")
        writer.assert_not_called()
        self.assertNotIn(
            "rt-proxy-MUST-SCRUB",
            self.scrubber.scrub_text("err rt-proxy-MUST-SCRUB"),
        )

    def test_malformed_runtime_url_preserves_audit_summary_and_no_dial(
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
            upstream = mock.MagicMock()
            proxy_tok = f"proxy-tok-{bad_url}"
            upstream.get_runtime_connection_info.return_value = (
                bad_url,
                proxy_tok,
            )
            ctx = self._ctx(
                upstream,
                ProviderAdapters(
                    mint_gcp_token=mock.MagicMock(
                        return_value=_fake_gcp_minted()
                    ),
                    mint_github_token=mock.MagicMock(
                        return_value=_fake_gh_minted()
                    ),
                ),
            )
            with mock.patch("socket.create_connection") as dial_mock:
                for runner, exp_fp in (
                    (_run_inject_gcp_token, "sha256:gcp123456789"),
                    (_run_inject_github_token, "sha256:gh1234567890"),
                ):
                    with self.assertRaises(BrokerError) as err_ctx:
                        runner(ctx, {"runtime_id": "runtimes/1"}, "req-badurl")
                    self.assertEqual(
                        err_ctx.exception.error_class, "upstream_error"
                    )
                    self.assertEqual(
                        err_ctx.exception.audit_summary,
                        {
                            "token_fingerprint": exp_fp,
                            "expires_at": "2026-12-29T11:00:00Z",
                        },
                    )
                dial_mock.assert_not_called()
            self.assertNotIn(proxy_tok, self.scrubber.scrub_text(proxy_tok))

    def test_peak_threads_stay_below_tasks_max_under_control_concurrency(
        self,
    ) -> None:
        barrier = threading.Barrier(CONTROL_CONCURRENCY)
        peak_threads = [0]
        lock = threading.Lock()
        upstream = mock.MagicMock()
        upstream.get_runtime_connection_info.return_value = (
            "https://rt.example",
            "rt-tok",
        )

        def _mint(*_a: Any, **_kw: Any) -> dict[str, Any]:
            barrier.wait(timeout=3.0)
            cnt = threading.active_count()
            with lock:
                peak_threads[0] = max(peak_threads[0], cnt)
            return _fake_gcp_minted()

        ctx = self._ctx(
            upstream,
            ProviderAdapters(
                mint_gcp_token=_mint,
                contents_ensure_dir_and_put_file=mock.MagicMock(
                    return_value=False
                ),
            ),
        )
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                _run_inject_gcp_token(
                    ctx, {"runtime_id": f"runtimes/{idx}"}, f"req-t-{idx}"
                )
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=_worker, args=(i,))
            for i in range(CONTROL_CONCURRENCY)
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5.0)
        self.assertEqual(errors, [])
        self.assertLess(peak_threads[0], 32)

    def test_close_token_inject_executor_non_blocking_with_stalled_worker(
        self,
    ) -> None:
        from laughing_octo_spork import tools as tools_mod

        started = threading.Event()
        release = threading.Event()
        executor = tools_mod._get_token_inject_executor()

        def _blocked() -> None:
            started.set()
            release.wait(timeout=5.0)

        fut = executor.submit(_blocked)
        try:
            self.assertTrue(started.wait(timeout=2.0))
            t0 = time.monotonic()
            tools_mod.close_token_inject_executor(wait=False)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5)
            self.assertIsNone(tools_mod._TOKEN_INJECT_EXECUTOR)
        finally:
            release.set()
            fut.result(timeout=5.0)


class TestToolSchemas(unittest.TestCase):
    def test_inject_github_token_documents_non_empty_repositories(
        self,
    ) -> None:
        tool = CUSTOM_TOOL_MAP["inject_github_token"]
        repo_schema = tool["inputSchema"]["properties"]["repositories"]
        desc = repo_schema["description"]
        self.assertIn("non-empty", desc.lower())
        self.assertNotIn("minItems", repo_schema)
        self.assertIsNone(
            validate_tool_schema(
                "inject_github_token",
                {"runtime_id": "runtimes/1", "repositories": []},
            )
        )
        with self.assertRaises(BrokerError) as err_ctx:
            github.validate_repositories([])
        self.assertEqual(err_ctx.exception.error_class, "policy_rejected")
