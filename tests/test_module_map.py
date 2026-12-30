"""Drift checks for documented module maps, tests, and lint config."""

from __future__ import annotations

import ast
import configparser
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_PKG_DIR = REPO_ROOT / "src" / "laughing_octo_spork"
AGENTS_MD = REPO_ROOT / "AGENTS.md"
EGM_MD = REPO_ROOT / "EGM.md"
README_MD = REPO_ROOT / "README.md"
FLAKE8_INI = REPO_ROOT / ".flake8"
LINT_SH = REPO_ROOT / "lint.sh"
DISPATCH_PY = SRC_PKG_DIR / "dispatch.py"

_SRC_MOD_RE = re.compile(r"src/laughing_octo_spork/[A-Za-z0-9_./-]+\.py")
_EGM_RATE_ENTRY_RE = re.compile(
    r"`([a-z0-9_]+)`(?:\s+\([^)]+\))?\s+`(\d+)/min`"
)
_STALE_FLAKE8_FLAG = "flake8 --max-line-length=80"
_STALE_SINGLE_RING_PHRASES = (
    "64 total entries",
    "max 64 entries total",
    "caps total entries at 64",
    "in-process TTL set",
    "Mutex-guarded TTL set",
)
_STALE_REGEX_PEM_PHRASES = (
    "PEM blocks, and AWS query params",
    "tokens and PEM blocks",
)


def _discover_pkg_modules() -> set[str]:
    modules: set[str] = set()
    for path in SRC_PKG_DIR.rglob("*.py"):
        if path.name == "__init__.py":
            continue
        modules.add(path.relative_to(REPO_ROOT).as_posix())
    return modules


def _extract_section(text: str, heading: str, level: int) -> str:
    prefix = "#" * level + " "
    lines = text.splitlines()
    start: int | None = None
    for idx, line in enumerate(lines):
        if line.startswith(heading):
            start = idx + 1
            break
    if start is None:
        raise AssertionError(f"heading not found: {heading!r}")
    out: list[str] = []
    for line in lines[start:]:
        if line.startswith("#") and len(line) - len(line.lstrip("#")) <= level:
            if line.lstrip("#").startswith(" "):
                break
        if line.startswith(prefix):
            break
        out.append(line)
    return "\n".join(out)


def _extract_src_paths(section: str) -> set[str]:
    return {
        m.group(0)
        for m in _SRC_MOD_RE.finditer(section)
        if not m.group(0).endswith("/__init__.py")
    }


def _load_flake8_limits() -> tuple[str, str]:
    parser = configparser.ConfigParser()
    parser.read(FLAKE8_INI, encoding="utf-8")
    section = parser["flake8"]
    return section["max-line-length"].strip(), section["max-complexity"].strip()


def _load_rate_limits() -> dict[str, int]:
    tree = ast.parse(DISPATCH_PY.read_text(encoding="utf-8"))
    for node in tree.body:
        value: ast.expr | None = None
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "RATE_LIMITS"
        ):
            value = node.value
        elif isinstance(node, ast.Assign):
            if any(
                isinstance(t, ast.Name) and t.id == "RATE_LIMITS"
                for t in node.targets
            ):
                value = node.value
        if value is not None:
            raw = ast.literal_eval(value)
            if not isinstance(raw, dict) or not all(
                isinstance(k, str) and isinstance(v, int)
                for k, v in raw.items()
            ):
                raise AssertionError("RATE_LIMITS must be dict[str, int]")
            return dict(raw)
    raise AssertionError("RATE_LIMITS assignment not found in dispatch.py")


def _extract_egm_rate_limits(egm_text: str) -> dict[str, int]:
    section = _extract_section(egm_text, "## MCP Wire Contract", level=2)
    match = re.search(
        r"^- Sliding 60s rate limits:.*?(?=^- |\Z)",
        section,
        re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError("Sliding 60s rate limits bullet not found in EGM")
    normalized = re.sub(r"\s+", " ", match.group(0))
    return {
        m.group(1): int(m.group(2))
        for m in _EGM_RATE_ENTRY_RE.finditer(normalized)
    }


class TestModuleMapDrift(unittest.TestCase):
    def _assert_matches(
        self, expected: set[str], documented: set[str], location: str
    ) -> None:
        missing = sorted(expected - documented)
        stale = sorted(documented - expected)
        if missing or stale:
            parts: list[str] = [f"Module map drift in {location}:"]
            if missing:
                parts.append("  missing: " + ", ".join(missing))
            if stale:
                parts.append("  stale: " + ", ".join(stale))
            self.fail("\n".join(parts))

    def test_agents_md_source_map_matches_package(self) -> None:
        expected = _discover_pkg_modules()
        section = _extract_section(
            AGENTS_MD.read_text(encoding="utf-8"), "## Source Map", level=2
        )
        documented = _extract_src_paths(section)
        self._assert_matches(expected, documented, "AGENTS.md (Source Map)")

    def test_docs_match_flake8_config(self) -> None:
        max_len, max_complexity = _load_flake8_limits()
        line_setting = f"max-line-length = {max_len}"
        complexity_setting = f"max-complexity = {max_complexity}"
        text = AGENTS_MD.read_text(encoding="utf-8")
        self.assertIn(line_setting, text)
        self.assertIn(complexity_setting, text)
        self.assertIn("flake8 src tests", text)
        self.assertNotIn(_STALE_FLAKE8_FLAG, text)

    def test_lint_sh_uses_pythonpath_src(self) -> None:
        lint_text = LINT_SH.read_text(encoding="utf-8")
        self.assertIn(
            "PYTHONPATH=src python3 -W error::ResourceWarning "
            "-m unittest discover",
            lint_text,
        )

    def test_docs_rate_limits_match_dispatch_py(self) -> None:
        expected = _load_rate_limits()
        self.assertTrue(expected)
        egm_limits = _extract_egm_rate_limits(
            EGM_MD.read_text(encoding="utf-8")
        )
        self.assertEqual(
            egm_limits,
            expected,
            "EGM.md sliding 60s rate limits drift",
        )

    def test_docs_scrubber_contract_matches_scrub_py(self) -> None:
        for path in (EGM_MD, AGENTS_MD):
            normalized = re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))
            label = path.relative_to(REPO_ROOT).as_posix()
            self.assertIn(
                "_scrub_pem",
                normalized,
                f"{label} missing linear-pass _scrub_pem reference",
            )
            for phrase in _STALE_SINGLE_RING_PHRASES:
                self.assertNotIn(
                    phrase,
                    normalized,
                    f"{label} regressed to stale phrase {phrase!r}",
                )
            for phrase in _STALE_REGEX_PEM_PHRASES:
                self.assertNotIn(
                    phrase,
                    normalized,
                    f"{label} regressed to stale regex-PEM phrase {phrase!r}",
                )

    def test_docs_sse_keepalive_and_audit_degraded_contract(self) -> None:
        egm_text = EGM_MD.read_text(encoding="utf-8")
        egm_wire = re.sub(
            r"\s+",
            " ",
            _extract_section(egm_text, "## MCP Wire Contract", level=2),
        )
        for token in (
            "15s",
            ": keepalive\\n\\n",
            "wait_for_upstream_response()",
            "sse_relay.py",
            "_finish_sse()",
            "server.py",
            "`data:`",
        ):
            self.assertIn(token, egm_wire, f"EGM.md wire missing {token!r}")

        egm_audit = re.sub(
            r"\s+",
            " ",
            _extract_section(
                egm_text, "## Two-Phase Audit & Scrubbing", level=2
            ),
        )
        for token in (
            "_mark_audit_degraded()",
            "dispatch.py",
            "pre-header keepalives",
            "sse_relayed",
        ):
            self.assertIn(token, egm_audit, f"EGM.md audit missing {token!r}")
        self.assertNotIn(
            "an already-started `execute_code` SSE stream cannot be modified",
            egm_audit,
        )

        agents_map = re.sub(
            r"\s+",
            " ",
            _extract_section(
                AGENTS_MD.read_text(encoding="utf-8"),
                "## Source Map",
                level=2,
            ),
        )
        self.assertIn("wait_for_upstream_response()", agents_map)
        self.assertIn("15s SSE keepalive comments", agents_map)

        readme_proxy = re.sub(
            r"\s+",
            " ",
            _extract_section(
                README_MD.read_text(encoding="utf-8"),
                "## Reverse Proxy & Authentication",
                level=2,
            ),
        )
        self.assertIn("15s `: keepalive` SSE comments", readme_proxy)
        self.assertIn("`execute_code`", readme_proxy)

    def test_docs_connection_token_redaction_contract(self) -> None:
        egm_audit = re.sub(
            r"\s+",
            " ",
            _extract_section(
                EGM_MD.read_text(encoding="utf-8"),
                "## Two-Phase Audit & Scrubbing",
                level=2,
            ),
        )
        for token in (
            "connectionInfo.token",
            "upstream_colab.py",
            "embedded",
            "unicode-escaped",
            "sse.py",
            "`dict`, `list`, and `str`",
            "redact_payload",
            "non-data lines",
        ):
            self.assertIn(
                token, egm_audit, f"EGM.md redaction missing {token!r}"
            )
