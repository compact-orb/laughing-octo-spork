"""Drift checks for documented module maps, tests, and lint config."""

from __future__ import annotations

import ast
import configparser
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_PKG_DIR = REPO_ROOT / "src" / "colab_mcp"
TESTS_DIR = REPO_ROOT / "tests"
AGENTS_MD = REPO_ROOT / "AGENTS.md"
EGM_MD = REPO_ROOT / "EGM.md"
DESIGN_MD = REPO_ROOT / "docs" / "designs" / "colab-broker-mcp.md"
FLAKE8_INI = REPO_ROOT / ".flake8"
LINT_SH = REPO_ROOT / "lint.sh"
HELPERS_PY = TESTS_DIR / "helpers.py"
DISPATCH_PY = SRC_PKG_DIR / "dispatch.py"
SCRUB_PY = SRC_PKG_DIR / "scrub.py"
SERVER_PY = SRC_PKG_DIR / "server.py"

_SRC_MOD_RE = re.compile(r"src/colab_mcp/[A-Za-z0-9_./-]+\.py")
_TEST_FILE_RE = re.compile(r"tests/test_[A-Za-z0-9_]+\.py")
_TOP_NUM_RE = re.compile(r"^(\d+)\.\s+")
_TREE_ENTRY_RE = re.compile(r"^(\s*)([A-Za-z0-9_]+(?:\.py|/))(?:\s|$)")
_RATE_TABLE_ROW_RE = re.compile(
    r"^\|\s*`([a-z0-9_]+)`\s*\|[^|]+\|\s*`(\d+)`\s*\|$", re.MULTILINE
)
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


def _discover_test_files() -> set[str]:
    return {
        path.relative_to(REPO_ROOT).as_posix()
        for path in TESTS_DIR.glob("test_*.py")
    }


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


def _extract_test_paths(section: str) -> set[str]:
    return {m.group(0) for m in _TEST_FILE_RE.finditer(section)}


def _extract_top_level_numbers(section: str) -> list[int]:
    in_fence = False
    numbers: list[int] = []
    for line in section.splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = _TOP_NUM_RE.match(line)
        if match:
            numbers.append(int(match.group(1)))
    return numbers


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


def _discover_scrubber_register_methods() -> set[str]:
    tree = ast.parse(SCRUB_PY.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "SecretScrubber":
            return {
                sub.name
                for sub in node.body
                if isinstance(sub, ast.FunctionDef)
                and sub.name.startswith("register_")
            }
    raise AssertionError("SecretScrubber class not found in scrub.py")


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


def _extract_core_modules_tree(design_text: str) -> set[str]:
    section = _extract_section(design_text, "### Core Modules", level=3)
    in_fence = False
    modules: set[str] = set()
    dir_stack: list[tuple[int, str]] = []
    for line in section.splitlines():
        if line.startswith("```"):
            if in_fence:
                break
            in_fence = True
            continue
        if not in_fence or line.strip() == "src/colab_mcp/":
            continue
        match = _TREE_ENTRY_RE.match(line)
        if not match:
            continue
        indent = len(match.group(1))
        name = match.group(2)
        while dir_stack and dir_stack[-1][0] >= indent:
            dir_stack.pop()
        if name.endswith("/"):
            dir_stack.append((indent, name.rstrip("/")))
        elif name != "__init__.py":
            parts = ["src", "colab_mcp"] + [d for _, d in dir_stack] + [name]
            modules.add("/".join(parts))
    return modules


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

    def test_agents_md_source_map_matches_src_colab_mcp(self) -> None:
        expected = _discover_pkg_modules()
        section = _extract_section(
            AGENTS_MD.read_text(encoding="utf-8"), "## Source Map", level=2
        )
        documented = _extract_src_paths(section)
        self._assert_matches(expected, documented, "AGENTS.md (Source Map)")

    def test_design_doc_module_maps_match_src_colab_mcp(self) -> None:
        expected = _discover_pkg_modules()
        design_text = DESIGN_MD.read_text(encoding="utf-8")

        core_documented = _extract_core_modules_tree(design_text)
        self._assert_matches(
            expected,
            core_documented,
            "docs/designs/colab-broker-mcp.md (Core Modules)",
        )

        phase_1b = _extract_section(
            design_text, "### Phase 1b:", level=3
        )
        phase_1b_documented = _extract_src_paths(phase_1b)
        self._assert_matches(
            expected,
            phase_1b_documented,
            "docs/designs/colab-broker-mcp.md (Phase 1b inventory)",
        )

    def test_design_doc_phase_1b_test_inventory_matches_tests_dir(
        self,
    ) -> None:
        expected = _discover_test_files()
        phase_1b = _extract_section(
            DESIGN_MD.read_text(encoding="utf-8"), "### Phase 1b:", level=3
        )
        documented = _extract_test_paths(phase_1b)
        self._assert_matches(
            expected,
            documented,
            "docs/designs/colab-broker-mcp.md (Phase 1b test suite)",
        )

    def test_design_doc_phase_1b_numbering_is_sequential(self) -> None:
        phase_1b = _extract_section(
            DESIGN_MD.read_text(encoding="utf-8"), "### Phase 1b:", level=3
        )
        numbers = _extract_top_level_numbers(phase_1b)
        self.assertGreater(len(numbers), 0)
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))

    def test_docs_match_flake8_config(self) -> None:
        max_len, max_complexity = _load_flake8_limits()
        line_setting = f"max-line-length = {max_len}"
        complexity_setting = f"max-complexity = {max_complexity}"
        for path in (AGENTS_MD, DESIGN_MD):
            text = path.read_text(encoding="utf-8")
            label = path.relative_to(REPO_ROOT).as_posix()
            self.assertIn(line_setting, text, f"{label} missing {line_setting}")
            self.assertIn(
                complexity_setting,
                text,
                f"{label} missing {complexity_setting}",
            )
            self.assertIn(
                "flake8 src tests",
                text,
                f"{label} missing 'flake8 src tests'",
            )
            self.assertNotIn(
                _STALE_FLAKE8_FLAG,
                text,
                f"{label} still cites stale {_STALE_FLAKE8_FLAG!r}",
            )

    def test_design_doc_unittest_commands_include_pythonpath(self) -> None:
        lint_text = LINT_SH.read_text(encoding="utf-8")
        self.assertIn(
            "PYTHONPATH=src python3 -W error::ResourceWarning "
            "-m unittest discover",
            lint_text,
        )
        normalized = re.sub(
            r"\s+", " ", DESIGN_MD.read_text(encoding="utf-8")
        )
        matches = list(
            re.finditer(
                r"(PYTHONPATH=src )?python3 -W error::ResourceWarning "
                r"-m unittest discover",
                normalized,
            )
        )
        self.assertGreaterEqual(len(matches), 2)
        for match in matches:
            self.assertEqual(
                match.group(1),
                "PYTHONPATH=src ",
                f"unittest discover command missing PYTHONPATH=src: "
                f"{match.group(0)!r}",
            )

    def test_design_doc_helpers_inventory_matches_tests_helpers(self) -> None:
        tree = ast.parse(HELPERS_PY.read_text(encoding="utf-8"))
        public_helpers = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))
            and not node.name.startswith("_")
        }
        self.assertTrue(public_helpers)
        phase_1b = _extract_section(
            DESIGN_MD.read_text(encoding="utf-8"), "### Phase 1b:", level=3
        )
        match = re.search(
            r"^\d+\.\s+`tests/helpers\.py`.*?(?=^\d+\.\s+|\Z)",
            phase_1b,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "tests/helpers.py entry missing")
        assert match is not None
        entry = match.group(0)
        for name in sorted(public_helpers):
            self.assertIn(
                name,
                entry,
                f"docs/designs/colab-broker-mcp.md missing helper {name!r}",
            )
        self.assertNotIn("credential fixture builders", entry)

    def test_design_doc_github_scrub_prefixes_match_scrub_py(self) -> None:
        scrub_src = SCRUB_PY.read_text(encoding="utf-8")
        m_gh = re.search(r"gh\[([a-z]+)\]_", scrub_src)
        self.assertIsNotNone(m_gh, "gh[...]_ regex not found in scrub.py")
        assert m_gh is not None
        self.assertIn("github_pat_", scrub_src)
        expected_class = f"gh[{m_gh.group(1)}]_*"
        expected_prefixes = [f"gh{ch}_" for ch in m_gh.group(1)]

        design_text = DESIGN_MD.read_text(encoding="utf-8")
        audit_sec = _extract_section(
            design_text, "### Audit Log Schema, Rotation & Secret Scrubbing", 3
        )
        phase_1b = _extract_section(design_text, "### Phase 1b:", level=3)
        m_scrub = re.search(
            r"^\d+\.\s+`src/colab_mcp/scrub\.py`.*?(?=^\d+\.\s+|\Z)",
            phase_1b,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(m_scrub, "scrub.py entry missing in Phase 1b")
        assert m_scrub is not None
        for label, sec in (
            ("Audit Log scrubbing", audit_sec),
            ("Phase 1b scrub.py", m_scrub.group(0)),
        ):
            self.assertIn(expected_class, sec, f"{label} missing pattern")
            self.assertIn("github_pat_*", sec, f"{label} missing github_pat_*")
            for prefix in expected_prefixes:
                self.assertIn(prefix, sec, f"{label} missing {prefix!r}")

    def test_design_doc_shutdown_pool_order_matches_server_py(self) -> None:
        server_src = SERVER_PY.read_text(encoding="utf-8")
        tree = ast.parse(server_src)
        main_calls: list[str] = []
        close_calls: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "main":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and isinstance(
                        sub.func, ast.Name
                    ):
                        main_calls.append(sub.func.id)
            elif (
                isinstance(node, ast.FunctionDef)
                and node.name == "server_close"
            ):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and isinstance(
                        sub.func, ast.Attribute
                    ):
                        close_calls.append(sub.func.attr)

        prov_idx = main_calls.index("close_provider_pool")
        cont_idx = main_calls.index("close_contents_pool")
        self.assertLess(prov_idx, cont_idx)
        self.assertIn("_wait_for_active_requests", close_calls)

        design_text = DESIGN_MD.read_text(encoding="utf-8")
        phase_1b = _extract_section(design_text, "### Phase 1b:", level=3)
        m_srv = re.search(
            r"^\d+\.\s+`src/colab_mcp/server\.py`.*?(?=^\d+\.\s+|\Z)",
            phase_1b,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(m_srv, "server.py entry missing in Phase 1b")
        assert m_srv is not None
        arch_sec = _extract_section(
            design_text, "### Runtime Architecture & Concurrency Lanes", 3
        )
        for label, sec in (
            ("Runtime Architecture", arch_sec),
            ("Phase 1b server.py", m_srv.group(0)),
        ):
            self.assertIn("_wait_for_active_requests(0.5)", sec, label)
            p_pos = sec.find("close_provider_pool()")
            c_pos = sec.find("close_contents_pool()")
            self.assertNotEqual(p_pos, -1, f"{label} missing provider pool")
            self.assertNotEqual(c_pos, -1, f"{label} missing contents pool")
            self.assertLess(
                p_pos,
                c_pos,
                f"{label} closes contents pool before provider pool",
            )

    def test_docs_rate_limits_match_dispatch_py(self) -> None:
        expected = _load_rate_limits()
        self.assertTrue(expected)

        arch_sec = _extract_section(
            DESIGN_MD.read_text(encoding="utf-8"),
            "### Runtime Architecture & Concurrency Lanes",
            level=3,
        )
        design_limits = {
            m.group(1): int(m.group(2))
            for m in _RATE_TABLE_ROW_RE.finditer(arch_sec)
        }
        self.assertEqual(
            design_limits,
            expected,
            "docs/designs/colab-broker-mcp.md RATE_LIMITS table drift",
        )

        egm_limits = _extract_egm_rate_limits(
            EGM_MD.read_text(encoding="utf-8")
        )
        self.assertEqual(
            egm_limits,
            expected,
            "EGM.md sliding 60s rate limits drift",
        )

    def test_docs_scrubber_contract_matches_scrub_py(self) -> None:
        register_methods = _discover_scrubber_register_methods()
        self.assertTrue(register_methods)

        design_text = DESIGN_MD.read_text(encoding="utf-8")
        audit_sec = _extract_section(
            design_text, "### Audit Log Schema, Rotation & Secret Scrubbing", 3
        )
        phase_1b = _extract_section(design_text, "### Phase 1b:", level=3)
        m_scrub = re.search(
            r"^\d+\.\s+`src/colab_mcp/scrub\.py`.*?(?=^\d+\.\s+|\Z)",
            phase_1b,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(m_scrub, "scrub.py entry missing in Phase 1b")
        assert m_scrub is not None

        for label, sec in (
            ("Audit Log scrubbing", audit_sec),
            ("Phase 1b scrub.py", m_scrub.group(0)),
        ):
            for method in sorted(register_methods):
                self.assertIn(
                    method,
                    sec,
                    f"docs/designs/colab-broker-mcp.md ({label}) "
                    f"missing {method!r}",
                )

        for path in (EGM_MD, AGENTS_MD, DESIGN_MD):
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
                    f"{label} regressed to stale single-ring phrase "
                    f"{phrase!r}",
                )
            for phrase in _STALE_REGEX_PEM_PHRASES:
                self.assertNotIn(
                    phrase,
                    normalized,
                    f"{label} regressed to stale regex-PEM phrase {phrase!r}",
                )
