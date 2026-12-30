"""Drift checks for documented module maps, tests, and lint config."""

from __future__ import annotations

import configparser
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_PKG_DIR = REPO_ROOT / "src" / "colab_mcp"
TESTS_DIR = REPO_ROOT / "tests"
AGENTS_MD = REPO_ROOT / "AGENTS.md"
DESIGN_MD = REPO_ROOT / "docs" / "designs" / "colab-broker-mcp.md"
FLAKE8_INI = REPO_ROOT / ".flake8"

_SRC_MOD_RE = re.compile(r"src/colab_mcp/[A-Za-z0-9_./-]+\.py")
_TEST_FILE_RE = re.compile(r"tests/test_[A-Za-z0-9_]+\.py")
_TOP_NUM_RE = re.compile(r"^(\d+)\.\s+")
_TREE_ENTRY_RE = re.compile(r"^(\s*)([A-Za-z0-9_]+(?:\.py|/))(?:\s|$)")
_STALE_FLAKE8_FLAG = "flake8 --max-line-length=80"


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
