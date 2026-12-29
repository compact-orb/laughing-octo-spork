"""Drift checks for documented src/colab_mcp module maps."""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_PKG_DIR = REPO_ROOT / "src" / "colab_mcp"
AGENTS_MD = REPO_ROOT / "AGENTS.md"
DESIGN_MD = REPO_ROOT / "docs" / "designs" / "colab-broker-mcp.md"

_SRC_MOD_RE = re.compile(r"src/colab_mcp/[A-Za-z0-9_./-]+\.py")
_TREE_ENTRY_RE = re.compile(r"^(\s*)([A-Za-z0-9_]+(?:\.py|/))(?:\s|$)")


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
