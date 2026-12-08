#!/usr/bin/env python3
"""Fail if the project imports anything outside the Python standard library."""

from __future__ import annotations

import ast
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = [ROOT / "meowgate.py", *sorted((ROOT / "tests").glob("*.py")), *sorted((ROOT / "scripts").glob("*.py"))]
STDLIB = set(getattr(sys, "stdlib_module_names", ()))


def top_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Import):
        names = [alias.name.split(".", 1)[0] for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        if node.level:
            return None
        names = [(node.module or "").split(".", 1)[0]]
    else:
        return None
    for name in names:
        if name and name not in STDLIB and name not in {"meowgate", "test_meowgate"}:
            return name
    return None


def main() -> int:
    if not STDLIB:
        print("warning: sys.stdlib_module_names unavailable; import check skipped", file=sys.stderr)
        return 0
    failures = []
    checked = 0
    for path in FILES:
        if not path.exists():
            continue
        checked += 1
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            failures.append(f"{path}: syntax error: {exc}")
            continue
        for node in ast.walk(tree):
            bad = top_name(node)
            if bad:
                failures.append(f"{path}: non-stdlib import: {bad}")
    if failures:
        print("stdlib-only check FAILED")
        for failure in failures:
            print("  " + failure)
        return 1
    print(f"stdlib-only check OK ({checked} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
