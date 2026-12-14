#!/usr/bin/env python3
"""Update a plugin repo's workflow contract tests after fleet_patch.py.

Many 4d-plugin-* repos ship .github/tests/*.py that assert literal text of
.github/workflows/release.yml. fleet_patch.py changes a few of those literals on
purpose (signing jobs now sit between build-windows and build-macos, and macOS
stages the verified signed binary instead of the unsigned `windows-binaries`
artifact). This rewrites exactly those assertion literals and reports any other
reference to the replaced unsigned flow, which then needs a human look.

usage: fleet_contract_tests.py REPO_DIR [--check]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REWRITES = [
    ('"needs: [version, build-windows]"',
     '"needs: [version, build-windows, sign-windows, verify-signed-windows]"'),
    ("'needs: [version, build-windows]'",
     "'needs: [version, build-windows, sign-windows, verify-signed-windows]'"),
    ('"upload windows binaries"', '"upload unsigned windows binary"'),
    ("'upload windows binaries'", "'upload unsigned windows binary'"),
    ('"download windows binaries"', '"download signed windows binary"'),
    ("'download windows binaries'", "'download signed windows binary'"),
    ('"windows-binaries"', '"stage verified signed windows binary"'),
    ("'windows-binaries'", "'stage verified signed windows binary'"),
]

# Literals that describe the unsigned hand-off; any left over needs review.
SUSPECT = re.compile(r"windows-binaries|(upload|download) windows binaries|upload-artifact@v4|download-artifact@v4|"
                     r"needs: \[version, build-windows\][\"']|\btags:\s*\n|push:\\n    tags")


def rewrite(text: str) -> tuple[str, int]:
    count = 0
    for old, new in REWRITES:
        count += text.count(old)
        text = text.replace(old, new)
    return text, count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", type=Path)
    parser.add_argument("--check", action="store_true", help="report only, write nothing")
    args = parser.parse_args()
    tests = sorted((args.repo / ".github/tests").glob("*.py"))
    total, leftovers = 0, []
    for path in tests:
        text = path.read_text(encoding="utf-8")
        new, count = rewrite(text)
        total += count
        if count and not args.check:
            path.write_text(new, encoding="utf-8")
        for n, line in enumerate(new.splitlines(), 1):
            if SUSPECT.search(line):
                leftovers.append(f"{path.relative_to(args.repo)}:{n}: {line.strip()}")
    print(f"{args.repo.name}: {len(tests)} test files, {total} assertion literals {'to rewrite' if args.check else 'rewritten'}")
    for item in leftovers:
        print(f"  review: {item}")
    return 1 if leftovers else 0


if __name__ == "__main__":
    raise SystemExit(main())
