#!/usr/bin/env python3
"""Rewrite `master` to `main` in GitHub Actions branch filters of one checkout.

Touches only `branches:` / `branches-ignore:` filters in .github/workflows,
in both forms:
    branches: [master, other]          ->  branches: [main, other]
    branches:\n      - master          ->  branches:\n      - main
Any other mention of `master` is reported and left alone. Prints the changed
files; exits 1 if a workflow still mentions `master` afterwards.

  python3 scripts/fix_branch_filters.py CHECKOUT_DIR
"""

import re
import sys
from pathlib import Path

INLINE = re.compile(r"^(\s*branches(?:-ignore)?:\s*\[)([^\]]*)(\].*)$")
KEY = re.compile(r"^(\s*)branches(?:-ignore)?:\s*$")
ITEM = re.compile(r"^(\s*-\s*)(['\"]?)master\2(\s*(?:#.*)?)$")


def fix(text):
    out, block_indent = [], None
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        end = line[len(body):]
        m = INLINE.match(body)
        if m:
            items = [re.sub(r"^(\s*['\"]?)master(['\"]?\s*)$", r"\1main\2", item)
                     for item in m.group(2).split(",")]
            body, block_indent = m.group(1) + ",".join(items) + m.group(3), None
        elif KEY.match(body):
            block_indent = len(KEY.match(body).group(1))
        elif block_indent is not None:
            indent = len(body) - len(body.lstrip())
            if body.strip() and indent <= block_indent:
                block_indent = None
            else:
                body = ITEM.sub(r"\1\2main\2\3", body)
        out.append(body + end)
    return "".join(out)


def main():
    root = Path(sys.argv[1]) / ".github" / "workflows"
    leftover = False
    for path in sorted(list(root.glob("*.yml")) + list(root.glob("*.yaml"))):
        text = path.read_text(encoding="utf-8")
        new = fix(text)
        if new != text:
            path.write_text(new, encoding="utf-8")
            print(f"changed {path.relative_to(root.parent.parent)}")
        for number, line in enumerate(new.splitlines(), 1):
            if re.search(r"\bmaster\b", line):
                leftover = True
                print(f"LEFT    {path.name}:{number}: {line.strip()}", file=sys.stderr)
    return 1 if leftover else 0


if __name__ == "__main__":
    sys.exit(main())
