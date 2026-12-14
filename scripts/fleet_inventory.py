#!/usr/bin/env python3
"""Refresh docs/fleet-inventory.tsv: classify every miyako/4d-plugin-* repository.

Read-only. Lists repositories with the GitHub search API (works from a session
scoped to this repository), then reads each active repository's file list and
workflows through anonymous, blobless, depth-1 git clones (no API quota, no
runner minutes). Private repositories cannot be read anonymously and stay
`P-private`.

Hand-maintained columns (status, oidc_subject, evidence, notes) of existing
rows are preserved; only discovery columns are refreshed. New rows start with
a status derived from their tier.

  python3 scripts/fleet_inventory.py [--work DIR] [--jobs 8]

Tiers:
  T0-signed               release already calls the central signer
  T1-single-4dx           fleet template; one .4DX handed build-windows -> build-macos
                          (scripts/fleet_patch.py applies mechanically)
  T2-multi-or-dir         Windows upload is a directory or several files: per-repo review
  T3-no-release-workflow  has no release.yml; Windows build would have to be added
  NA-no-windows-release   release.yml builds no Windows binary (macOS-only plugin)
  P-private               not readable anonymously; review separately
  X-archived / X-fork     out of scope
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    from scripts import fleet_patch
except ModuleNotFoundError:
    import fleet_patch

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs/fleet-inventory.tsv"
COLUMNS = ["repository", "repository_id", "default_branch", "visibility", "last_push", "tier",
           "release_style", "policy_file", "status", "oidc_subject", "evidence", "notes"]
MANUAL = ("status", "oidc_subject", "evidence", "notes")


def search():
    repos, page = {}, 1
    while True:
        out = subprocess.run(
            ["gh", "api", "-X", "GET", "search/repositories", "-f",
             "q=user:miyako 4d-plugin- in:name fork:true", "-f", "per_page=100", "-f", f"page={page}"],
            check=True, capture_output=True, text=True).stdout
        items = json.loads(out)["items"]
        for item in items:
            if item["name"].startswith("4d-plugin-"):
                repos[item["full_name"]] = item
        if len(items) < 100:
            return repos
        page += 1


def scan(full, branch, work):
    target = work / full.split("/")[1]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    shutil.rmtree(target, ignore_errors=True)
    clone = subprocess.run(
        ["git", "-c", "gc.auto=0", "clone", "-q", "--bare", "--depth", "1", "--filter=blob:none",
         "--branch", branch, f"https://github.com/{full}", str(target)],
        capture_output=True, env=env)
    if clone.returncode:
        return None
    git = ["git", "-C", str(target)]
    tree = subprocess.run(git + ["ls-tree", "-r", "--name-only", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.splitlines()
    workflows = {}
    for path in tree:
        if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path):
            workflows[path.rsplit("/", 1)[1]] = subprocess.run(
                git + ["show", f"HEAD:{path}"], capture_output=True, text=True, errors="replace").stdout
    shutil.rmtree(target, ignore_errors=True)
    return tree, workflows


def classify(item, scanned):
    row = {"repository": item["full_name"], "repository_id": str(item["id"]),
           "default_branch": item["default_branch"],
           "visibility": "private" if item["private"] else "public",
           "last_push": (item.get("pushed_at") or "")[:10],
           "tier": "", "release_style": "", "policy_file": "", "notes": ""}
    if item["archived"]:
        row["tier"] = "X-archived"; return row
    if item["fork"]:
        row["tier"] = "X-fork"; return row
    if scanned is None:
        row["tier"] = "P-private"; return row
    tree, workflows = scanned
    release = workflows.get("release.yml") or workflows.get("release.yaml")
    if any("sign-windows.yml@" in text for text in workflows.values()):
        row["tier"] = "T0-signed"
    elif release is None:
        row["tier"] = "T3-no-release-workflow"
        row["notes"] = "workflows: " + (",".join(sorted(workflows)) or "none")
    elif not re.search(r"runs-on:\s*\[?\s*[\"']?windows", release):
        row["tier"] = "NA-no-windows-release"
    else:
        try:
            row["policy_file"] = fleet_patch.analyse(release)["file"]
            fleet_patch.patch(release)
            row["tier"] = "T1-single-4dx"
            row["release_style"] = ("preflight" if "release.py preflight" in release
                                    else "tag-input" if re.search(r"^    inputs:\n      tag:", release, re.M)
                                    else "dispatch")
            dlls = sum(p.lower().endswith(".dll") and "/windows64/" in p.lower() for p in tree)
            if dlls:
                row["notes"] = f"{dlls} committed Windows64 DLL(s) not in release upload"
        except fleet_patch.PatchError as exc:
            row["tier"] = "T2-multi-or-dir"
            row["notes"] = f"fleet_patch: {exc}"
    return row


def default_status(row):
    tier = row["tier"]
    if tier == "T0-signed":
        return "done"
    if tier == "T1-single-4dx":
        return "todo" if row["default_branch"] == "main" else "blocked:default-branch"
    if tier in ("T2-multi-or-dir", "T3-no-release-workflow", "P-private"):
        return "review"
    return "n/a"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    existing = {}
    if INVENTORY.exists():
        with INVENTORY.open(encoding="utf-8") as handle:
            existing = {r["repository"]: r for r in csv.DictReader(handle, delimiter="\t")}
    repos = search()
    work = args.work or Path(tempfile.mkdtemp(prefix="fleet-scan-"))
    work.mkdir(parents=True, exist_ok=True)
    active = [r for r in repos.values() if not r["archived"] and not r["fork"]]
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        scans = dict(zip([r["full_name"] for r in active],
                         pool.map(lambda r: scan(r["full_name"], r["default_branch"], work), active)))
    rows = []
    for name in sorted(repos, key=str.lower):
        row = classify(repos[name], scans.get(name))
        old = existing.get(name, {})
        row["status"] = old.get("status") or default_status(row)
        if row["status"] == "blocked:default-branch" and row["default_branch"] == "main":
            row["status"] = default_status(row)
        for key in ("oidc_subject", "evidence"):
            row[key] = old.get(key, "")
        if not row["policy_file"] and old.get("policy_file"):
            row["policy_file"] = old["policy_file"]
        if old.get("notes"):
            row["notes"] = old["notes"]
        if old and old.get("tier") != row["tier"]:
            print(f"tier changed: {name} {old.get('tier')} -> {row['tier']}", file=sys.stderr)
        rows.append(row)
    with INVENTORY.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, COLUMNS, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {INVENTORY}", file=sys.stderr)


if __name__ == "__main__":
    main()
