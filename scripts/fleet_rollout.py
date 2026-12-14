#!/usr/bin/env python3
"""Batch the per-repository T1 procedure from docs/fleet-rollout.md.

  prepare  clone each repository (sparse: .github only), run its own
           .github/tests before and after, apply fleet_patch.py and
           fleet_contract_tests.py, add the subject probe, run actionlint if
           found, and write a verdict per repository: ready or review.
           Nothing is pushed.
  push     commit and push the prepared change to main, ready repositories only.
  probe    dispatch each pushed repository's subject probe, wait, verify the
           run with enroll.py probe-evidence and write an approvals file for
           `enroll.py plan` (existing-caller shape).

Repositories come from docs/fleet-inventory.tsv: T1 rows with status `todo`,
sorted by name, split into batches (--batch N --size S), or listed explicitly.
State lives in WORKDIR/report.json so the steps can be re-run and resumed.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import enroll  # noqa: E402
import fleet_contract_tests  # noqa: E402
import fleet_patch  # noqa: E402

INVENTORY = ROOT / "docs/fleet-inventory.tsv"
RELEASE = ".github/workflows/release.yml"
TEST_TIMEOUT = 600
COMMIT_MESSAGE = """Sign the Windows plugin through 4d-windows-signing

release.yml: build-windows uploads the unsigned binary as a short-lived
pinned artifact; the central signer (pinned SHA) signs it with Azure
Artifact Signing; verify-signed-windows binds the evidence to this run;
build-macos merges only the verified signed binary, so a release cannot
publish an unsigned or unverified Windows plugin. Releases run only from
a manual dispatch on main.

Adds the non-signing OIDC subject probe used for enrollment.
"""


def run(cmd, cwd=None, check=True, timeout=None):
    result = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))} failed:\n{result.stdout[-2000:]}")
    return result


def inventory():
    with INVENTORY.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def select(args):
    rows = {row["repository"]: row for row in inventory()}
    if args.repos:
        missing = [name for name in args.repos if name not in rows]
        if missing:
            raise SystemExit(f"not in inventory: {', '.join(missing)}")
        return [rows[name] for name in args.repos]
    todo = sorted((row for row in rows.values()
                   if row["tier"] == "T1-single-4dx" and row["status"] == "todo"),
                  key=lambda row: row["repository"].casefold())
    if args.batch is None:
        return todo
    start = (args.batch - 1) * args.size
    return todo[start:start + args.size]


UPLOAD_OLD = (
    '        result = api(\n'
    '            f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={quote(asset.name)}",\n'
)
UPLOAD_NEW = (
    '        # GitHub stores spaces in asset names as dots; request that name so the\n'
    '        # exact response check below holds.\n'
    '        name = asset.name.replace(" ", ".")\n'
    '        result = api(\n'
    '            f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={quote(name)}",\n'
)
FAKE_OLD = re.compile(r'(\{"id": 456, "name": )asset\.name(,)')


def fix_spaced_asset_names(clone: Path) -> list[str]:
    """Port the unicode-normalize fix (79c5e48) to a release.py with the strict check."""
    script = clone / ".github/scripts/release.py"
    if not script.is_file():
        return []
    text = script.read_text(encoding="utf-8")
    if 'result.get("name") != asset.name' not in text:
        return []
    if text.count(UPLOAD_OLD) != 1:
        return ["release.py: strict asset-name check in an unrecognised shape; fix by hand"]
    text = text.replace(UPLOAD_OLD, UPLOAD_NEW).replace(
        'result.get("name") != asset.name', 'result.get("name") != name', 1)
    script.write_text(text, encoding="utf-8")
    for test in (clone / ".github/tests").glob("*.py"):
        body = test.read_text(encoding="utf-8")
        new = FAKE_OLD.sub(r'\1asset.name.replace(" ", ".")\2', body)
        if new != body:
            test.write_text(new, encoding="utf-8")
    return []


def failures(repo_dir: Path) -> list[str] | None:
    tests = repo_dir / ".github/tests"
    if not tests.is_dir():
        return None
    try:
        result = run([sys.executable, "-m", "unittest", "discover", "-s", ".github/tests",
                      "-p", "test_*.py"], cwd=repo_dir, check=False, timeout=TEST_TIMEOUT)
        out = result.stdout
    except subprocess.TimeoutExpired:
        return ["TIMEOUT"]
    finally:
        for cache in tests.rglob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)
    return sorted({line for line in out.splitlines() if re.match(r"(FAIL|ERROR): ", line)}
                  | ({"NO-TESTS-RAN"} if "Ran 0 tests" in out else set()))


def actionlint():
    for candidate in (os.environ.get("ACTIONLINT"), shutil.which("actionlint")):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def load(workdir: Path) -> dict:
    path = workdir / "report.json"
    return json.loads(path.read_text()) if path.exists() else {}


def save(workdir: Path, report: dict) -> None:
    (workdir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    lines = ["repository\tverdict\tstage\tdetail"]
    for name in sorted(report, key=str.casefold):
        item = report[name]
        lines.append(f"{name}\t{item.get('verdict', '')}\t{item.get('stage', '')}\t"
                     + "; ".join(item.get("review", []))[:500])
    (workdir / "report.tsv").write_text("\n".join(lines) + "\n")


def prepare_one(row: dict, workdir: Path, lint: str | None) -> dict:
    name, repo_id = row["repository"], row["repository_id"]
    item = {"repository": name, "repository_id": repo_id, "policy_file": row["policy_file"],
            "release_style": row["release_style"], "stage": "prepared", "review": []}
    clone = workdir / name.split("/")[1]
    if clone.exists():
        shutil.rmtree(clone)
    run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
         f"https://github.com/{name}.git", str(clone)])
    run(["git", "sparse-checkout", "set", ".github"], cwd=clone)
    item["base_sha"] = run(["git", "rev-parse", "HEAD"], cwd=clone).stdout.strip()
    release = clone / RELEASE
    try:
        before = failures(clone)
        text, info = fleet_patch.patch(release.read_text(encoding="utf-8"))
    except (fleet_patch.PatchError, OSError, RuntimeError) as exc:
        item.update(verdict="review", review=[f"patch refused: {exc}"])
        return item
    if info["file"] != row["policy_file"]:
        item["review"].append(f"file {info['file']!r} != inventory {row['policy_file']!r}")
    item["canary"] = info["canary"]
    release.write_text(text, encoding="utf-8")
    if " " in row["policy_file"]:
        item["review"] += fix_spaced_asset_names(clone)
        item["release_py_fixed"] = 'result.get("name") != name' in (
            (clone / ".github/scripts/release.py").read_text(encoding="utf-8")
            if (clone / ".github/scripts/release.py").is_file() else "")
    if before is not None:
        for path in sorted((clone / ".github/tests").glob("*.py")):
            new, _ = fleet_contract_tests.rewrite(path.read_text(encoding="utf-8"))
            path.write_text(new, encoding="utf-8")
        leftovers = run([sys.executable, str(ROOT / "scripts/fleet_contract_tests.py"), str(clone),
                         "--check"], check=False).stdout.splitlines()[1:]
        after = failures(clone)
        new_failures = sorted(set(after) - set(before))
        item["tests"] = {"before": len(before), "after": len(after), "new": new_failures}
        if new_failures:
            item["review"].append("new test failures: " + " | ".join(new_failures))
        # Literals that only mention the original workflow (git history) or other
        # workflows are common; surface them, but do not block on them.
        item["test_leftovers"] = [line.strip() for line in leftovers]
    probe = clone / enroll.PROBE_WORKFLOW
    if probe.exists():
        item["review"].append("subject probe workflow already exists")
    probe.write_text(enroll.probe_workflow(name, repo_id), encoding="utf-8")
    if lint:
        result = run([lint, RELEASE, enroll.PROBE_WORKFLOW], cwd=clone, check=False)
        if result.returncode:
            item["review"].append("actionlint: " + result.stdout.strip().replace("\n", " ")[:300])
    item["verdict"] = "review" if item["review"] else "ready"
    return item


def cmd_prepare(args):
    args.workdir.mkdir(parents=True, exist_ok=True)
    report = load(args.workdir)
    lint = actionlint()
    if not lint:
        print("note: actionlint not found (set ACTIONLINT=...); skipping lint", file=sys.stderr)
    for row in select(args):
        name = row["repository"]
        if report.get(name, {}).get("stage") in ("pushed", "probed") and not args.force:
            continue
        try:
            report[name] = prepare_one(row, args.workdir, lint)
        except Exception as exc:  # keep going; one bad clone must not stop the batch
            report[name] = {"repository": name, "verdict": "review", "stage": "error",
                            "review": [f"{type(exc).__name__}: {exc}"[:500]]}
        print(f"{report[name]['verdict']:6} {name} {'; '.join(report[name]['review'])[:160]}")
        save(args.workdir, report)


def cmd_push(args):
    report = load(args.workdir)
    names = set(args.repos) if args.repos else set(report)
    trailer = os.environ.get("COMMIT_TRAILER", "")
    pushed = attempted = 0
    for name in sorted(names, key=str.casefold):
        item = report.get(name)
        if not item or item.get("verdict") != "ready" or item.get("stage") != "prepared":
            continue
        attempted += 1
        clone = args.workdir / name.split("/")[1]
        try:
            run(["git", "add", "-A", ".github"], cwd=clone)
            message = COMMIT_MESSAGE + ("\nContract tests updated for the new job wiring.\n"
                                        if item.get("tests") else "") + (
                "\nrelease.py uploads assets under GitHub's dotted name (spaces become\n"
                "dots), so publish() no longer rejects its own successful upload.\n"
                if item.get("release_py_fixed") else "")
            run(["git", "commit", "-q", "-m", message + (f"\n{trailer}\n" if trailer else "")], cwd=clone)
            if not args.apply:
                print(f"dry-run  {name}: committed locally, not pushed")
                continue
            run(["git", "push", "-q", "origin", "HEAD:main"], cwd=clone)
            item["stage"] = "pushed"
            item["commit"] = run(["git", "rev-parse", "HEAD"], cwd=clone).stdout.strip()
            pushed += 1
            print(f"pushed   {name} {item['commit'][:7]}")
        except RuntimeError as exc:
            item["review"] = item.get("review", []) + [f"push: {exc}"[:300]]
            item["verdict"] = "review"
            print(f"FAILED   {name}: {exc}"[:300])
        save(args.workdir, report)
    print(f"pushed {pushed} of {attempted}" + ("" if args.apply else " (dry run; pass --apply)"))


def gh_json(path, method="GET", fields=()):
    cmd = ["gh", "api", "-X", method, path]
    for key, value in fields:
        cmd += ["-f", f"{key}={value}"]
    out = run(cmd).stdout
    return json.loads(out) if out.strip() else {}


def cmd_probe(args):
    report = load(args.workdir)
    pending = [item for item in report.values() if item.get("stage") == "pushed"
               and (not args.repos or item["repository"] in args.repos)]
    started = {}
    for item in pending:
        name = item["repository"]
        workflow = f"repos/{name}/actions/workflows/{Path(enroll.PROBE_WORKFLOW).name}"
        previous = gh_json(f"{workflow}/runs?per_page=1").get("workflow_runs", [])
        started[name] = previous[0]["id"] if previous else 0
        gh_json(f"{workflow}/dispatches", "POST", [("ref", "main")])
        print(f"dispatched {name}")
    deadline = time.time() + args.wait
    while started and time.time() < deadline:
        for name in list(started):
            workflow = f"repos/{name}/actions/workflows/{Path(enroll.PROBE_WORKFLOW).name}"
            runs = gh_json(f"{workflow}/runs?per_page=1&branch=main&event=workflow_dispatch")
            latest = (runs.get("workflow_runs") or [{}])[0]
            if latest.get("id", 0) == started[name] or latest.get("status") != "completed":
                continue
            item = report[name]
            try:
                evidence = enroll.collect_probe_evidence(name, item["repository_id"], str(latest["id"]),
                                                         str(latest["run_attempt"]))
                item.update(stage="probed", oidc_subject=evidence["observed_subject"],
                            probe_run=evidence["run_url"], probe_job=evidence["job_url"],
                            probe_head=evidence["head_sha"])
                print(f"probed   {name} {evidence['observed_subject']}")
            except (enroll.service.SigningError, RuntimeError, KeyError) as exc:
                item["review"] = item.get("review", []) + [f"probe: {exc}"[:300]]
                item["verdict"] = "review"
                print(f"FAILED   {name}: {exc}"[:300])
            del started[name]
            save(args.workdir, report)
        if started:
            time.sleep(10)
    for name in started:
        print(f"timeout  {name}: probe not finished; re-run probe later")
    approvals = []
    for item in sorted(report.values(), key=lambda item: item["repository"].casefold()):
        if item.get("stage") != "probed":
            continue
        approvals.append({
            "repository": item["repository"], "repository_id": item["repository_id"],
            "owner_id": enroll.OWNER_ID, "oidc_subject": item["oidc_subject"],
            "subject_evidence": f"enroll.py probe-evidence: {item['probe_run']} "
                                f"(job {item['probe_job']}), head {item['probe_head']}",
            "qualification_evidence": f"fleet T1 single-PE plugin {item['policy_file']} "
                                      f"(docs/fleet-inventory.tsv); release.yml patched by "
                                      f"scripts/fleet_patch.py v1 at {item['repository']}@{item['commit'][:7]}",
            "publisher_profile": enroll.PROFILE,
            "caller_workflows": [RELEASE], "nonpublishing_workflow": RELEASE,
            "caller_evidence": "release.yml is dispatch-only, guarded to refs/heads/main, uploads "
                               "exactly the one plugin file and publishes only after "
                               "verify-signed-windows"
                               + ("; windows-signing-canary=true skips publication"
                                  if item.get("canary") else ""),
            "files": [item["policy_file"]],
        })
    (args.workdir / "approvals.json").write_text(json.dumps(approvals, indent=2, ensure_ascii=False) + "\n")
    print(f"{len(approvals)} approvals in {args.workdir / 'approvals.json'}; next: "
          f"python3 scripts/enroll.py plan {args.workdir / 'approvals.json'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("prepare", "push", "probe"):
        p = sub.add_parser(command)
        p.add_argument("repos", nargs="*", help="exact miyako/<name>; default: inventory selection")
        p.add_argument("--workdir", type=Path, required=True)
        if command == "prepare":
            p.add_argument("--batch", type=int, help="1-based batch of T1 todo rows, by name")
            p.add_argument("--size", type=int, default=20)
            p.add_argument("--force", action="store_true", help="re-prepare pushed repositories")
        if command == "push":
            p.add_argument("--apply", action="store_true", help="really push to main")
        if command == "probe":
            p.add_argument("--wait", type=int, default=600, help="seconds to wait for probe runs")
    args = parser.parse_args()
    {"prepare": cmd_prepare, "push": cmd_push, "probe": cmd_probe}[args.command](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
