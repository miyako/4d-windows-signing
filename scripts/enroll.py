#!/usr/bin/env python3
"""Prepare explicitly approved, nonpublishing Windows signing enrollments."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import posixpath
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

try:
    from scripts import signing_service as service
except ModuleNotFoundError:
    import signing_service as service

OWNER_ID = "1725068"
PIN = "64b109de5473650452815bffe045dc2006abfaf4"
PROFILE = "fourD-japan/fourD-public"
WORKFLOW = ".github/workflows/windows-signing-verifier.yml"
BRANCH_PREFIX = "windows-signing-enrollment-"
PROBE_WORKFLOW = ".github/workflows/windows-signing-subject-probe.yml"
PROBE_BRANCH_PREFIX = "windows-signing-subject-probe-"
ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policy/signing-policy.json"


def fail(message):
    raise service.SigningError(message)


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def gh(path, method="GET", body=None):
    args = ["gh", "api", "--method", method, path]
    if body is not None:
        args += ["--input", "-"]
    result = subprocess.run(
        args, input=canonical(body) if body is not None else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        fail(f"GitHub API {method} {path} failed: {result.stderr.decode(errors='replace').strip()}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        fail(f"GitHub API returned invalid JSON for {path}")


def get_repo(name):
    if not isinstance(name, str) or not re.fullmatch(r"miyako/[A-Za-z0-9._-]+", name):
        fail("Repository must be an exact miyako/name")
    repo = gh(f"repos/{name}")
    if (repo.get("full_name") != name or str(repo.get("owner", {}).get("id")) != OWNER_ID
            or repo.get("default_branch") != "main" or repo.get("archived")
            or repo.get("disabled") or repo.get("fork")):
        fail(f"{name}: repository identity, owner, default branch or status is unsuitable")
    return repo


def get_tree(repo, ref):
    tree = gh(f"repos/{repo}/git/trees/{ref}?recursive=1")
    if tree.get("truncated") or not isinstance(tree.get("tree"), list):
        fail("Git tree is truncated or invalid")
    return tree


def get_content(repo, path, ref, tree=None):
    # Git Trees exposes absent files without treating arbitrary API failures as absence.
    if tree is None:
        tree = get_tree(repo, ref)
    items = [item for item in tree["tree"] if item.get("path") == path]
    if not items:
        return None
    if (len(items) != 1 or items[0].get("type") != "blob"
            or items[0].get("mode") not in ("100644", "100755")):
        fail(f"{repo}: workflow path is not a regular file")
    blob = gh(f"repos/{repo}/git/blobs/{items[0]['sha']}")
    if blob.get("encoding") != "base64":
        fail("Invalid GitHub blob encoding")
    try:
        return base64.b64decode(blob["content"], validate=False)
    except (ValueError, KeyError) as exc:
        fail(f"Invalid GitHub blob: {exc}")


def inventory_identities(inventory):
    if not isinstance(inventory, list):
        fail("Inventory must be a JSON array")
    identities = {}
    seen = set()
    for item in inventory:
        if not isinstance(item, dict):
            fail("Inventory entries must be objects")
        name, repository_id = item.get("repository"), item.get("repository_id")
        if (not isinstance(name, str) or not re.fullmatch(r"miyako/[A-Za-z0-9._-]+", name)
                or not isinstance(repository_id, str) or not service.DECIMAL.fullmatch(repository_id)
                or item.get("owner_id") != OWNER_ID
                or any(type(item.get(key)) is not bool for key in ("archived", "disabled", "fork"))
                or not isinstance(item.get("default_branch"), str)):
            fail("Inventory contains an invalid repository identity or status")
        if name.casefold() in seen:
            fail("Duplicate repository in inventory")
        seen.add(name.casefold())
        if (item["default_branch"] == "main"
                and not any(item[key] for key in ("archived", "disabled", "fork"))):
            identities[name] = repository_id
    return identities


def inspect_repositories(names, expected_ids=None):
    if len(names) != len({name.casefold() for name in names}):
        fail("Duplicate repository in inspection")
    reports = []
    for name in names:
        repo = get_repo(name)
        if expected_ids is not None and str(repo["id"]) != expected_ids[name]:
            fail(f"{name}: immutable repository ID changed since discovery")
        sha = gh(f"repos/{name}/branches/main").get("commit", {}).get("sha", "")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            fail(f"{name}: invalid main commit")
        tree = get_tree(name, sha)
        workflows = []
        build_paths = []
        for item in sorted(tree["tree"], key=lambda item: item["path"]):
            path = item["path"]
            if item.get("type") != "blob":
                continue
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path):
                content = get_content(name, path, sha, tree)
                workflows.append({
                    "path": path,
                    "sha256": digest(content),
                    "contains_signer_pin": (service.SERVICE_WORKFLOW + PIN).encode() in content,
                })
            elif (path.lower().endswith((".vcxproj", ".sln", ".ps1"))
                  or posixpath.basename(path) == "CMakeLists.txt"):
                build_paths.append(path)
        reports.append({
            "repository": name,
            "repository_id": str(repo["id"]),
            "owner_id": OWNER_ID,
            "main_sha": sha,
            "workflows": workflows,
            "build_evidence_paths": build_paths,
            "authorized": False,
            "required_review": [
                "Windows build and exact uploaded artifact paths",
                "Nonpublishing main-branch caller and permissions",
                "Actual main-branch OIDC subject from a non-signing probe",
                "Explicit publisher/profile and repository-ID policy approval",
            ],
        })
    return reports


def workflow(script, artifacts):
    # Values are restricted before interpolation, including GitHub expression syntax.
    artifact_paths = "\n".join(f"            {path}" for path in artifacts)
    return f"""name: Windows signing verifier

on:
  workflow_dispatch:

permissions: {{}}

jobs:
  build:
    runs-on: windows-2022
    permissions:
      contents: read
    outputs:
      artifact-id: ${{{{ steps.unsigned.outputs.artifact-id }}}}
      artifact-digest: ${{{{ steps.unsigned.outputs.artifact-digest }}}}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - name: Build unsigned binary
        shell: pwsh
        run: ./{{script}}
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        id: unsigned
        with:
          name: windows-unsigned-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}
          path: |
{{artifact_paths}}
          if-no-files-found: error
          include-hidden-files: true
          retention-days: 1
  sign:
    needs: build
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: {service.SERVICE_WORKFLOW}{PIN}
    with:
      unsigned-artifact-id: ${{{{ needs.build.outputs.artifact-id }}}}
      unsigned-artifact-digest: ${{{{ needs.build.outputs.artifact-digest }}}}
""".replace("{script}", script).replace("{artifact_paths}", artifact_paths)


def probe_workflow(name, repository_id):
    script = """\
import base64
import binascii
import json
import os
import urllib.error
import urllib.parse
import urllib.request

try:
    env = os.environ
    expected = {
        "repository": env["EXPECTED_REPOSITORY"],
        "repository_id": env["EXPECTED_REPOSITORY_ID"],
        "repository_owner_id": env["EXPECTED_OWNER_ID"],
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "sha": env["GITHUB_SHA"],
        "workflow_ref": env["EXPECTED_WORKFLOW_REF"],
        "aud": "api://AzureADTokenExchange",
    }
    if (env["GITHUB_REPOSITORY"] != expected["repository"]
            or env["GITHUB_REPOSITORY_ID"] != expected["repository_id"]
            or env["GITHUB_REPOSITORY_OWNER_ID"] != expected["repository_owner_id"]
            or env["GITHUB_REF"] != expected["ref"]
            or env["GITHUB_EVENT_NAME"] != expected["event_name"]
            or env["GITHUB_WORKFLOW_REF"] != expected["workflow_ref"]):
        raise ValueError("Unexpected runner context")
    url = env["ACTIONS_ID_TOKEN_REQUEST_URL"]
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("Expected HTTPS OIDC endpoint")
    url += ("&" if "?" in url else "?") + urllib.parse.urlencode({"audience": expected["aud"]})
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with urllib.request.urlopen(request, timeout=30) as response:
        token = json.load(response)["value"]
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid token")
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    if any(str(claims.get(k)) != v for k, v in expected.items()):
        raise ValueError("Unexpected token context")
    subject = claims.get("sub")
    if (not isinstance(subject, str) or not subject or len(subject) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in subject)):
        raise ValueError("Invalid subject")
    print("Observed main-branch caller subject:", subject)
except (KeyError, ValueError, TypeError, OSError, urllib.error.URLError, binascii.Error):
    raise SystemExit("OIDC subject probe failed; no token or subject was printed")
"""
    body = textwrap.indent(script, "          ")
    return f"""name: Non-signing Windows signing subject probe

on:
  workflow_dispatch:

permissions: {{}}

jobs:
  probe:
    if: ${{{{ github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' }}}}
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - name: Observe caller subject only
        env:
          EXPECTED_REPOSITORY: {name}
          EXPECTED_REPOSITORY_ID: '{repository_id}'
          EXPECTED_OWNER_ID: '{OWNER_ID}'
          EXPECTED_WORKFLOW_REF: {name}/{PROBE_WORKFLOW}@refs/heads/main
        run: |
          python3 - <<'PY'
{body}          PY
"""


def make_probe_plan(approval):
    if not isinstance(approval, dict) or set(approval) != {
            "repository", "repository_id", "owner_id", "review_evidence"}:
        fail("Probe approval requires repository, repository_id, owner_id and review_evidence")
    name = approval["repository"]
    repo = get_repo(name)
    if (not isinstance(approval["repository_id"], str)
            or not service.DECIMAL.fullmatch(approval["repository_id"])
            or str(repo.get("id")) != approval["repository_id"]
            or approval["owner_id"] != OWNER_ID
            or not isinstance(approval["review_evidence"], str)
            or not approval["review_evidence"].strip()):
        fail(f"{name}: approved identity and review evidence are required")
    sha = gh(f"repos/{name}/branches/main").get("commit", {}).get("sha", "")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        fail(f"{name}: invalid main commit")
    content = probe_workflow(name, approval["repository_id"]).encode()
    existing = get_content(name, PROBE_WORKFLOW, sha)
    if existing is not None and existing != content:
        fail(f"{name}: refusing to overwrite an existing subject probe workflow")
    return {"version": 1, "kind": "subject-probe", "approval": approval,
            "main_sha": sha, "workflow_path": PROBE_WORKFLOW,
            "workflow_sha256": digest(content), "workflow_exists": existing is not None}


def probe_log(name, run_id, attempt, job_id):
    result = subprocess.run(
        ["gh", "run", "view", run_id, "--repo", name, "--attempt", attempt,
         "--job", job_id, "--log"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        fail(f"{name}: unable to retrieve probe job log for run {run_id}, attempt {attempt}")
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        fail(f"{name}: probe job log is not valid UTF-8")


def collect_probe_evidence(name, repository_id, run_id, attempt):
    for label, value in (("repository ID", repository_id), ("run ID", run_id), ("attempt", attempt)):
        if not isinstance(value, str) or not service.DECIMAL.fullmatch(value) or int(value) == 0:
            fail(f"Probe {label} must be a positive decimal integer")
    repo = get_repo(name)
    if str(repo.get("id")) != repository_id:
        fail(f"{name}: repository ID does not match the reviewed identity")
    path = f"repos/{name}/actions/runs/{run_id}/attempts/{attempt}"
    run = gh(path)
    head = run.get("head_repository") or {}
    source = run.get("repository") or {}
    sha = run.get("head_sha")
    if (str(run.get("id")) != run_id or str(run.get("run_attempt")) != attempt
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or run.get("event") != "workflow_dispatch" or run.get("head_branch") != "main"
            or run.get("path") != PROBE_WORKFLOW
            or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or source.get("full_name") != name or str(source.get("id")) != repository_id
            or str((source.get("owner") or {}).get("id")) != OWNER_ID
            or head.get("full_name") != name or str(head.get("id")) != repository_id):
        fail(f"{name}: probe run identity, workflow, ref, attempt or conclusion does not match")
    content = get_content(name, PROBE_WORKFLOW, sha)
    if content != probe_workflow(name, repository_id).encode():
        fail(f"{name}: probe workflow bytes at the run SHA do not match the reviewed generator")
    jobs = gh(path + "/jobs?per_page=100")
    entries = jobs.get("jobs")
    if (jobs.get("total_count") != 1 or not isinstance(entries, list) or len(entries) != 1):
        fail(f"{name}: probe run must contain exactly one job")
    job = entries[0]
    job_id = str(job.get("id"))
    if (not service.DECIMAL.fullmatch(job_id) or int(job_id) == 0
            or str(job.get("run_id")) != run_id or str(job.get("run_attempt")) != attempt
            or job.get("name") != "probe" or job.get("status") != "completed"
            or job.get("conclusion") != "success"):
        fail(f"{name}: probe job identity or conclusion does not match")
    log = probe_log(name, run_id, attempt, job_id)
    pattern = re.compile(
        r"^probe\tObserve caller subject only\t\S+ Observed main-branch caller subject: ([^\r\n]+)$"
    )
    subjects = [match.group(1) for line in log.splitlines() if (match := pattern.fullmatch(line))]
    if (len(subjects) != 1 or len(subjects[0]) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in subjects[0])):
        fail(f"{name}: probe log does not contain exactly one valid observed subject")
    return {
        "version": 1, "repository": name, "repository_id": repository_id, "owner_id": OWNER_ID,
        "run_id": run_id, "run_attempt": attempt, "job_id": job_id,
        "run_url": run["html_url"], "job_url": job["html_url"],
        "event": "workflow_dispatch", "ref": "refs/heads/main", "head_sha": sha,
        "workflow_path": PROBE_WORKFLOW, "workflow_sha256": digest(content),
        "observed_subject": subjects[0], "signing_authorized_by_probe": False,
    }


def approved_path(value, suffix):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value):
        fail("Build script and artifact must be literal, shell-safe relative paths")
    if service.safe_relative_path(value) != value or not value.lower().endswith(suffix):
        fail(f"Expected a safe literal path ending in {suffix}")
    return value


def existing_caller_file(value):
    """Policy-only path for an existing caller: the service's own path rules apply.

    Unlike approved_path, spaces are allowed (39 plugin products have them); the
    path is never embedded in a generated shell script, only in the policy.
    .dll is allowed for runtime libraries shipped next to a plugin (the service
    itself accepts any PE file the policy lists).
    """
    if (not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or service.safe_relative_path(value) != value
            or not value.lower().endswith((".exe", ".4dx", ".dll"))):
        fail(f"Expected a safe literal policy path ending in .exe, .4dx or .dll: {value!r}")
    return value


def approved_artifacts(item):
    if "artifact" in item:
        paths = [item["artifact"]]
    else:
        paths = item["artifacts"]
    if not isinstance(paths, list) or not paths:
        fail("Artifacts must be a nonempty list of literal file paths")
    paths = [approved_path(path, (".exe", ".4dx")) for path in paths]
    if len(paths) != len({path.casefold() for path in paths}):
        fail("Artifact paths must be unique, ignoring case")
    root = posixpath.commonpath([posixpath.dirname(path) or "." for path in paths]) or "."
    archive_paths = [posixpath.relpath(path, root) for path in paths]
    if len(archive_paths) != len({path.casefold() for path in archive_paths}):
        fail("Uploaded artifact paths must be unique, ignoring case")
    return paths, archive_paths


def build_entry(item, repo):
    if not isinstance(item, dict):
        fail("Approval must be an object")
    keys = {"repository", "repository_id", "owner_id", "oidc_subject", "subject_evidence",
            "qualification_evidence", "publisher_profile"}
    generated_keys = keys | {"build_script"}
    existing_keys = keys | {"caller_workflows", "files", "nonpublishing_workflow", "caller_evidence"}
    generated = set(item) in (generated_keys | {"artifact"}, generated_keys | {"artifacts"})
    if not generated and set(item) != existing_keys:
        fail("Approval must specify either a generated caller or explicitly reviewed existing callers")
    name = item["repository"]
    if (str(repo.get("id")) != item["repository_id"] or item["owner_id"] != OWNER_ID
            or not service.DECIMAL.fullmatch(item["repository_id"])):
        fail(f"{name}: immutable IDs do not match the approved identity")
    if item["publisher_profile"] != PROFILE:
        fail("The approved publisher/profile must match the central policy")
    for key in ("qualification_evidence", "subject_evidence"):
        if not isinstance(item[key], str) or not item[key].strip():
            fail(f"{name}: {key} is required")
    subject = item["oidc_subject"]
    legacy = f"repo:{name}:ref:refs/heads/main"
    immutable = f"repo:miyako@{OWNER_ID}/{name.split('/')[1]}@{item['repository_id']}:ref:refs/heads/main"
    if subject not in (legacy, immutable):
        fail(f"{name}: subject must be the observed legacy or immutable main-branch subject")
    if generated:
        script = approved_path(item["build_script"], ".ps1")
        artifacts, archive_paths = approved_artifacts(item)
        paths = [WORKFLOW]
        content = workflow(script, artifacts).encode()
    else:
        paths = item["caller_workflows"]
        if (not isinstance(paths, list) or not paths
                or any(not isinstance(path, str) or not re.fullmatch(
                    r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml", path) for path in paths)
                or len(paths) != len(set(paths))
                or item["nonpublishing_workflow"] not in paths
                or not isinstance(item["caller_evidence"], str)
                or not item["caller_evidence"].strip()):
            fail(f"{name}: existing callers and nonpublishing review evidence are required")
        archive_paths = item["files"]
        if not isinstance(archive_paths, list) or not archive_paths:
            fail(f"{name}: exact uploaded file paths are required")
        archive_paths = [existing_caller_file(path) for path in archive_paths]
        if len(archive_paths) != len({path.casefold() for path in archive_paths}):
            fail(f"{name}: file paths must be unique, ignoring case")
        content = None
    entry = {
        "repository": name, "repository_id": item["repository_id"], "owner_id": OWNER_ID,
        "caller_workflow_ref": f"{name}/{paths[0]}@refs/heads/main",
        "oidc_subject": subject, "ref": "refs/heads/main", "event": "workflow_dispatch",
        "files": archive_paths,
    }
    if len(paths) > 1:
        entry["additional_caller_workflow_refs"] = [
            f"{name}/{path}@refs/heads/main" for path in paths[1:]
        ]
    service.policy_repository({"repositories": [entry]}, name)
    return entry, content


def make_plan(approvals, policy, policy_bytes):
    if not isinstance(approvals, list) or not approvals:
        fail("Approval file must be a nonempty JSON array")
    result = []
    seen = set()
    existing = {entry["repository"]: entry for entry in policy["repositories"]}
    ids = {str(entry.get("repository_id")): entry.get("repository")
           for entry in policy["repositories"]}
    for item in approvals:
        name = item.get("repository") if isinstance(item, dict) else None
        repo = get_repo(name)
        entry, content = build_entry(item, repo)
        if name.casefold() in seen:
            fail("Duplicate repository in approval file")
        seen.add(name.casefold())
        if entry["repository_id"] in ids and ids[entry["repository_id"]] != name:
            fail(f"{name}: repository ID is already associated with another name")
        ids[entry["repository_id"]] = name
        if name in existing and existing[name] != entry:
            fail(f"{name}: existing policy differs; review manual changes instead")
        branch = gh(f"repos/{name}/branches/main")
        sha = branch.get("commit", {}).get("sha", "")
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            fail(f"{name}: invalid main commit")
        if content is not None:
            if get_content(name, item["build_script"], sha) is None:
                fail(f"{name}: approved build script is missing from main")
            current = get_content(name, WORKFLOW, sha)
            if current is not None and current != content:
                fail(f"{name}: refusing to overwrite an existing verifier workflow")
            result.append({"approval": item, "entry": entry, "main_sha": sha,
                           "workflow_sha256": digest(content), "workflow_exists": current is not None})
        else:
            workflow_hashes = {}
            for path in item["caller_workflows"]:
                current = get_content(name, path, sha)
                if current is None or (service.SERVICE_WORKFLOW + PIN).encode() not in current:
                    fail(f"{name}: {path} is missing or does not contain the exact signer pin")
                workflow_hashes[path] = digest(current)
            result.append({"approval": item, "entry": entry, "main_sha": sha,
                           "existing_workflow_sha256": workflow_hashes, "workflow_exists": True})
    updated = copy.deepcopy(policy)
    for item in result:
        if item["entry"]["repository"] not in existing:
            updated["repositories"].append(item["entry"])
    result_bytes = policy_bytes if updated == policy else policy_content(updated)
    return {"version": 1, "policy_sha256": digest(policy_bytes),
            "result_policy_sha256": digest(result_bytes),
            "central_workflow_ref": service.SERVICE_WORKFLOW + PIN,
            "enrollments": result}


def policy_content(policy):
    return (json.dumps(policy, ensure_ascii=False, indent=2) + "\n").encode()


def save_plan(directory, plan, repository_id):
    content = canonical(plan)
    sha = digest(content)
    path = directory / f"{repository_id}-{sha}.json"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".plan-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if not stat.S_ISREG(path.lstat().st_mode) or path.read_bytes() != content:
                fail(f"Existing plan differs or is not a regular file: {path}")
        return path, sha
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def prepare_reviewed_batch(approvals, directory, make_one):
    if not isinstance(approvals, list) or not approvals:
        fail("Approval file must be a nonempty JSON array")
    if not directory.is_dir():
        fail("Plan output directory must already exist")
    names = set()
    ids = set()
    for item in approvals:
        if not isinstance(item, dict):
            fail("Approval must be an object")
        name, repository_id = item.get("repository"), item.get("repository_id")
        if (not isinstance(name, str) or not re.fullmatch(r"miyako/[A-Za-z0-9._-]+", name)
                or not isinstance(repository_id, str) or not service.DECIMAL.fullmatch(repository_id)):
            fail("Every approval must specify an exact repository and immutable ID")
        if name.casefold() in names or repository_id in ids:
            fail("Duplicate repository name or ID in approval file")
        names.add(name.casefold())
        ids.add(repository_id)
    results = []
    for item in approvals:
        name = item["repository"]
        try:
            plan = make_one(item)
            path, sha = save_plan(directory, plan, item["repository_id"])
            results.append({"repository": name, "repository_id": item["repository_id"],
                            "status": "prepared", "plan": str(path), "sha256": sha})
        except (service.SigningError, OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            results.append({"repository": name, "repository_id": item["repository_id"],
                            "status": "failed", "error": str(exc)})
    return results


def prepare_batch(approvals, policy, policy_bytes, directory):
    return prepare_reviewed_batch(
        approvals, directory, lambda item: make_plan([item], policy, policy_bytes))


def ensure_create_only_branch(name, repository_id, main_sha, path, content, branch_name):
    repo = get_repo(name)
    if str(repo.get("id")) != repository_id:
        fail(f"{name}: repository identity changed before branch creation")
    if gh(f"repos/{name}/branches/main").get("commit", {}).get("sha") != main_sha:
        fail(f"{name}: main changed before branch creation; replan")
    refs = gh(f"repos/{name}/git/matching-refs/heads/{branch_name}")
    exact = [ref for ref in refs if ref.get("ref") == f"refs/heads/{branch_name}"]
    if len(exact) > 1:
        fail(f"{name}: ambiguous enrollment branch")
    if not exact:
        gh(f"repos/{name}/git/refs", "POST",
           {"ref": f"refs/heads/{branch_name}", "sha": main_sha})
        branch_sha = main_sha
    else:
        branch_sha = exact[0].get("object", {}).get("sha")
    if branch_sha != main_sha:
        commit = gh(f"repos/{name}/git/commits/{branch_sha}")
        if [parent.get("sha") for parent in commit.get("parents", [])] != [main_sha]:
            fail(f"{name}: enrollment branch has unexpected history")
        main_tree = gh(f"repos/{name}/git/trees/{main_sha}?recursive=1")
        branch_tree = gh(f"repos/{name}/git/trees/{branch_sha}?recursive=1")
        if main_tree.get("truncated") or branch_tree.get("truncated"):
            fail(f"{name}: cannot verify truncated trees")
        def files(tree):
            return {entry["path"]: (entry["mode"], entry["type"], entry["sha"])
                    for entry in tree["tree"] if entry["type"] != "tree"}
        before, after = files(main_tree), files(branch_tree)
        if (set(after) != set(before) | {path}
                or any(after[key] != value for key, value in before.items())
                or get_content(name, path, branch_sha) != content):
            fail(f"{name}: enrollment branch contains unexpected changes")
    else:
        gh(f"repos/{name}/contents/{path}", "PUT", {
            "message": "Add Windows signing workflow",
            "branch": branch_name,
            "content": base64.b64encode(content).decode(),
        })
    print(f"{name}: review branch {branch_name}", file=sys.stderr)


def ensure_caller_branch(item):
    approval = item["approval"]
    content = workflow(approval["build_script"], approved_artifacts(approval)[0]).encode()
    branch_name = BRANCH_PREFIX + digest((item["main_sha"] + item["workflow_sha256"]).encode())[:16]
    ensure_create_only_branch(approval["repository"], approval["repository_id"], item["main_sha"],
                              WORKFLOW, content, branch_name)


def apply_probe(plan, approved_digest):
    if digest(canonical(plan)) != approved_digest:
        fail("Probe plan digest does not match explicit approval")
    if plan.get("version") != 1 or plan.get("kind") != "subject-probe":
        fail("Invalid probe plan")
    fresh = make_probe_plan(plan["approval"])
    if fresh != plan:
        fail("Probe plan is stale; regenerate and review it before applying")
    if plan["workflow_exists"]:
        print(f"{plan['approval']['repository']}: subject probe already exists on main", file=sys.stderr)
        return
    approval = plan["approval"]
    content = probe_workflow(approval["repository"], approval["repository_id"]).encode()
    branch = PROBE_BRANCH_PREFIX + digest((plan["main_sha"] + plan["workflow_sha256"]).encode())[:16]
    ensure_create_only_branch(approval["repository"], approval["repository_id"], plan["main_sha"],
                              PROBE_WORKFLOW, content, branch)


def apply(plan, approved_digest, policy_path):
    if digest(canonical(plan)) != approved_digest:
        fail("Plan digest does not match explicit approval")
    if plan.get("version") != 1 or plan.get("central_workflow_ref") != service.SERVICE_WORKFLOW + PIN:
        fail("Plan version or central workflow pin is invalid")
    policy_bytes = policy_path.read_bytes()
    policy = service.load_policy(policy_path)
    current_hash = digest(policy_bytes)
    if current_hash not in (plan["policy_sha256"], plan["result_policy_sha256"]):
        fail("Policy changed since approval; replan")
    # Rebuild from live identity, branch, and workflow state before any write.
    fresh = make_plan([item["approval"] for item in plan["enrollments"]], policy, policy_bytes)
    if current_hash == plan["result_policy_sha256"]:
        fresh["policy_sha256"] = plan["policy_sha256"]
    if fresh != plan:
        fail("Plan is stale; regenerate and review it before applying")
    updated = copy.deepcopy(policy)
    existing = {entry["repository"] for entry in updated["repositories"]}
    for item in fresh["enrollments"]:
        entry = item["entry"]
        if entry["repository"] not in existing:
            updated["repositories"].append(entry)
    # Write local policy before remote branches; the same approved plan can resume.
    if updated != policy:
        if digest(policy_content(updated)) != plan["result_policy_sha256"]:
            fail("Resulting policy differs from approved plan")
        policy_path.write_bytes(policy_content(updated))
    for item in plan["enrollments"]:
        if item["workflow_exists"]:
            continue
        ensure_caller_branch(item)


def fic():
    return {
        "name": "fourD-windows-signing-owner",
        "issuer": "https://token.actions.githubusercontent.com",
        "audiences": [service.DEFAULT_AUDIENCE],
        "claimsMatchingExpression": {
            "languageVersion": 1,
            "value": ("claims['sub'] matches 'repo:*:ref:refs/heads/main' and "
                      f"claims['repository_owner_id'] eq '{OWNER_ID}' and "
                      f"claims['job_workflow_ref'] eq '{service.SERVICE_WORKFLOW}{PIN}'"),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    discover = commands.add_parser("discover")
    discover.add_argument("--include", action="append", default=[], help="Explicit component/CLI repository")
    inspect_cmd = commands.add_parser("inspect", help="Read-only evidence inventory, not authorization")
    inspect_cmd.add_argument("repositories", nargs="*", help="Exact miyako/name repositories")
    inspect_cmd.add_argument("--inventory", type=Path, help="Discovery JSON; inspect active main candidates")
    plan_cmd = commands.add_parser("plan")
    plan_cmd.add_argument("approvals", type=Path)
    plan_cmd.add_argument("--policy", type=Path, default=POLICY)
    batch_cmd = commands.add_parser("prepare-batch", help="Prepare independent reviewed-approval plans")
    batch_cmd.add_argument("approvals", type=Path)
    batch_cmd.add_argument("--output-dir", required=True, type=Path)
    batch_cmd.add_argument("--policy", type=Path, default=POLICY)
    probe_plan = commands.add_parser("probe-plan", help="Plan a non-signing main-only subject probe")
    probe_plan.add_argument("approval", type=Path)
    probe_batch = commands.add_parser("probe-prepare-batch", help="Prepare independent probe plans")
    probe_batch.add_argument("approvals", type=Path)
    probe_batch.add_argument("--output-dir", required=True, type=Path)
    probe_apply = commands.add_parser("probe-apply", help="Create only the reviewed probe branch")
    probe_apply.add_argument("plan", type=Path)
    probe_apply.add_argument("--approve-digest", required=True)
    probe_evidence = commands.add_parser("probe-evidence", help="Verify and extract a probe subject")
    probe_evidence.add_argument("repository")
    probe_evidence.add_argument("repository_id")
    probe_evidence.add_argument("run_id")
    probe_evidence.add_argument("--attempt", required=True)
    apply_cmd = commands.add_parser("apply")
    apply_cmd.add_argument("plan", type=Path)
    apply_cmd.add_argument("--approve-digest", required=True)
    apply_cmd.add_argument("--policy", type=Path, default=POLICY)
    commands.add_parser("fic")
    args = parser.parse_args()
    try:
        if args.command == "fic":
            print(canonical(fic()).decode(), end="")
        elif args.command == "inspect":
            if args.inventory is not None:
                if args.repositories:
                    fail("Specify either exact repositories or --inventory, not both")
                identities = inventory_identities(json.loads(args.inventory.read_text()))
                reports = inspect_repositories(sorted(identities), identities)
            else:
                if not args.repositories:
                    fail("Inspection requires repositories or --inventory")
                reports = inspect_repositories(args.repositories)
            print(canonical(reports).decode(), end="")
        elif args.command == "discover":
            # gh pagination returns one array per page when --slurp is used.
            result = subprocess.run(
                ["gh", "api", "--paginate", "--slurp", "user/repos?affiliation=owner&per_page=100"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            if result.returncode:
                fail(f"Repository discovery failed: {result.stderr.decode(errors='replace').strip()}")
            pages = json.loads(result.stdout)
            candidates = {}
            for page in pages:
                for repo in page:
                    name = repo.get("full_name", "")
                    if (str(repo.get("owner", {}).get("id")) == OWNER_ID
                            and (name.startswith("miyako/4d-plugin-") or name in args.include)):
                        candidates[name] = {"repository": name, "repository_id": str(repo["id"]),
                                            "owner_id": OWNER_ID, "default_branch": repo["default_branch"],
                                            "archived": repo["archived"], "disabled": repo["disabled"],
                                            "fork": repo["fork"]}
            missing = set(args.include) - candidates.keys()
            if missing:
                fail(f"Explicit repositories not discovered: {', '.join(sorted(missing))}")
            print(canonical([candidates[name] for name in sorted(candidates)]).decode(), end="")
        elif args.command == "plan":
            policy_bytes = args.policy.read_bytes()
            plan = make_plan(json.loads(args.approvals.read_text()), service.load_policy(args.policy), policy_bytes)
            print(canonical(plan).decode(), end="")
            print(f"Approval SHA-256: {digest(canonical(plan))}", file=sys.stderr)
        elif args.command == "prepare-batch":
            policy_bytes = args.policy.read_bytes()
            results = prepare_batch(json.loads(args.approvals.read_text()),
                                    service.load_policy(args.policy), policy_bytes, args.output_dir)
            print(canonical(results).decode(), end="")
            if any(item["status"] == "failed" for item in results):
                return 1
        elif args.command == "probe-plan":
            plan = make_probe_plan(json.loads(args.approval.read_text()))
            print(canonical(plan).decode(), end="")
            print(f"Approval SHA-256: {digest(canonical(plan))}", file=sys.stderr)
        elif args.command == "probe-prepare-batch":
            results = prepare_reviewed_batch(json.loads(args.approvals.read_text()),
                                             args.output_dir, make_probe_plan)
            print(canonical(results).decode(), end="")
            if any(item["status"] == "failed" for item in results):
                return 1
        elif args.command == "probe-apply":
            apply_probe(json.loads(args.plan.read_text()), args.approve_digest)
        elif args.command == "probe-evidence":
            evidence = collect_probe_evidence(
                args.repository, args.repository_id, args.run_id, args.attempt)
            print(canonical(evidence).decode(), end="")
        else:
            apply(json.loads(args.plan.read_text()), args.approve_digest, args.policy)
    except (service.SigningError, OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        print(f"Enrollment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
