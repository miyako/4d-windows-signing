#!/usr/bin/env python3
"""Enroll 4D components in central Windows signing.

Two component models are supported:

Committed-binary components keep their Windows executables/DLLs in
``<component>/Resources/bin/Windows`` and package them unchanged into
``{repo}.zip``. Instead of rewriting the publish workflow, the caller signs the
committed PE files in place and opens a pull request containing the signed
binaries plus per-file signing evidence.

CLI-built components (the 4D component template model) build their Windows
executable in CI and ship their own ``windows-signing.yml`` canary plus a
release workflow (``build.yml``, or ``publish.yml`` in older destinations), both
pinned to the central service at a revision that declares the inputs they pass.
Enrollment is then a policy-only change mirroring those existing callers; no
caller workflow is generated. The policy entry accepts both known OIDC subject
formats (legacy and immutable), so no subject probe is required.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import directory_qualify as dq
import enroll
import signing_service as service

ROOT = Path(__file__).resolve().parents[1]
THIS_REPOSITORY = "miyako/4d-windows-signing"
POLICY_PATH = "policy/signing-policy.json"
SIGNING_WORKFLOW = ".github/workflows/windows-signing.yml"
# The component template signs from build.yml; publish.yml is the older name.
RELEASE_WORKFLOWS = (".github/workflows/build.yml", ".github/workflows/publish.yml")
PUBLISH_WORKFLOW = RELEASE_WORKFLOWS[1]
SIGNER_REF = re.compile(
    r"miyako/4d-windows-signing/\.github/workflows/sign-windows\.yml@([0-9a-f]{40})")
BRANCH_PREFIX = "windows-signing-enrollment-"
POLICY_BRANCH_PREFIX = "windows-signing-policy-"


def fail(message: str) -> None:
    raise service.SigningError(message)


def normalize_repository(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        fail("repository is required")
    value = value.strip()
    if "/" not in value:
        value = f"miyako/{value}"
    if not re.fullmatch(r"miyako/[A-Za-z0-9._-]+", value):
        fail("repository must be miyako/name or name")
    return value


def repository_info(repository: str) -> dict[str, Any]:
    repo = enroll.gh(f"repos/{repository}")
    canonical = repo.get("full_name")
    if not isinstance(canonical, str):
        fail(f"{repository}: repository not found")
    repo = enroll.get_repo(canonical)
    return {
        "repository": canonical,
        "repository_id": str(repo["id"]),
        "owner_id": str(repo["owner"]["id"]),
        "default_branch": repo.get("default_branch", "main"),
        "html_url": repo.get("html_url", f"https://github.com/{repository}"),
    }


def main_sha(repository: str) -> str:
    sha = enroll.gh(f"repos/{repository}/branches/main").get("commit", {}).get("sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        fail(f"{repository}: invalid main commit")
    return sha


def main_tree_paths(repository: str) -> set[str]:
    tree = enroll.get_tree(repository, main_sha(repository))
    return {item["path"] for item in tree["tree"] if item.get("type") == "blob"}


def cli_release_workflow(repository: str, paths: set[str] | None = None) -> str | None:
    """Return the release workflow that signs this repository's Windows CLI.

    The component template signs in ``build.yml``; ``publish.yml`` remains the
    name used by older destinations. A repository qualifies as CLI-built only
    when it also carries the manual ``windows-signing.yml`` canary, because that
    canary is the caller enrollment policy pins first.
    """
    if paths is None:
        paths = main_tree_paths(repository)
    if SIGNING_WORKFLOW not in paths:
        return None
    for candidate in RELEASE_WORKFLOWS:
        if candidate in paths:
            return candidate
    return None


def cli_built_callers_present(repository: str) -> bool:
    """True when the repository ships its own service-pinned caller workflows.

    Such repositories build their Windows CLI in CI, so committed-binary
    enrollment cannot apply.
    """
    return cli_release_workflow(repository) is not None


def caller_signer_pins(text: str) -> set[str]:
    """Return every central signer revision the workflow text pins."""
    return set(SIGNER_REF.findall(text))


def pin_is_current_or_later(pin: str) -> bool:
    """True when ``pin`` is the enrolled revision or a later signer commit.

    A destination may pin a newer central revision than this service enrolled,
    for example to pass a newer ``workflow_call`` input such as
    ``artifact-suffix`` for a second Windows architecture. Revisions that
    predate the enrolled pin are refused: they need not declare the inputs the
    caller passes.
    """
    if pin == enroll.PIN:
        return True
    comparison = enroll.gh(f"repos/{THIS_REPOSITORY}/compare/{enroll.PIN}...{pin}")
    return comparison.get("status") in ("ahead", "identical")


def _main_file_text(repository: str, path: str) -> str:
    item = enroll.gh(f"repos/{repository}/contents/{path}?ref=main")
    content = item.get("content") or ""
    if item.get("encoding") != "base64" or not content:
        fail(f"{repository}: cannot read {path} on main")
    return base64.b64decode(content).decode("utf-8", "replace")


def cli_component_plan(repository: str, info: dict[str, Any]) -> dict[str, Any]:
    """Plan a policy-only enrollment for a repository that builds its own CLI."""
    repository = info["repository"]
    paths = main_tree_paths(repository)
    release_workflow = cli_release_workflow(repository, paths)
    if release_workflow is None:
        fail(
            f"{repository}: CLI-built enrollment requires {SIGNING_WORKFLOW} and a "
            "release workflow ("
            + ", ".join(path.rsplit("/", 1)[-1] for path in RELEASE_WORKFLOWS)
            + ") on main"
        )
    missing = [
        path for path in (SIGNING_WORKFLOW, release_workflow, "template.json")
        if path not in paths
    ]
    if missing:
        fail(f"{repository}: CLI-built enrollment requires {', '.join(missing)} on main")
    for path in (SIGNING_WORKFLOW, release_workflow):
        pins = caller_signer_pins(_main_file_text(repository, path))
        if not pins:
            fail(f"{repository}: {path} does not pin the central signing service")
        for pin in sorted(pins):
            if not pin_is_current_or_later(pin):
                fail(
                    f"{repository}: {path} pins the central signing service at "
                    f"@{pin}, which is neither @{enroll.PIN} nor a later revision"
                )
    template = json.loads(_main_file_text(repository, "template.json"))
    name = repository.split("/", 1)[1]
    cli = template.get("cli")
    if (
        template.get("repository") != name
        or template.get("initialized") is not True
        or not isinstance(cli, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", cli)
    ):
        fail(f"{repository}: template.json does not declare a matching initialized CLI")
    executable = f"{cli}.exe"
    entry = {
        "repository": repository,
        "repository_id": info["repository_id"],
        "owner_id": info["owner_id"],
        "caller_workflow_ref": f"{repository}/{SIGNING_WORKFLOW}@refs/heads/main",
        "additional_caller_workflow_refs": [
            f"{repository}/{release_workflow}@refs/heads/main"
        ],
        "oidc_subjects": subject_candidates(info),
        "ref": "refs/heads/main",
        "event": "workflow_dispatch",
        "files": [executable],
    }
    service.policy_repository({"repositories": [entry]}, repository)
    return {
        "repository": repository,
        "mode": "cli-built",
        "entry": entry,
        "files": [executable],
    }


def component_files(repository: str, workdir: Path) -> dict[str, Any]:
    """Return the PE files under */Resources/bin/Windows in the latest {repo}.zip."""
    info = repository_info(repository)
    repository = info["repository"]
    release = dq.fetch_release(repository)
    repo_name = repository.split("/", 1)[1]
    asset_name = f"{repo_name}.zip"
    asset = release["assets"].get(asset_name)
    if asset is None:
        fail(f"latest release has no {asset_name}")
    archive, archive_sha, archive_size = dq.download_asset(
        repository,
        release["tag"],
        asset_name,
        workdir,
        dq.DEFAULT_LIMITS["asset_bytes"],
    )
    inspection = dq.inspect_zip(archive, dq.DEFAULT_LIMITS)
    if inspection["error"]:
        fail(inspection["error"])

    members = [
        member
        for member in inspection["windows"]
        if "/Resources/bin/Windows/" in member
    ]
    if not members:
        fail(f"{asset_name} has no PE members under Resources/bin/Windows")

    tree = enroll.get_tree(repository, main_sha(repository))
    blob_paths = {
        item["path"]
        for item in tree["tree"]
        if item.get("type") == "blob"
    }

    mappings: list[dict[str, str]] = []
    seen: dict[str, str] = {}
    for member in sorted(members):
        rel = member.split("/Resources/bin/Windows/", 1)[1]
        basename = rel.rsplit("/", 1)[-1]
        if not basename or basename in seen:
            fail(f"ambiguous or missing basename for {member}")
        suffix = f"/Resources/bin/Windows/{rel}"
        sources = [path for path in blob_paths if path.endswith(suffix)]
        if len(sources) != 1:
            fail(
                f"{member}: expected one repository source ending {suffix}, "
                f"found {len(sources)}"
            )
        seen[basename] = member
        mappings.append(
            {
                "member": member,
                "rel": rel,
                "basename": basename,
                "source": sources[0],
            }
        )

    return {
        "repository": repository,
        **info,
        "release": {
            "tag": release["tag"],
            "asset": asset_name,
            "asset_sha256": archive_sha,
            "asset_size": archive_size,
        },
        "files": [item["basename"] for item in mappings],
        "mappings": mappings,
        "macos_members": len(inspection["macos"]),
    }


def subject_candidates(info: dict[str, Any]) -> list[str]:
    """Both OIDC subject formats GitHub may present for this repo+ref."""
    owner, name = info["repository"].split("/", 1)
    return [
        f"repo:{info['repository']}:ref:refs/heads/main",
        f"repo:{owner}@{info['owner_id']}/{name}@{info['repository_id']}:ref:refs/heads/main",
    ]


def publish_patterns(mappings: list[dict[str, str]]) -> list[str]:
    patterns: list[str] = []
    for item in mappings:
        prefix = item["source"].split("/Resources/", 1)[0]
        pattern = f"{prefix}/Resources/**"
        if pattern not in patterns:
            patterns.append(pattern)
    return patterns


def patch_publish_trigger(path: Path, patterns: list[str]) -> list[str]:
    """Append patterns to an existing ``on.push.paths`` list in publish.yml.

    Returns the patterns actually added. Returns an empty list when the file is
    missing or has no push.paths list to extend (adding a push trigger or a
    paths filter where none existed would change publish behavior).
    """
    if not path.is_file() or not patterns:
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        push_index = lines.index("  push:")
    except ValueError:
        return []
    paths_index = None
    for index in range(push_index + 1, min(push_index + 15, len(lines))):
        line = lines[index]
        if line.startswith("    paths:"):
            paths_index = index
            break
        if line and not line.startswith(" "):
            break
        if line.startswith("  ") and not line.startswith("    ") and line.strip():
            break
    if paths_index is None:
        return []
    last_item = paths_index
    for index in range(paths_index + 1, len(lines)):
        if lines[index].startswith("      - "):
            last_item = index
            continue
        if lines[index].strip() == "" or lines[index].startswith("      "):
            continue
        break
    existing = "\n".join(lines[paths_index:last_item + 1])
    added = [pattern for pattern in patterns if pattern not in existing]
    if not added:
        return []
    lines[last_item + 1:last_item + 1] = [f"      - '{pattern}'" for pattern in added]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return added


def _yaml_single(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def signing_workflow(repository: str, repository_id: str, mappings: list[dict[str, str]]) -> str:
    stage_lines = "\n".join(
        f'          cp -- "{item["source"]}" "unsigned/{item["basename"]}"'
        for item in mappings
    )
    add_lines = "\n".join(
        f'          git add -- "{item["source"]}" "{item["source"]}.signing-evidence.json"'
        for item in mappings
    )
    sign_map = _yaml_single(json.dumps(mappings, ensure_ascii=False))
    return f"""name: Windows signing (committed binaries)

on:
  workflow_dispatch:

permissions: {{}}

concurrency:
  group: windows-signing-${{{{ github.ref }}}}
  cancel-in-progress: false

jobs:
  stage:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
    outputs:
      artifact-id: ${{{{ steps.unsigned.outputs.artifact-id }}}}
      artifact-digest: ${{{{ steps.unsigned.outputs.artifact-digest }}}}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Stage exact policy PE files
        run: |
          set -euo pipefail
          mkdir -p unsigned
{stage_lines}
      - name: Upload unsigned PE files
        id: unsigned
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: windows-unsigned-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}
          path: unsigned
          if-no-files-found: error
          retention-days: 1
          compression-level: 0

  sign:
    needs: stage
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: {service.SERVICE_WORKFLOW}{enroll.PIN}
    with:
      unsigned-artifact-id: ${{{{ needs.stage.outputs.artifact-id }}}}
      unsigned-artifact-digest: ${{{{ needs.stage.outputs.artifact-digest }}}}

  apply:
    needs: [stage, sign]
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: write
      pull-requests: write
      actions: read
    env:
      GH_TOKEN: ${{{{ github.token }}}}
      SIGN_MAP: {sign_map}
      UNSIGNED_ARTIFACT_ID: ${{{{ needs.stage.outputs.artifact-id }}}}
      UNSIGNED_ARTIFACT_DIGEST: ${{{{ needs.stage.outputs.artifact-digest }}}}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4
        with:
          artifact-ids: ${{{{ needs.sign.outputs.signed-artifact-id }}}}
          path: ${{{{ runner.temp }}}}/signed-artifact
          merge-multiple: true
      - name: Verify evidence and write signed binaries
        run: |
          python3 - <<'PY'
          import hashlib, json, os, shutil
          from pathlib import Path

          root = Path(os.environ["RUNNER_TEMP"]) / "signed-artifact"
          evidence = json.loads((root / "evidence.json").read_text(encoding="utf-8"))
          source = evidence.get("source") or {{}}
          want = {{
              "repository": {json.dumps(repository)},
              "repository_id": {json.dumps(repository_id)},
              "owner_id": "1725068",
              "ref": "refs/heads/main",
              "event": "workflow_dispatch",
              "run_id": os.environ["GITHUB_RUN_ID"],
              "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
              "artifact_id": os.environ["UNSIGNED_ARTIFACT_ID"],
          }}
          bad = [k for k, v in want.items() if str(source.get(k)) != v]
          digest = os.environ["UNSIGNED_ARTIFACT_DIGEST"].removeprefix("sha256:")
          if bad or str(source.get("artifact_sha256", "")).removeprefix("sha256:") != digest:
              raise SystemExit(f"signing evidence does not match this run: {{bad or ['artifact_sha256']}}")
          files = {{item.get("path"): item for item in evidence.get("files", [])}}
          mappings = json.loads(os.environ["SIGN_MAP"])
          expected = {{item["basename"] for item in mappings}}
          if set(files) != expected:
              raise SystemExit(f"evidence files mismatch: {{sorted(files)}}")
          for item in mappings:
              policy = item["basename"]
              record = files[policy]
              sig = record.get("signature") or {{}}
              if (sig.get("valid") is not True or sig.get("timestamped") is not True
                      or record.get("original_sha256") == record.get("signed_sha256")):
                  raise SystemExit(f"{{policy}} signature evidence is incomplete")
              signed = root / "signed" / policy
              original = root / "original" / policy
              if not signed.is_file() or not original.is_file():
                  raise SystemExit(f"missing signed payload for {{policy}}")
              if hashlib.sha256(signed.read_bytes()).hexdigest() != record["signed_sha256"]:
                  raise SystemExit(f"{{policy}} signed hash mismatch")
              if hashlib.sha256(original.read_bytes()).hexdigest() != record["original_sha256"]:
                  raise SystemExit(f"{{policy}} original hash mismatch")
              target = Path(item["source"])
              target.parent.mkdir(parents=True, exist_ok=True)
              shutil.copyfile(signed, target)
              per_file = dict(evidence)
              per_file["files"] = [record]
              Path(str(target) + ".signing-evidence.json").write_text(
                  json.dumps(per_file, indent=2) + "\\n", encoding="utf-8")
          print("Wrote signed binaries and evidence:", ", ".join(sorted(expected)))
          PY
      - name: Open signed-binary pull request
        env:
          BRANCH: signed-windows-${{{{ github.run_id }}}}
        run: |
          set -euo pipefail
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git checkout -b "${{{{ env.BRANCH }}}}"
{add_lines}
          git diff --cached --quiet && {{ echo "No signed binary changes."; exit 0; }}
          git commit -m "Sign committed Windows binaries"
          git push origin "HEAD:${{{{ env.BRANCH }}}}"
          gh pr create --repo {json.dumps(repository)} --head "${{{{ env.BRANCH }}}}" \\
            --title "Sign committed Windows binaries" \\
            --body "Signs the committed Windows PE files through miyako/4d-windows-signing and records per-file Authenticode evidence. Merge before the next publish so {repository.split('/')[-1]}.zip ships signed binaries."
"""


def caller(repository: str, apply: bool) -> dict[str, Any]:
    repository = normalize_repository(repository)
    info = repository_info(repository)
    repository = info["repository"]
    if cli_built_callers_present(repository):
        fail(
            f"{repository} already ships its own windows-signing.yml caller "
            "(CLI-built component); enroll it with the policy stage, then "
            "dispatch stage=sign"
        )
    with tempfile.TemporaryDirectory(prefix="enroll-component-") as tmp:
        plan = component_files(repository, Path(tmp))
    plan["policy_entry_draft"] = {
        "repository": repository,
        "repository_id": info["repository_id"],
        "owner_id": info["owner_id"],
        "caller_workflow_ref": f"{repository}/{SIGNING_WORKFLOW}@refs/heads/main",
        "oidc_subjects": subject_candidates(info),
        "ref": "refs/heads/main",
        "event": "workflow_dispatch",
        "files": plan["files"],
    }
    if not apply:
        return plan

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        fail("GH_TOKEN or GITHUB_TOKEN is required to create the caller pull request")
    sha = main_sha(repository)
    branch = BRANCH_PREFIX + enroll.digest((sha + json.dumps(plan["files"])).encode())[:16]
    work = Path(tempfile.mkdtemp(prefix="enroll-caller-"))
    try:
        clone = work / repository.split("/")[1]
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", "main",
             f"https://x-access-token:{token}@github.com/{repository}.git", str(clone)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        subprocess.run(["git", "checkout", "-b", branch], cwd=clone, check=True)
        workflows = clone / ".github" / "workflows"
        workflows.mkdir(parents=True, exist_ok=True)
        (workflows / "windows-signing.yml").write_text(
            signing_workflow(repository, info["repository_id"], plan["mappings"]),
            encoding="utf-8",
        )
        publish_added = patch_publish_trigger(
            workflows / "publish.yml", publish_patterns(plan["mappings"])
        )
        plan["publish_trigger_paths_added"] = publish_added
        added = [".github/workflows/windows-signing.yml"]
        if publish_added:
            added.append(".github/workflows/publish.yml")
        subprocess.run(["git", "add", *added], cwd=clone, check=True)
        subprocess.run(
            ["git", "-c", "user.name=github-actions[bot]",
             "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
             "commit", "-m", "Add committed-binary Windows signing caller"],
            cwd=clone, check=True,
        )
        subprocess.run(["git", "push", "origin", f"HEAD:{branch}"], cwd=clone, check=True)
        publish_note = (
            " It also adds the committed `Resources` paths to the `publish.yml` "
            "push trigger so merging the signed-binary PR cuts a release."
            if publish_added else ""
        )
        pr = subprocess.run(
            ["gh", "pr", "create", "--repo", repository, "--head", branch,
             "--title", "Add committed-binary Windows signing caller",
             "--body", (
                 "Adds a manual `windows-signing.yml` that signs the committed "
                 "`Resources/bin/Windows` PE files through miyako/4d-windows-signing "
                 "and opens a follow-up PR with the signed binaries and evidence."
                 f"{publish_note}\n\n"
                 "The central policy PR is opened separately by the same "
                 "enroll-component run; merge both, then dispatch "
                 "`windows-signing.yml` on main (stage=sign)."
             )],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        plan["pull_request"] = pr.stdout.strip()
        plan["branch"] = branch
    finally:
        shutil.rmtree(work, ignore_errors=True)
    policy_pr = open_policy_pr(repository, plan)
    plan["policy_pull_request"] = policy_pr
    return plan


def policy_plan(repository: str) -> dict[str, Any]:
    repository = normalize_repository(repository)
    info = repository_info(repository)
    repository = info["repository"]
    policy_data = service.load_policy(ROOT / POLICY_PATH)
    if any(entry.get("repository") == repository for entry in policy_data["repositories"]):
        # Idempotent: re-running an enrollment after the policy PR merged is
        # expected, so report status instead of failing the workflow run.
        return {
            "repository": repository,
            "status": "already-enrolled",
            "next": (
                "Dispatch stage=sign to run the signing canary, then publish "
                "a release through the component's publish workflow."
            ),
        }

    if cli_built_callers_present(repository):
        return cli_component_plan(repository, info)

    with tempfile.TemporaryDirectory(prefix="enroll-component-") as tmp:
        plan = component_files(repository, Path(tmp))
    entry = {
        "repository": repository,
        "repository_id": info["repository_id"],
        "owner_id": info["owner_id"],
        "caller_workflow_ref": f"{repository}/{SIGNING_WORKFLOW}@refs/heads/main",
        "oidc_subjects": subject_candidates(info),
        "ref": "refs/heads/main",
        "event": "workflow_dispatch",
        "files": plan["files"],
    }
    service.policy_repository({"repositories": [entry]}, repository)
    return {
        "repository": repository,
        "mode": "committed-binary",
        "entry": entry,
        "files": plan["files"],
        "mappings": plan["mappings"],
    }


def open_policy_pr(repository: str, plan: dict[str, Any]) -> str:
    """Open (or reuse) the central signing-policy PR for a component plan."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        fail("GH_TOKEN or GITHUB_TOKEN is required to create the policy pull request")

    entry = plan["policy_entry_draft"] if "policy_entry_draft" in plan else plan["entry"]
    cli_built = plan.get("mode") == "cli-built" or "additional_caller_workflow_refs" in entry
    service.policy_repository({"repositories": [entry]}, repository)
    updated = json.loads((ROOT / POLICY_PATH).read_text(encoding="utf-8"))
    if any(item.get("repository") == repository for item in updated["repositories"]):
        fail(f"{repository} is already enrolled in the central signing policy")
    updated["repositories"].append(entry)
    new_content = enroll.policy_content(updated)
    # Validate the exact bytes we are about to publish.
    with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as handle:
        handle.write(new_content)
        candidate = Path(handle.name)
    try:
        service.load_policy(candidate)
    finally:
        candidate.unlink(missing_ok=True)

    sha = main_sha(THIS_REPOSITORY)
    branch = POLICY_BRANCH_PREFIX + enroll.digest(
        (repository + json.dumps(entry["oidc_subjects"])).encode()
    )[:16]
    existing = enroll.gh(f"repos/{THIS_REPOSITORY}/git/matching-refs/heads/{branch}")
    if not any(ref.get("ref") == f"refs/heads/{branch}" for ref in existing):
        enroll.gh(
            f"repos/{THIS_REPOSITORY}/git/refs", "POST",
            {"ref": f"refs/heads/{branch}", "sha": sha},
        )
    current = enroll.gh(
        f"repos/{THIS_REPOSITORY}/contents/{POLICY_PATH}?ref={branch}"
    )
    commit_message = (
        f"Enroll {repository} for Windows signing"
        if cli_built
        else f"Enroll {repository} for committed-binary Windows signing"
    )
    enroll.gh(
        f"repos/{THIS_REPOSITORY}/contents/{POLICY_PATH}", "PUT",
        {
            "message": commit_message,
            "content": base64.b64encode(new_content).decode("ascii"),
            "branch": branch,
            "sha": current["sha"],
        },
    )
    subjects = ", ".join(f"`{subject}`" for subject in entry["oidc_subjects"])
    next_step = (
        "The repository ships its own caller workflows (the canary "
        "`windows-signing.yml` and the `publish.yml` sign job), both pinned to "
        "this service. Merge, then dispatch the target repository's "
        "`windows-signing.yml` (stage=sign) to observe the live subject."
        if cli_built
        else "Merge together with the caller PR in the target repository."
    )
    pr = subprocess.run(
        ["gh", "pr", "create", "--repo", THIS_REPOSITORY, "--head", branch,
         "--title", f"Enroll {repository} for Windows signing",
         "--body", (
             f"Adds the central signing policy entry for `{repository}`.\n\n"
             f"- caller: `{entry['caller_workflow_ref']}`\n"
             + (
                 f"- additional callers: {', '.join(f'`{ref}`' for ref in entry['additional_caller_workflow_refs'])}\n"
                 if cli_built else ""
             )
             + f"- subjects: {subjects}\n"
             f"- files: {', '.join(f'`{name}`' for name in entry['files'])}\n\n"
             "The entry accepts both GitHub OIDC subject formats, so no subject "
             f"probe is required. {next_step}"
         )],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return pr.stdout.strip()


def policy(repository: str, apply: bool) -> dict[str, Any]:
    result = policy_plan(repository)
    if result.get("status") == "already-enrolled":
        return result
    if apply:
        try:
            result["policy_pull_request"] = open_policy_pr(result["repository"], result)
        except service.SigningError as error:
            if "is already enrolled" not in str(error):
                raise
            # Lost a race with another enrollment PR for the same repository.
            result["status"] = "already-enrolled"
    return result


def sign(repository: str) -> dict[str, Any]:
    repository = normalize_repository(repository)
    repository = repository_info(repository)["repository"]
    result = subprocess.run(
        ["gh", "workflow", "run", "windows-signing.yml", "--repo", repository, "--ref", "main"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if result.returncode != 0:
        # Fail loudly: a 404 here usually means the component has no
        # windows-signing.yml caller workflow on main.
        raise service.SigningError(
            "could not dispatch windows-signing.yml on "
            + repository
            + " (missing caller workflow?): "
            + (result.stdout + result.stderr).strip()
        )
    return {
        "repository": repository,
        "dispatched": True,
        "output": (result.stdout + result.stderr).strip(),
        "next": (
            "Dispatch https://github.com/" + repository
            + "/actions/workflows/windows-signing.yml manually if the token cannot dispatch workflows."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    inspect_cmd = commands.add_parser("inspect", help="inspect a committed-binary component")
    inspect_cmd.add_argument("repository")
    inspect_cmd.add_argument("--workdir")

    caller_cmd = commands.add_parser("caller", help="create the signing caller PR in the target repo")
    caller_cmd.add_argument("repository")
    caller_cmd.add_argument("--apply", action="store_true")

    policy_cmd = commands.add_parser("policy", help="create the central policy PR")
    policy_cmd.add_argument("repository")
    policy_cmd.add_argument("--apply", action="store_true")

    sign_cmd = commands.add_parser("sign", help="dispatch the target repo signing workflow")
    sign_cmd.add_argument("repository")

    args = parser.parse_args()
    try:
        if args.command == "inspect":
            repository = normalize_repository(args.repository)
            if args.workdir:
                workdir = Path(args.workdir)
                workdir.mkdir(parents=True, exist_ok=True)
            else:
                workdir = Path(tempfile.mkdtemp(prefix="enroll-inspect-"))
            print(json.dumps(component_files(repository, workdir), indent=2, ensure_ascii=False))
        elif args.command == "caller":
            print(json.dumps(caller(args.repository, args.apply), indent=2, ensure_ascii=False))
        elif args.command == "policy":
            print(json.dumps(policy(args.repository, args.apply), indent=2, ensure_ascii=False))
        elif args.command == "sign":
            print(json.dumps(sign(args.repository), indent=2, ensure_ascii=False))
        return 0
    except Exception as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
