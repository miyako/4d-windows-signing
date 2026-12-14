#!/usr/bin/env python3
"""Rewrite a fleet-template release.yml so its Windows plugin is centrally signed.

Applies only to the "T1" shape found across the 4d-plugin-* fleet (see
docs/fleet/rollout.md): a `build-windows` job that uploads exactly one `.4DX`
as artifact `windows-binaries`, consumed by `build-macos` from `winbuild`.

The transformation is textual so comments and formatting are preserved. Each
anchor must match exactly once or the patch is refused; nothing is guessed.

Changes made:
  * drop the `push: tags` trigger (the central policy accepts only
    workflow_dispatch on refs/heads/main) and add a boolean
    `windows-signing-canary` input that skips the macOS/publish job;
  * fail build-windows unless dispatched manually on main;
  * build-windows gets read-only permissions and uploads the unsigned 4DX with
    the pinned upload-artifact as `windows-unsigned-<run>-<attempt>`;
  * a `sign-windows` job calls the pinned central reusable workflow;
  * a cheap ubuntu `verify-signed-windows` job binds the signed artifact's
    evidence to this run and the uploaded digest;
  * build-macos waits for both, downloads the signed artifact to the runner's
    temp folder (outside the checkout, whose final publish check may refuse
    untracked files), copies only `signed/<name>.4DX` into `winbuild/` (so the
    existing merge step is unchanged) and rechecks its hash.

Usage:
  fleet_patch.py check   RELEASE_YML            # print the policy file name
  fleet_patch.py patch   RELEASE_YML [-o OUT]   # write the patched workflow
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SIGNER_PIN = "64b109de5473650452815bffe045dc2006abfaf4"
SIGNER = f"miyako/4d-windows-signing/.github/workflows/sign-windows.yml@{SIGNER_PIN}"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2"
DOWNLOAD = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0"
MARKER = "# windows-signing: fleet_patch v1"


class PatchError(Exception):
    pass


def once(pattern: str, text: str, flags: int = re.M) -> re.Match:
    matches = list(re.finditer(pattern, text, flags))
    if len(matches) != 1:
        raise PatchError(f"anchor matched {len(matches)} times: {pattern!r}")
    return matches[0]


def job_block(text: str, name: str) -> re.Match:
    return once(rf"^  {re.escape(name)}:\n(?:(?:[ \t]*#.*|    .*|[ \t]*)\n)*", text)


def resolve_env(text: str, value: str) -> str:
    def lookup(m: re.Match) -> str:
        env = once(rf"^  {m.group(1)}:[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|([^#\n]*?))[ \t]*(?:#.*)?$", text)
        return next(g for g in env.groups() if g is not None)
    return re.sub(r"\$\{\{\s*env\.([A-Z_]+)\s*\}\}", lookup, value)


def analyse(text: str) -> dict:
    if MARKER in text or "sign-windows.yml@" in text:
        raise PatchError("workflow already calls a Windows signer")
    windows = job_block(text, "build-windows").group(0)
    if not re.search(r"^    runs-on: windows-", windows, re.M):
        raise PatchError("build-windows does not run on Windows")
    for key in ("outputs:", "permissions:", "if:"):
        if re.search(rf"^    {key}", windows, re.M):
            raise PatchError(f"build-windows already defines {key}")
    upload = once(
        r"^      - (?:name: [^\n]*\n        )?uses: actions/upload-artifact@v4\n        with:\n"
        r"          name: windows-binaries\n(?:          #[^\n]*\n)*"
        r"          path: (?:\|\n            )?([^\n|]+)\n          if-no-files-found: error\n",
        windows,
    )
    path = upload.group(1).strip()
    filename = resolve_env(text, path.rsplit("/", 1)[-1])
    if not re.fullmatch(r"[A-Za-z0-9._-](?:[A-Za-z0-9._ -]*[A-Za-z0-9._-])?\.4DX", filename, re.I):
        raise PatchError(f"upload is not one literal .4DX file: {path}")
    macos = job_block(text, "build-macos").group(0)
    once(r"^    needs: \[version, build-windows\]\n", macos)
    once(
        r"^      - (?:name: [^\n]*\n        )?uses: actions/download-artifact@v4\n        with:\n"
        r"          name: windows-binaries\n          path: winbuild\n",
        macos,
    )
    if re.search(r"^    if:", macos, re.M):
        raise PatchError("build-macos already has a condition")
    return {"file": filename, "upload_path": path}


def patch(text: str, canary: bool | None = None) -> tuple[str, dict]:
    """canary=None: add the canary input only where workflow_dispatch already has inputs.

    Zero-input workflows (preflight and dispatch styles) derive the release from
    source metadata, refuse an already released version, and their contract tests
    require zero dispatch inputs; there the next real release is the check
    (fail-closed: build-macos never runs unless signing and verification succeed).
    """
    info = analyse(text)
    if canary is None:
        canary = bool(re.search(r"^  workflow_dispatch:\n    inputs:\n", text, re.M))
    info["canary"] = canary
    out = text

    # Triggers: manual dispatch on main only, with a nonpublishing canary switch.
    on = once(r"^on:\n((?:[ \t]+.*\n|[ \t]*\n)*)", out)
    block = on.group(1)
    block = re.sub(r"^  push:\n    tags:\n(?:      - .*\n)+", "", block, flags=re.M)
    canary_input = (
        "      windows-signing-canary:\n"
        "        description: Build and sign Windows only; skip macOS and publication\n"
        "        type: boolean\n"
        "        default: false\n"
    )
    if not canary:
        if not re.search(r"^  workflow_dispatch:", block, re.M):
            raise PatchError("no workflow_dispatch trigger")
    elif re.search(r"^  workflow_dispatch:\n    inputs:\n", block, re.M):
        block = block.replace("  workflow_dispatch:\n    inputs:\n",
                              "  workflow_dispatch:\n    inputs:\n" + canary_input, 1)
    elif re.search(r"^  workflow_dispatch:\s*\n", block, re.M):
        block = re.sub(r"^  workflow_dispatch:\s*\n",
                       "  workflow_dispatch:\n    inputs:\n" + canary_input,
                       block, count=1, flags=re.M)
    else:
        raise PatchError("no workflow_dispatch trigger")
    if re.search(r"^  (push|pull_request|schedule|release|workflow_run):", block, re.M):
        raise PatchError("unexpected extra trigger remains")
    out = out[:on.start(1)] + block + out[on.end(1):]
    out = out.replace("\non:\n", f"\n{MARKER}\non:\n", 1) if not out.startswith("on:") else MARKER + "\n" + out

    # build-windows: read-only, outputs, main-only guard, pinned unsigned upload.
    win = job_block(out, "build-windows")
    w = win.group(0)
    w = re.sub(
        r"^(    runs-on: windows-[^\n]*\n)",
        r"\1    permissions:\n      contents: read\n"
        "    outputs:\n"
        "      artifact-id: ${{ steps.unsigned.outputs.artifact-id }}\n"
        "      artifact-digest: ${{ steps.unsigned.outputs.artifact-digest }}\n",
        w, count=1, flags=re.M,
    )
    w = re.sub(
        r"^(    steps:\n)",
        r"\1      - name: Require manual dispatch on main\n"
        "        shell: bash\n"
        "        run: |\n"
        "          if [[ \"$GITHUB_REF\" != \"refs/heads/main\" || \"$GITHUB_EVENT_NAME\" != \"workflow_dispatch\" ]]; then\n"
        "            echo \"Signed releases require a manual dispatch on main\" >&2\n"
        "            exit 1\n"
        "          fi\n",
        w, count=1, flags=re.M,
    )
    w = re.sub(
        r"^(      - (?:name: [^\n]*\n        )?)uses: actions/upload-artifact@v4\n        with:\n"
        r"          name: windows-binaries\n((?:          #[^\n]*\n)*)"
        r"(          path: (?:\|\n            )?[^\n]+\n          if-no-files-found: error\n)",
        lambda m: (
            "      - name: upload unsigned windows binary\n"
            "        id: unsigned\n"
            f"        uses: {UPLOAD}\n"
            "        with:\n"
            "          name: windows-unsigned-${{ github.run_id }}-${{ github.run_attempt }}\n"
            + m.group(2) + m.group(3) + "          retention-days: 1\n"
        ),
        w, count=1, flags=re.M,
    )
    out = out[:win.start()] + w + out[win.end():]

    # New jobs before build-macos.
    name = info["file"]
    verify = f"""  sign-windows:
    needs: build-windows
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: {SIGNER}
    with:
      unsigned-artifact-id: ${{{{ needs.build-windows.outputs.artifact-id }}}}
      unsigned-artifact-digest: ${{{{ needs.build-windows.outputs.artifact-digest }}}}

  verify-signed-windows:
    needs: [build-windows, sign-windows]
    runs-on: ubuntu-latest
    permissions:
      contents: read
    outputs:
      signed-sha256: ${{{{ steps.check.outputs.signed-sha256 }}}}
    steps:
      - uses: {DOWNLOAD}
        with:
          artifact-ids: ${{{{ needs.sign-windows.outputs.signed-artifact-id }}}}
          path: signed-windows
          merge-multiple: true
      - name: Bind signed {name} to this run
        id: check
        env:
          SIGNED_FILE: {name}
          UNSIGNED_ARTIFACT_ID: ${{{{ needs.build-windows.outputs.artifact-id }}}}
          UNSIGNED_ARTIFACT_DIGEST: ${{{{ needs.build-windows.outputs.artifact-digest }}}}
        run: |
          python3 - <<'PY'
          import hashlib, json, os, pathlib
          env = os.environ
          root = pathlib.Path("signed-windows")
          ev = json.loads((root / "evidence.json").read_text(encoding="utf-8"))
          src = ev["source"]
          digest = env["UNSIGNED_ARTIFACT_DIGEST"].removeprefix("sha256:")
          want = {{"repository": env["GITHUB_REPOSITORY"], "repository_id": env["GITHUB_REPOSITORY_ID"],
                  "run_id": env["GITHUB_RUN_ID"], "run_attempt": env["GITHUB_RUN_ATTEMPT"],
                  "commit": env["GITHUB_SHA"], "ref": "refs/heads/main", "event": "workflow_dispatch",
                  "artifact_id": env["UNSIGNED_ARTIFACT_ID"]}}
          bad = [k for k, v in want.items() if str(src.get(k)) != v]
          if bad or src.get("artifact_sha256", "").removeprefix("sha256:") != digest:
              raise SystemExit(f"evidence does not match this run: {{bad or ['artifact_sha256']}}")
          files = ev["files"]
          if [f["path"] for f in files] != [env["SIGNED_FILE"]]:
              raise SystemExit("evidence must cover exactly the one plugin file")
          f = files[0]
          signed = hashlib.sha256((root / "signed" / f["path"]).read_bytes()).hexdigest()
          original = hashlib.sha256((root / "original" / f["path"]).read_bytes()).hexdigest()
          if (signed != f["signed_sha256"] or original != f["original_sha256"]
                  or f["signature"].get("valid") is not True or f["signature"].get("timestamped") is not True):
              raise SystemExit("signed file does not match its verified evidence")
          print(f"{{f['path']}}: {{original}} -> {{signed}}")
          with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
              out.write(f"signed-sha256={{signed}}\\n")
          PY

"""
    mac = job_block(out, "build-macos")
    out = out[:mac.start()] + verify + out[mac.start():]

    mac = job_block(out, "build-macos")
    m = mac.group(0)
    m = m.replace(
        "    needs: [version, build-windows]\n",
        "    needs: [version, build-windows, sign-windows, verify-signed-windows]\n"
        + ("    if: ${{ !inputs.windows-signing-canary }}\n" if canary else ""),
        1,
    )
    m = re.sub(
        r"^      - (?:name: [^\n]*\n        )?uses: actions/download-artifact@v4\n        with:\n"
        r"          name: windows-binaries\n          path: winbuild\n",
        lambda _: (
            "      - name: download signed windows binary\n"
            f"        uses: {DOWNLOAD}\n"
            "        with:\n"
            "          artifact-ids: ${{ needs.sign-windows.outputs.signed-artifact-id }}\n"
            "          path: ${{ runner.temp }}/signed-windows\n"
            "          merge-multiple: true\n"
            "\n"
            "      - name: stage verified signed windows binary\n"
            "        env:\n"
            f"          SIGNED_FILE: {name}\n"
            "          SIGNED_SHA256: ${{ needs.verify-signed-windows.outputs.signed-sha256 }}\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            "          mkdir -p winbuild\n"
            "          cp \"$RUNNER_TEMP/signed-windows/signed/$SIGNED_FILE\" \"winbuild/$SIGNED_FILE\"\n"
            "          echo \"$SIGNED_SHA256  winbuild/$SIGNED_FILE\" | shasum -a 256 -c -\n"
        ),
        m, count=1, flags=re.M,
    )
    out = out[:mac.start()] + m + out[mac.end():]
    analyse_patched(out, canary)
    return out, info


def analyse_patched(text: str, canary: bool = True) -> None:
    if canary != ("windows-signing-canary" in text):
        raise PatchError("canary input presence does not match the requested mode")
    for needle in (SIGNER, "id: unsigned", "verify-signed-windows:",
                   "artifact-ids: ${{ needs.sign-windows.outputs.signed-artifact-id }}"):
        if needle not in text:
            raise PatchError(f"patched workflow lacks {needle!r}")
    if "name: windows-binaries" in text or re.search(r"^\s+tags:", text, re.M):
        raise PatchError("patched workflow still uses the unsigned handoff or tag trigger")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["check", "patch"])
    parser.add_argument("workflow", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--canary", dest="canary", action="store_true", default=None,
                      help="add the windows-signing-canary input (default: only if dispatch already has inputs)")
    mode.add_argument("--no-canary", dest="canary", action="store_false")
    args = parser.parse_args()
    text = args.workflow.read_text(encoding="utf-8")
    try:
        if args.command == "check":
            print(analyse(text)["file"])
        else:
            result, _ = patch(text, args.canary)
            (args.output or args.workflow).write_text(result, encoding="utf-8")
    except PatchError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
