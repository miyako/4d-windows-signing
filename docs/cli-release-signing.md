# Signing upstream `*-cli` releases

Reusable pattern for CLI repositories whose binaries are consumed by 4D
component repositories through pinned release assets (the
`external-*-v1` adapter model: verify upstream bytes, never rebuild or
re-sign them downstream).

## Why upstream

A component cannot sign a pinned upstream binary after download: its
provenance manifests record the upstream digests, and mutating the binary
breaks same-source verification. Sign once, at the source, and let
consumers pin the signed bytes.

## Caller requirements (enforced centrally)

- `workflow_dispatch` on `refs/heads/main` only — tag-push and
  pull-request events cannot call the signer.
- The caller workflow file must be allowlisted in
  `policy/signing-policy.json` with exact `repository_id`, `owner_id`,
  `caller_workflow_ref`, `oidc_subject`, `ref`, `event` and `files`.
- The unsigned artifact must contain only the exact policy `files`
  (e.g. `quickdraw.exe`) at top level; stage with
  `compression-level: 0` and pass the upload-artifact id/digest through.

## Release job shape (see miyako/quickdraw-cli release.yml)

1. `native` — build and package unsigned per-target archives (existing
   CI matrix, `workflow_call`).
2. `windows-sign-input` — download the tested Windows archive, extract
   the exact binary (`bin/<name>.exe`) so the signed bytes are the same
   bytes CI verified, stage as `<name>.exe`, upload, expose
   `artifact-id`/`artifact-digest`.
3. `windows-sign` — call
   `miyako/4d-windows-signing/.github/workflows/sign-windows.yml@<full-sha>`
   with those outputs.
4. `windows-package` — on the matching Windows runner, repackage the
   signed binary plus the signing service's `evidence.json` into the
   release archive; the manifest records `signed: true` and an
   `authenticode` object binding original/signed digests and signer
   metadata. Verify the archive before upload.
5. `publish` — combine with the other platform archives, publish, and
   only then create the `v<version>` tag at the dispatched commit.

Component repositories pin the resulting `sha256`/`binary_sha256`/
`manifest_sha256` values and drop any local signing/overlay steps.

## In-repo CLI-built components (4D component template)

Components built from `miyako/4d-component-template` do not consume an
upstream `*-cli` release: `ci.yml` cross-builds `cli-macos-x64`,
`cli-macos-arm64` and `cli-windows-x64` inside the same run, and `build.yml`
packages all three into one cross-platform bundle. There is no upstream
manifest to bind, so the signed Windows executable has to be produced and
verified inside the release run.

The service interface is identical to the upstream pattern — one
`windows-signing.yml` caller pinned to the exact service commit, plus the
release caller passing an upload id and digest. Only the job placement
differs:

1. `windows_stage` (windows-2022) — download `cli-windows-x64`, check the
   executable against the release commit, and upload **only** the
   `<cli>.exe` to a run-scoped artifact, exposing `artifact-id` and
   `artifact-digest`.
2. `windows_sign` — `uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@<full-sha>`
   with `if: needs.preflight.outputs.windows_signing == 'true'` and
   `permissions: {contents: read, actions: read, id-token: write}`.
3. `windows_verify` (windows-2022) — re-download the tested unsigned
   artifact and, on the signed path, the central artifact; compare PE
   fields, verify the Authenticode chain and publisher, re-run the CLI
   contract vectors against the signed bytes, then upload the accepted
   `cli-windows-release` artifact.
4. `compile` — downloads `cli-windows-release` (not `cli-windows-x64`) so a
   signed executable is what ends up inside the bundle.

Apple and Windows signing must stay independently optional: the Windows
jobs are gated on a policy output (`windows_signing`), the macOS jobs on
`apple_signing`, and neither may be skipped by the other's absence.

### Two conditions that silently break the chain

- **`needs` + `skipped`.** GitHub skips any job whose transitive `needs`
  contains a skipped job unless its `if` uses a status function. A
  conditional `windows_sign` therefore silently skips `windows_verify`,
  `compile` and `publish`. Every downstream job needs
  `always() && needs.X.result == 'success'` (and explicit
  `'skipped'`/`'success'` pairing for the optional signer) — add `if:` to
  existing jobs even where the graph looks unchanged.
- **Nested artifact directory.** `actions/download-artifact@v4` with
  `path:` and no `name:` extracts under `<path>/<artifact-name>/`
  (`artifact-ids` uses the artifact's own name, e.g.
  `windows-signed-<run_id>-<run_attempt>`, plus the caller's optional
  `artifact-suffix`, a lowercase slug of 1-16 characters). Two signings in the
  same run otherwise upload identically named artifacts and by-id downloads fail
  with "None of the provided artifact IDs were found"; pass distinct suffixes
  instead. The suffix is appended after the run suffix while the caller names
  its own unsigned uploads, so the pair is
  `windows-unsigned-arm64-<run_id>-<run_attempt>` in and
  `windows-signed-<run_id>-<run_attempt>-arm64` out. A verifier pointed at
  `build/central-signed` sees nothing. Either pass the exact nested path,
  or flatten with `merge-multiple: true`. Never relax the verifier to
  accept a parent directory: it must require exactly `evidence.json`,
  `original/<cli>.exe`, `signed/<cli>.exe` and reject extra entries,
  directories and symlinks.

### Re-running a failed publication

`release_assets.py publish` uses `gh release create --verify-tag`, so a
version whose release already exists cannot be re-published. Delete the
tag and release first, then dispatch `build.yml` again on `main` — the
Windows signing gate then runs a fresh signer approval for the new run.
