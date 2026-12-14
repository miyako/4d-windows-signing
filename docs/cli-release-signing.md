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
