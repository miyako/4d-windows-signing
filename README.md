# Shared Windows signing

**Fleet enrollment:** See [the enrollment runbook](docs/enrollment.md). The reusable workflow pin is `64b109de5473650452815bffe045dc2006abfaf4`, and the caller example below uses it; any older `845f6be...` example in history is historical and must not be used. The existing Shadow and PDF-printer exact FICs remain; the owner-scoped preview FIC is additionally constrained to this exact reusable-workflow SHA.

**Docling enrollment:** Its observed immutable subject is `repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main`; the nonpublishing pre-enrollment canary confirmed central denial before OIDC/signing. This change adds its exact two-workflow, two-artifact allowlist. Dispatch the nonpublishing signing canary only after the policy reaches protected `main`.

**openid proposal:** This branch stages the requested caller and file allowlist for `miyako/openid` (nonpublishing canary `windows-signing.yml` plus publishing `publish.yml`, both containing the exact reusable-workflow pin on branch `centrally-signed-windows` in [miyako/openid#6](https://github.com/miyako/openid/pull/6), single file `oidc-cli.exe`). Its immutable-format OIDC subject is not yet independently observed: openid was created 2026-11-11, so the same immutable default as shadow/docling/CLD2 is expected, and a mismatch fails closed at the service preflight. Do not merge this policy until the openid caller PR is merged to protected `main` and a pre-enrollment canary or probe confirms the subject.

This repository is the central Windows signing service for explicitly approved 4D plugin/component repositories. Central policy explicitly authorizes Shadow and PDF printer; Docling was added after its subject and nonpublishing denial probes succeeded, and this change stages openid pending the same verification. Each entry binds immutable IDs, exact workflow refs, manual `main` dispatch and exact package/PE paths. The policy contains verified nonsecret Azure IDs, profile EKU, exact Windows signer subject, and signing/timestamp root hash.

The environment-free reusable workflow is pinned to commit SHA `64b109de5473650452815bffe045dc2006abfaf4`. It loads policy only from fixed central `refs/heads/main`, verifies the checkout result, and records the resolved policy commit SHA in each evidence file. Caller-controlled secrets cannot select or roll back policy. Policy updates/revocations apply to subsequent runs; cancel in-flight runs separately for immediate revocation.

## Caller contract

The caller builds on a Windows runner **without** `id-token: write`, uploads only the intended unsigned PE files with `actions/upload-artifact` v4, and passes that action's ID and SHA-256 digest to this reusable workflow by a full 40-character commit SHA. The service checks the caller's immutable repository/owner IDs, exact caller workflow path/ref, branch, manual-dispatch event, OIDC claims, current run/attempt, and artifact ID/name/digest. The central policy lists each exact relative file path; wildcards and caller-selected signing profiles are not supported.

Example `miyako/shadow/.github/workflows/windows-signing.yml` for the approved canary:

```yaml
name: Windows signing canary

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  build:
    runs-on: windows-2022
    permissions:
      contents: read
    outputs:
      artifact-id: ${{ steps.unsigned.outputs.artifact-id }}
      artifact-digest: ${{ steps.unsigned.outputs.artifact-digest }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31
        with:
          toolchain: stable
      - name: Build unsigned Windows CLI
        working-directory: cli
        run: cargo build --release
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        id: unsigned
        with:
          name: windows-unsigned-${{ github.run_id }}-${{ github.run_attempt }}
          path: cli/target/release/shadow-cli.exe
          if-no-files-found: error
          retention-days: 1
  sign:
    needs: build
    permissions:
      contents: read
      actions: read
      id-token: write
    uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4
    with:
      unsigned-artifact-id: ${{ needs.build.outputs.artifact-id }}
      unsigned-artifact-digest: ${{ needs.build.outputs.artifact-digest }}
```

`miyako/shadow` already builds `cli/target/release/shadow-cli.exe` in its Windows job. The canary example uses a separate manual workflow so it does not run the existing release/publish path. The other approved caller is exactly `miyako/shadow/.github/workflows/build.yml@refs/heads/main`, also restricted to `workflow_dispatch`. The existing Build & Release workflow publishes releases: authorizing it is not itself a nonpublishing canary, and its integration must explicitly gate any publication. Because `upload-artifact` stores a single file by its basename, the policy entry is exactly `shadow-cli.exe`. The repo ID is `1463546635` and owner ID is `1725068`.

A caller that publishes more than one unsigned upload in the same run — for
example a Windows x64 and an ARM64 CLI — declares each allowed upload name in
the policy entry as `artifact_names`, using only the canonical
`windows-unsigned` prefix and the `{run_id}`/`{attempt}` placeholders:

```json
"artifact_names": ["windows-unsigned-{run_id}-{attempt}",
                    "windows-unsigned-arm64-{run_id}-{attempt}"]
```

For per-tool or otherwise independently reused subsets, policy can instead
declare `artifact_suffix_file_sets`, a finite map from the existing
`artifact-suffix` input to disjoint exact path arrays. The entry's `files` must
equal the union of those arrays, and the upload must contain exactly the set
selected by its suffix. Each suffix is a lowercase slug of 1-16 characters;
the corresponding upload name is exactly
`windows-unsigned-<suffix>-<run_id>-<run_attempt>`. Unknown or omitted suffixes
fail preflight before OIDC. This mapping cannot be combined with
`artifact_names` or `caller_file_sets`; entries without it retain their current
behavior. See [the enrollment runbook](docs/enrollment.md#signing-approval) for
the JSON schema.

An entry using neither `artifact_names` nor suffix file sets accepts only
`windows-unsigned-<run>-<attempt>`; every declared name is still bound to the
run, attempt, commit and uploaded archive digest before any signing happens.

To check that GitHub can resolve the proposed reusable workflow revision:

```bash
gh api repos/miyako/4d-windows-signing/commits/64b109de5473650452815bffe045dc2006abfaf4 --jq .sha
```

The reported `gh api` SHA must exactly equal the caller and FIC pin. Do not squash/rewrite the pinned commit.

The sign job returns a separate artifact named `windows-signed-<run-id>-<attempt>` containing:

- an optional caller-chosen `-<slug>` suffix, so one run that signs two
  executables (for example x64 and ARM64) gets two distinct, downloadable names.
  The slug is lowercase letters, digits and inner hyphens, 1-16 characters, with
  no leading or trailing hyphen (`[a-z0-9](?:[a-z0-9-]{0,14}[a-z0-9])?`);
  preflight rejects anything else. Bear in mind that this suffix is appended
  after the run suffix, whereas the caller names its own unsigned uploads, so a
  parallel caller usually ends up with
  `windows-unsigned-arm64-<run_id>-<run_attempt>` for the input and
  `windows-signed-<run_id>-<run_attempt>-arm64` for the output. Any verifier that
  re-derives those names must allow one slug in each position;


- `original/`: preserved unsigned files;
- `signed/`: files verified after signing; and
- `evidence.json`: run/artifact provenance fields plus each original and signed SHA-256, signer details, and timestamp details.

It does not publish or release anything. Keep the first run a manual, nonpublishing canary and inspect/download the signed artifact and evidence before considering any release integration.

## MSIX packages

A policy `files` entry ending in `.msix` or `.msixbundle` is signed as a whole package instead of as a PE file. Windows only installs a package whose signer subject equals the manifest `Identity/@Publisher`, so before any Azure login the intake requires:

- a ZIP with `AppxBlockMap.xml`, `[Content_Types].xml` and no `AppxSignature.p7x` (unsigned);
- for `.msix`, `AppxManifest.xml` with a foundation `Package` root; for `.msixbundle`, `AppxMetadata/AppxBundleManifest.xml` with a `Bundle` root and at least one top-level `.msix` member, each of which passes the same checks;
- exactly one `Identity` whose `Publisher` is byte-for-byte the policy `expected_subject` (`CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, L=渋谷区, S=Tokyo-to, C=JP`);
- manifests under 1 MiB with no DTD or entity declarations.

Only the package or bundle signature is added: PE files inside the package are not signed by this service. The same `Verify-Signatures.ps1` checks (Authenticode status, subject, profile EKU, pinned signer and timestamp roots) run on the signed package. Because the signing certificate chains to `Microsoft Identity Verification Root Certificate Authority 2020`, users can install the signed package without importing a certificate.

**4d-pdf-printer:** `release.yml` on `main` by `workflow_dispatch` remains limited to `GenericPrintToPDF.msixbundle`. The separate `caller_file_sets` entry permits only `offline-setup.yml` on `main` by `workflow_dispatch` to sign `GenericPrintToPDF-setup.exe`. Legacy caller refs retain the entry's default `files` list. Older service pins do not recognize this new caller. The setup EXE uses the existing PE intake and Authenticode verification, including the same subject, EKU and timestamp checks.

Activation requires an approved immutable service commit reachable after merge, the exact new SHA in the PDF caller and a matching **repository-specific** flexible FIC expression. Keep the existing FIC and old caller pin working during migration; changing or adding an Entra credential requires explicit approval and an administrator with application credential-management permissions. Bind issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, subject `repo:miyako@1725068/4d-pdf-printer@1436676651:ref:refs/heads/main`, repository ID `1436676651`, owner ID `1725068`, and `job_workflow_ref` equal to `miyako/4d-windows-signing/.github/workflows/sign-windows.yml@<new-full-commit-sha>`. Do not broaden an owner-scoped FIC or replace the old pin without coordinating existing callers. The actual SHA and precise expression are recorded in the PR after the implementation commit; do not squash or rewrite it. Do not sign or publish the setup EXE until the caller, central policy, pin, FIC binding and offline device validation are approved and complete.

## Project directory qualification

`policy-check.yml` validates the policy, runs the unit tests and, on pull requests, rejects a diff that removes a currently allowlisted repository (label `policy-removal-approved` for a deliberate revocation). A policy branch created before another enrollment merged otherwise adds its own entry and drops that one, and the affected repository fails later with `Repository is not explicitly allowlisted`.

Projects are added to [miyako.github.io](https://miyako.github.io) only after their latest release passes an independent signature gate. [`docs/directory.md`](docs/directory.md) documents the full criteria; in short, dispatching [`directory-qualify.yml`](.github/workflows/directory-qualify.yml) with a repository name checks the latest release's installable package ZIP (`{repo}.zip` for components; the plugin-named ZIP, resolved by uniqueness or the policy's `.4DX` basename, for plugins). Windows checks use `osslsigncode` against the policy-pinned Microsoft root and the file list in `policy/signing-policy.json`; macOS checks are optional and use `codesign` for Developer ID signatures under `bin/macOS/`. If the repository is already listed the run exits before downloading release assets. A qualified, unlisted repository gets a reviewed pull request automatically (a `DIRECTORY_TOKEN` secret is required). [`scripts/directory_qualify.py`](scripts/directory_qualify.py) provides the same `check` and `update` commands locally. For components that ship committed Windows binaries under `Resources/bin/Windows`, [`enroll-component.yml`](.github/workflows/enroll-component.yml) automates enrollment for repos like `miyako/UUID`: one `caller` dispatch opens both the target-repo signing PR (which also extends the `publish.yml` push paths so the signed-binary merge cuts a release) and the central policy PR. Repositories that build their Windows CLI in CI from the 4D component template (for example `miyako/DraftEmail`, `miyako/CardDAV`) already ship their own service-pinned `windows-signing.yml` canary plus a release caller on main, named `build.yml` in the current template and `publish.yml` in older destinations: the same `policy` dispatch detects either layout, requires both callers to pin the enrolled service commit or a later revision of it (a newer revision can declare inputs such as `artifact-suffix` that the enrolled one lacks), validates `template.json`'s CLI name and opens only the central policy PR (stage `caller` rejects them with guidance, since no caller is generated). Policy entries may list both known OIDC `sub` formats via `oidc_subjects`, so no subject probe is needed. A freshly enrolled entry is only readable by signer revisions that understand that list, so a caller pinning an older revision fails at authorization with `Allowlist entry is incomplete`; see [the enrollment runbook](docs/enrollment.md#caller-pin-and-signed-artifact-layout), which also covers downloading the run-named signed artifact with `merge-multiple: true`.

## Central setup gates

1. Shadow and 4d-pdf-printer are explicitly enrolled. The Docling entry in this branch binds immutable IDs, its two exact caller workflows, `main`, `workflow_dispatch`, the observed immutable OIDC subject, and two exact PE paths. Discovery is not authorization.
2. The selected central trust route uses Microsoft Entra **flexible federated identity credentials (preview)**. The owner-scoped FIC binds a default-main `sub` pattern, owner ID, and exact `job_workflow_ref`; the retained exact Shadow/PDF-printer FICs also bind repository IDs. A legacy exact-subject credential cannot constrain the reusable workflow.
3. The existing separate single-tenant app `4d-windows-signing-github` has its original exact Shadow and PDF-printer FICs plus an owner-scoped preview FIC. That FIC matches default main-branch `sub` formats, immutable owner ID `1725068`, and the exact reusable workflow ref at SHA `64b109de5473650452815bffe045dc2006abfaf4`. This supports both legacy and immutable GitHub default subjects while leaving the per-repository gate in central policy. Do not modify the direct Docling signing identity/FIC or its account-scope role. Entra does **not** evaluate caller `workflow_ref`, `ref`, `event_name`, run ID, or artifact data; the central workflow checks these before Azure login.
4. Azure confirms **Artifact Signing Certificate Profile Signer** is already assigned to the new service principal at the `fourD-public` certificate-profile scope. No additional role assignment is needed. The central policy also pins subscription `137e397b-ee4b-4586-b8f5-9562c2fb55a1`; these IDs are nonsecret and are not GitHub environment secrets.
5. The signing job specifies no GitHub environment and needs no environment secrets or per-run environment approval. Azure IDs come from central policy and Azure uses OIDC without a client secret.
6. Central `main` has branch protection requiring pull requests, enforcing administrators, and blocking force pushes and deletion. It requires zero approvals: the solo operator reviews and merges policy changes, not a separate team. This relies on control of the operator's GitHub account and does not provide independent review. An automated PR test check can catch regressions without adding per-run approvals. Removing Shadow from the central policy revokes subsequent runs without changing its workflow pin; cancel in-flight jobs for immediate revocation.
7. Dispatch the Docling canary only after review and merge of this policy change. Its manual `workflow_dispatch` path is nonpublishing; inspect its signed artifact/evidence before any release integration.

GitHub's legacy `sub` is name/ref-based; newer or opted-in repositories may use immutable IDs in the `sub`. Shadow's observed immutable default subject is `repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main`; Docling's subject was independently observed by its non-signing probe. The owner-scoped FIC matches default-subject forms but does not change repository subject templates. Entra flexible FIC expressions still require `sub` and one or both immutable repository ID claims. Do not copy a legacy `sub` into an immutable-subject setup or assume repository discovery proves authorization.

The retained exact Shadow FIC is repository-bound (unlike the separate owner-scoped FIC):

```text
claims['sub'] eq 'repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main' and claims['repository_id'] eq '1463546635' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4'
```

The retained exact Shadow credential's expression is shown here for reference only; it is already configured and must not be recreated. The owner-scoped FIC is separate and matches both legacy and immutable default subjects:

```text
claims['sub'] matches 'repo:*:ref:refs/heads/main' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4'
```

The owner-scoped FIC permits matching default-main identities from the fixed owner only through the exact central workflow revision; central preflight and the signing job further restrict repository ID, caller workflow/ref/event, run, artifact, and exact file paths. It intentionally does not filter the caller workflow/ref/event at Entra. The exact Shadow/PDF-printer FICs remain independent and unchanged.

For fleet scale, Entra currently limits each app to 20 federated credentials, but the owner-scoped flexible FIC can match multiple repositories: hundreds of repositories need not mean hundreds of FICs. Exact Shadow and PDF-printer credentials remain intact. The [enrollment runbook](docs/enrollment.md) describes discovery, explicit approval, digest-bound plans, caller branches, and the owner-scoped FIC. Discovery alone never enrolls a repository.

The shared credential broadens Entra trust beyond the exact repo FICs: Entra does not enforce individual repository IDs or caller workflow. Before any OIDC-enabled job starts, a separate job with no `id-token` permission fetches central policy and checks exact repository/owner IDs, caller workflow/ref, and event. The signing job independently rechecks policy, OIDC claims, and artifact identity before Azure login. Only after preflight can its pinned actions and trusted scripts access OIDC; no caller source is executed in either job.

This design supports a shared credential only while the workflow, pinned dependencies, GitHub-hosted runners, and central policy remain trusted and protected: Entra itself cannot enforce that preflight ran, and a compromised trusted action or runner can bypass it. Policy changes between jobs are revalidated in the signing job; cancel in-flight jobs for immediate revocation. The exact workflow SHA has completed the Shadow signing canary; Docling's pre-enrollment denial and subject probes are verified. The upcoming Docling signing canary is required to validate the shared credential path. Keep the operator's PR-and-merge flow without team-dependent or per-run environment approvals.

The Azure portal setup has already assigned **Artifact Signing Certificate Profile Signer** to service principal `d5ec4e3f-78c2-42bf-9617-e7401279b0bd` at the `fourD-japan/fourD-public` profile scope. Do not assign a broader account- or subscription-level role.

## Trust and operational boundary

The sign job never checks out or executes caller source, artifact scripts, manifests, or build tools. It downloads the current-run artifact by ID, checks the uploaded digest and run attempt, rejects unsafe archives and unapproved entries, and admits only the exact policy-listed PE files. The caller's build still determines the unsigned bytes: this service verifies which repository/workflow/run supplied them and preserves hashes, but **does not claim that a build-produced manifest is a provenance attestation or that the binary is benign**. Protect the caller's default branch and workflow file accordingly.

The service pins its GitHub Actions by commit SHA, disables dependency caching, uses bounded archive/file limits, never uses caller-selected globs or identity settings, signs with SHA-256 and RFC 3161 timestamping, verifies Authenticode status, exact publisher subject, the profile-specific EKU, and pinned signing/timestamp roots, and records original-to-signed evidence. The profile EKU is `1.3.6.1.4.1.311.97.463203905.194164305.189419576.777365369` (in addition to ordinary code-signing EKU).

Certificate trust was independently inspected from the signed `cli-windows-x64-signed` artifact (run `48682171419`, artifact `16475115965`) without executing either binary. On a Windows runner, `Get-AuthenticodeSignature` reported `Valid` for both executables and returned the exact signer subject `CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, L=渋谷区, S=Tokyo-to, C=JP`; Windows chain builds for both signer and RFC 3161 timestamp were valid. Both chains terminate at `Microsoft Identity Verification Root Certificate Authority 2020`, SHA-256 `5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270`. The timestamp CMS signature and both chains were also verified independently from the artifact on macOS, and the root hash matched [Microsoft's published root certificate](https://www.microsoft.com/pkiops/certs/Microsoft%20Identity%20Verification%20Root%20Certificate%20Authority%202020.crt). The policy pins this root for both signer and timestamp chains. The signer leaf is short-lived and is deliberately not pinned.

At the pinned `actions/checkout` commit, `src/input-helper.ts` reads `token` as a required input, so `token: ''` fails before a public checkout. Both central checkouts pass `${{ github.token }}` with credential persistence disabled. The [non-signing Windows runner probe](https://github.com/miyako/4d-windows-signing/actions/runs/48735832662) passed: using a central-repository token, it checked out public Shadow `main`, the **earlier** service SHA `889e43400be062e79587c46573eb161d1022b914`, and central `main`; it also downloaded the existing docling artifact and validated both signer/timestamp chains without executing the binaries. This did not test a token from a Shadow caller or the proposed new service SHA. The pinned checkout action emitted a Node.js 20 deprecation notice while running successfully under Node.js 24.

The next step is to merge the reviewed Docling allowlist change and then run its nonpublishing canary. The direct Docling identity and existing exact Shadow/PDF-printer FICs remain unchanged. No release is published by that canary.

Official references: [Microsoft Entra flexible FIC (preview)](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials), [FIC setup](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-set-up-flexible-federated-identity-credential), [federation limits](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations), [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc), [reusable workflow configuration and caller context](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations), [using environments in reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), [managing repository environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments), [the pinned checkout input implementation](https://github.com/actions/checkout/blob/11bd71901bbe5b1630ceea73d27597364c9af683/src/input-helper.ts#L138-L140), and the [Azure Artifact Signing action](https://github.com/Azure/artifact-signing-action).
