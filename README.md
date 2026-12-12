# Shared Windows signing

**Fleet enrollment:** See [the enrollment runbook](docs/enrollment.md). The approved pilot pin is `64b109de5473650452815bffe045dc2006abfaf4`; the older `845f6be...` examples below document the original Shadow proposal and must not be used for new callers or a new FIC. Do not change the existing Shadow FIC until the shared preview FIC and exact workflow claim are verified.

**Docling proposal:** This branch adds Docling's requested caller and file allowlist, but its immutable-format OIDC subject is not yet independently observed. Do not merge that policy until the subject probe confirms it and a pre-enrollment canary demonstrates denial.

This repository is the central Windows signing service for explicitly approved 4D plugin/component repositories. The only enrolled repository is `miyako/shadow`, restricted to two exact manual workflows on `main` and `shadow-cli.exe`. The policy contains verified nonsecret Azure IDs, profile EKU, exact Windows signer subject, and signing/timestamp root hash.

The proposed caller and Entra FIC pin the environment-free reusable workflow to the full commit SHA `845f6be0e752fafe56e6e869b361bfc028e52ace`. The workflow loads policy only from fixed central `refs/heads/main`, verifies the checkout result, and records the resolved policy commit SHA in each evidence file. Caller-controlled secrets cannot select or roll back policy. Policy updates/revocations apply to subsequent runs; cancel in-flight runs separately for immediate revocation.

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
    uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@845f6be0e752fafe56e6e869b361bfc028e52ace
    with:
      unsigned-artifact-id: ${{ needs.build.outputs.artifact-id }}
      unsigned-artifact-digest: ${{ needs.build.outputs.artifact-digest }}
```

`miyako/shadow` already builds `cli/target/release/shadow-cli.exe` in its Windows job. The canary example uses a separate manual workflow so it does not run the existing release/publish path. The other approved caller is exactly `miyako/shadow/.github/workflows/build.yml@refs/heads/main`, also restricted to `workflow_dispatch`. The existing Build & Release workflow publishes releases: authorizing it is not itself a nonpublishing canary, and its integration must explicitly gate any publication. Because `upload-artifact` stores a single file by its basename, the policy entry is exactly `shadow-cli.exe`. The repo ID is `1463546635` and owner ID is `1725068`.

To check that GitHub can resolve the proposed reusable workflow revision:

```bash
gh api repos/miyako/4d-windows-signing/commits/845f6be0e752fafe56e6e869b361bfc028e52ace --jq .sha
```

The reported `gh api` SHA must exactly equal the caller and FIC pin. Do not squash/rewrite the pinned commit.

The sign job returns a separate artifact named `windows-signed-<run-id>-<attempt>` containing:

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

**4d-pdf-printer proposal:** the policy entry for `miyako/4d-pdf-printer` allows exactly `.github/workflows/release.yml` on `main` by `workflow_dispatch`, with the single file `GenericPrintToPDF.msixbundle`. Its `oidc_subject` assumes the immutable default format (`repo:miyako@1725068/4d-pdf-printer@1436676651:ref:refs/heads/main`); confirm it with that repository's non-signing `oidc-subject-probe.yml` before merging this policy. The caller must pin the commit that introduced MSIX support, and the shared FIC's `job_workflow_ref` must name that same SHA. Merge with a merge commit, not a squash, so the pinned SHA stays on `main`.

## Central setup gates

1. Shadow is the only approved enrollment. Its entry binds immutable IDs, the two exact caller workflows, `main`, `workflow_dispatch`, expected immutable OIDC `sub`, and the exact PE path. Do not infer authorization for other repositories from names or discovery.
2. The selected central trust route requires Microsoft Entra **flexible federated identity credentials (preview)**. Entra must bind `sub`, `repository_id`, `repository_owner_id`, and `job_workflow_ref` together; a legacy exact-subject credential cannot constrain the reusable workflow.
3. Configure one FIC on the existing separate single-tenant app `4d-windows-signing-github`, limited to the pilot's exact `sub`, immutable repository/owner IDs, and exact reusable-workflow ref. The verified IDs are tenant `6ca416f0-3212-4a05-90a8-6e37f458bd72`, client `baeb21d6-c3d2-4f82-a2bc-7bb81e5ce6f4`, application object `428df7a4-f72c-4540-b673-8dc4f1a59148`, and service principal object `d5ec4e3f-78c2-42bf-9617-e7401279b0bd`. Do not modify the existing `docling-4d` identity/FIC or its account-scope role. Entra's documented GitHub flexible-FIC claims are `sub`, `job_workflow_ref`, `repository_id`, and `repository_owner_id` (with exact issuer/audience fields). The exact reusable-workflow ref appears in the FIC expression below; never wildcard it. Entra does **not** evaluate caller `workflow_ref`, `ref`, `event_name`, run ID, or artifact data; the central workflow checks these before Azure login.
4. Azure confirms **Artifact Signing Certificate Profile Signer** is already assigned to the new service principal at the `fourD-public` certificate-profile scope. No additional role assignment is needed. The central policy also pins subscription `137e397b-ee4b-4586-b8f5-9562c2fb55a1`; these IDs are nonsecret and are not GitHub environment secrets.
5. The signing job specifies no GitHub environment and needs no environment secrets or per-run environment approval. Azure IDs come from central policy and Azure uses OIDC without a client secret.
6. Central `main` has branch protection requiring pull requests, enforcing administrators, and blocking force pushes and deletion. It requires zero approvals: the solo operator reviews and merges policy changes, not a separate team. This relies on control of the operator's GitHub account and does not provide independent review. An automated PR test check can catch regressions without adding per-run approvals. Removing Shadow from the central policy revokes subsequent runs without changing its workflow pin; cancel in-flight jobs for immediate revocation.
7. Dispatch only after review and merge of this policy change, one-time configuration of the exact FIC pin, and setup of the caller workflow. The first canary must be manual and nonpublishing.

GitHub's legacy `sub` is name/ref-based; newer or opted-in repositories may use immutable IDs in the `sub`. GitHub reports that Shadow uses its immutable default subject format with prefix `repo:miyako@1725068/shadow@1463546635`. Without a job environment, the expected subject for manual dispatch on main is `repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main`. Confirm this exact value before configuring the FIC; do not change GitHub's subject template as part of this setup. Entra flexible FIC expressions still require `sub` and one or both immutable repository ID claims. Do not copy a legacy `sub` into an immutable-subject setup or assume repository discovery proves authorization.

For the Shadow pilot, the flexible FIC expression is:

```text
claims['sub'] eq 'repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main' and claims['repository_id'] eq '1463546635' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@845f6be0e752fafe56e6e869b361bfc028e52ace'
```

Use it as `claimsMatchingExpression` with `languageVersion: 1`, issuer `https://token.actions.githubusercontent.com`, and audience `api://AzureADTokenExchange`; omit the ordinary `subject` property. The separate app already exists; if approved, submit this body to `POST https://graph.microsoft.com/beta/applications/428df7a4-f72c-4540-b673-8dc4f1a59148/federatedIdentityCredentials` (or configure it through the Entra portal's **Other issuer** flexible-credential flow):

```json
{
  "name": "fourD-windows-signing-shadow",
  "issuer": "https://token.actions.githubusercontent.com",
  "audiences": ["api://AzureADTokenExchange"],
  "claimsMatchingExpression": {
    "value": "claims['sub'] eq 'repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main' and claims['repository_id'] eq '1463546635' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@845f6be0e752fafe56e6e869b361bfc028e52ace'",
    "languageVersion": 1
  }
}
```

Entra's exact `job_workflow_ref` and immutable-ID boundary denies direct/non-central workflows and other repositories for this pilot. It intentionally cannot filter the caller's exact workflow/ref/event: the reusable workflow checks `workflow_ref` against the two exact approved Shadow workflow refs, `ref` = `refs/heads/main`, and `event_name` = `workflow_dispatch` before Azure login, then verifies run/attempt, artifact ID/digest/name, and exact PE paths. These are separate enforcement layers. An FIC pinned to the prior service SHA will not authorize the new SHA; review the exact FIC update separately rather than broadening it with a wildcard.

For fleet scale, Entra currently limits each app to 20 federated credentials, but a flexible FIC can match multiple repositories: hundreds of repositories need not mean hundreds of FICs. The exact Shadow FIC remains intact. The [enrollment runbook](docs/enrollment.md) describes discovery, explicit approval, digest-bound plans, caller branches, and the proposed owner-scoped FIC. Discovery alone never enrolls a repository.

A possible shared FIC would match a suitably constrained `sub` wildcard, immutable `repository_owner_id`, and the exact pinned central `job_workflow_ref`. This broadens Entra trust beyond the Shadow-only FIC: Entra would not enforce the individual repository ID or caller workflow. Before any OIDC-enabled job starts, a separate job with no `id-token` permission and no actions fetches central policy and checks the exact repository and owner IDs, caller workflow/ref, and event. The signing job then independently rechecks policy, OIDC claims, and artifact identity before Azure login. Only after preflight can its pinned actions and trusted scripts access OIDC; no caller code runs in either job.

This design can support a shared credential only if the workflow, pinned dependencies, GitHub-hosted runners, and central policy are trusted and protected: Entra itself cannot enforce that preflight ran, and a compromised trusted action or runner can bypass it. Policy changes between jobs are revalidated in the signing job; cancel in-flight jobs for immediate revocation. The new two-job workflow has not yet been exercised on a runner. A shared credential is not recommended until it receives security review and live verification, and requires explicit approval and a coordinated immutable-pin update; this pilot does not configure one. Keep the operator's PR-and-merge flow without team-dependent or per-run environment approvals.

The Azure portal setup has already assigned **Artifact Signing Certificate Profile Signer** to service principal `d5ec4e3f-78c2-42bf-9617-e7401279b0bd` at the `fourD-japan/fourD-public` profile scope. Do not assign a broader account- or subscription-level role.

## Trust and operational boundary

The sign job never checks out or executes caller source, artifact scripts, manifests, or build tools. It downloads the current-run artifact by ID, checks the uploaded digest and run attempt, rejects unsafe archives and unapproved entries, and admits only the exact policy-listed PE files. The caller's build still determines the unsigned bytes: this service verifies which repository/workflow/run supplied them and preserves hashes, but **does not claim that a build-produced manifest is a provenance attestation or that the binary is benign**. Protect the caller's default branch and workflow file accordingly.

The service pins its GitHub Actions by commit SHA, disables dependency caching, uses bounded archive/file limits, never uses caller-selected globs or identity settings, signs with SHA-256 and RFC 3161 timestamping, verifies Authenticode status, exact publisher subject, the profile-specific EKU, and pinned signing/timestamp roots, and records original-to-signed evidence. The profile EKU is `1.3.6.1.4.1.311.97.463203905.194164305.189419576.777365369` (in addition to ordinary code-signing EKU).

Certificate trust was independently inspected from the signed `cli-windows-x64-signed` artifact (run `48682171419`, artifact `16475115965`) without executing either binary. On a Windows runner, `Get-AuthenticodeSignature` reported `Valid` for both executables and returned the exact signer subject `CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, L=渋谷区, S=Tokyo-to, C=JP`; Windows chain builds for both signer and RFC 3161 timestamp were valid. Both chains terminate at `Microsoft Identity Verification Root Certificate Authority 2020`, SHA-256 `5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270`. The timestamp CMS signature and both chains were also verified independently from the artifact on macOS, and the root hash matched [Microsoft's published root certificate](https://www.microsoft.com/pkiops/certs/Microsoft%20Identity%20Verification%20Root%20Certificate%20Authority%202020.crt). The policy pins this root for both signer and timestamp chains. The signer leaf is short-lived and is deliberately not pinned.

At the pinned `actions/checkout` commit, `src/input-helper.ts` reads `token` as a required input, so `token: ''` fails before a public checkout. Both central checkouts pass `${{ github.token }}` with credential persistence disabled. The [non-signing Windows runner probe](https://github.com/miyako/4d-windows-signing/actions/runs/48735832662) passed: using a central-repository token, it checked out public Shadow `main`, the **earlier** service SHA `889e43400be062e79587c46573eb161d1022b914`, and central `main`; it also downloaded the existing docling artifact and validated both signer/timestamp chains without executing the binaries. This did not test a token from a Shadow caller or the proposed new service SHA. The pinned checkout action emitted a Node.js 20 deprecation notice while running successfully under Node.js 24.

Central `main` already authorizes both exact callers and contains the verified certificate policy. Until this change is merged, however, it requires the old environment-based OIDC subject; after merge the old environment-based workflow will fail the subject check. Coordinate the reviewed policy merge, caller SHA update, and exact FIC change. Confirm the current FIC directly in Entra before activation; do not leave a broader alternative credential. This follow-up does not configure FICs, secrets, or Shadow workflows, and does not dispatch or publish a release.

Official references: [Microsoft Entra flexible FIC (preview)](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials), [FIC setup](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-set-up-flexible-federated-identity-credential), [federation limits](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations), [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc), [reusable workflow configuration and caller context](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations), [using environments in reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), [managing repository environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments), [the pinned checkout input implementation](https://github.com/actions/checkout/blob/11bd71901bbe5b1630ceea73d27597364c9af683/src/input-helper.ts#L138-L140), and the [Azure Artifact Signing action](https://github.com/Azure/artifact-signing-action).
