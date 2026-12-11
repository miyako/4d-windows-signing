# Shared Windows signing

This repository is the central Windows signing service for explicitly approved 4D plugin/component repositories. The only enrolled repository is the Shadow canary (`miyako/shadow`), restricted to its manual `main` workflow and `shadow-cli.exe`. The policy enables the pilot boundary, but signing remains fail-closed: tenant/client/subscription IDs, the verified signer subject, and signer/timestamp root hashes are unset; no Entra FIC or central environment has been configured.

The reusable workflow revision is `d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e`; the independent Shadow policy revision is `1b470e36e09a74e01e9af45a563971d0e8b24486`. This split avoids self-reference: the caller and Entra FIC pin the workflow SHA, while `SIGNING_POLICY_SHA` pins the separate policy commit.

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
    uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e
    with:
      unsigned-artifact-id: ${{ needs.build.outputs.artifact-id }}
      unsigned-artifact-digest: ${{ needs.build.outputs.artifact-digest }}
```

`miyako/shadow` already builds `cli/target/release/shadow-cli.exe` in its Windows job. The canary uses a separate manual workflow so it does not run the existing release/publish path. Because `upload-artifact` stores a single file by its basename, the policy entry is exactly `shadow-cli.exe`. The caller workflow ref is `miyako/shadow/.github/workflows/windows-signing.yml@refs/heads/main`; the repo ID is `1463546635` and owner ID is `1725068`. The central policy entry is committed at `1b470e36e09a74e01e9af45a563971d0e8b24486`; the caller workflow is not yet present in the Shadow repository.

To publish the central commits so GitHub can resolve the reusable workflow by SHA:

```bash
git push -u origin miyako-shared-signing-service
gh api repos/miyako/4d-windows-signing/commits/d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e --jq .sha
```

The reported `gh api` SHA must exactly equal the workflow SHA above. No push has been performed by this setup.

The sign job returns a separate artifact named `windows-signed-<run-id>-<attempt>` containing:

- `original/`: preserved unsigned files;
- `signed/`: files verified after signing; and
- `evidence.json`: run/artifact provenance fields plus each original and signed SHA-256, signer details, and timestamp details.

It does not publish or release anything. Keep the first run a manual, nonpublishing canary and inspect/download the signed artifact and evidence before considering any release integration.

## Central setup gates

1. The Shadow canary is the only approved enrollment. Its entry binds immutable IDs, exact caller workflow/ref/event, expected immutable OIDC `sub`, and the exact PE path. Do not infer authorization for other repositories from names or discovery.
2. The selected central trust route requires Microsoft Entra **flexible federated identity credentials (preview)**. Entra must bind `sub`, `repository_id`, `repository_owner_id`, and `job_workflow_ref` together; a legacy exact-subject credential cannot constrain the reusable workflow.
3. Create a **separate central signing principal**; do not alter the existing `docling-4d` identity/FIC or its account-scope role. Configure one FIC limited to the pilot's exact `sub`, immutable repository/owner IDs, and exact reusable-workflow ref. Entra's documented GitHub flexible-FIC claims are `sub`, `job_workflow_ref`, `repository_id`, and `repository_owner_id` (with exact issuer/audience fields). For this service, `job_workflow_ref` must be equality against `miyako/4d-windows-signing/.github/workflows/sign-windows.yml@d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e`, never a wildcard. Entra does **not** evaluate caller `workflow_ref`, `ref`, `event_name`, run ID, or artifact data; the central workflow checks these before Azure login. Assign **Artifact Signing Certificate Profile Signer** only at the `fourD-public` certificate-profile scope.
4. In this repository, create the `windows-signing` environment, add required reviewers, and set its `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_SUBSCRIPTION_ID`, `SIGNING_WORKFLOW_SHA`, and `SIGNING_POLICY_SHA` environment secrets. Set `SIGNING_WORKFLOW_SHA` to `d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e` and `SIGNING_POLICY_SHA` to `1b470e36e09a74e01e9af45a563971d0e8b24486` only after the corresponding commits are published. Before activation, replace the policy's null Azure IDs, set the verified signer subject, and populate independently verified signer/timestamp root SHA-256 hashes in a new policy commit, then update `SIGNING_POLICY_SHA` to that commit. Use workload identity only; do not create a client secret or upload a signing certificate/private key. No secret values were accessed or changed by this setup.
5. Protect policy and service workflow changes with review. Callers must pin the reusable workflow to its full commit SHA. The service loads its scripts only from that exact workflow SHA and policy only from the independently pinned policy SHA. Keep all GitHub Actions pinned by full commit SHA.
6. Dispatch the canary only after those approvals and configuration steps. The canary may return a signed artifact but must not publish a release or replace existing release assets.

GitHub's legacy `sub` is name/ref-based; newer or opted-in repositories may use immutable IDs in the `sub`. GitHub reports that shadow uses its immutable default subject format with prefix `repo:miyako@1725068/shadow@1463546635`. Because the reusable signing job uses the `windows-signing` environment, the expected `sub` is `repo:miyako@1725068/shadow@1463546635:environment:windows-signing`. Confirm this exact value before creating the FIC; do not change GitHub's subject template as part of this setup. Entra flexible FIC expressions still require `sub` and one or both immutable repository ID claims. Do not copy a legacy `sub` into an immutable-subject setup or assume repository discovery proves authorization.

For the shadow pilot, the flexible FIC expression is:

```text
claims['sub'] eq 'repo:miyako@1725068/shadow@1463546635:environment:windows-signing' and claims['repository_id'] eq '1463546635' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e'
```

Use it as `claimsMatchingExpression` with `languageVersion: 1`, issuer `https://token.actions.githubusercontent.com`, and audience `api://AzureADTokenExchange`; omit the ordinary `subject` property. Create the separate Entra app registration, then submit this body to `POST https://graph.microsoft.com/beta/applications/<application-object-id>/federatedIdentityCredentials` (or configure it through the Entra portal's **Other issuer** flexible-credential flow):

```json
{
  "name": "fourD-windows-signing-shadow",
  "issuer": "https://token.actions.githubusercontent.com",
  "audiences": ["api://AzureADTokenExchange"],
  "claimsMatchingExpression": {
    "value": "claims['sub'] eq 'repo:miyako@1725068/shadow@1463546635:environment:windows-signing' and claims['repository_id'] eq '1463546635' and claims['repository_owner_id'] eq '1725068' and claims['job_workflow_ref'] eq 'miyako/4d-windows-signing/.github/workflows/sign-windows.yml@d8bdbedaff7101c9d5f3aff17ee8e7c5c4d7ec4e'",
    "languageVersion": 1
  }
}
```

Entra's exact `job_workflow_ref` and immutable-ID boundary denies direct/non-central workflows and other repositories for this pilot. It intentionally cannot filter the caller's exact workflow/ref/event: the reusable workflow itself checks `workflow_ref` = `miyako/shadow/.github/workflows/windows-signing.yml@refs/heads/main`, `ref` = `refs/heads/main`, and `event_name` = `workflow_dispatch` before Azure login, then verifies run/attempt, artifact ID/digest/name, and exact PE paths. These are separate enforcement layers.

For fleet scale, Entra currently limits each app to 20 federated credentials, and its GitHub FIC expression language does not support an OR-list of repository IDs. The narrow shadow pilot expression above uses `repository_id`. A future one-FIC fleet policy can instead match the immutable owner ID plus a subject pattern for that owner and exact `job_workflow_ref`; the central code then remains the per-repository allowlist for immutable repo IDs. That intentionally delegates authorization to the protected central policy and must be explicitly approved before broadening. Do not substitute `repository_owner_id` for the pilot's `repository_id` without that decision.

Only after the preview decision and separate-principal approval, assign **Artifact Signing Certificate Profile Signer** at the exact profile scope, not the account or subscription:

```bash
az role assignment create \
  --assignee-object-id <central-service-principal-object-id> \
  --assignee-principal-type ServicePrincipal \
  --role "Artifact Signing Certificate Profile Signer" \
  --scope "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.CodeSigning/codeSigningAccounts/fourD-japan/certificateProfiles/fourD-public"
```

## Trust and operational boundary

The sign job never checks out or executes caller source, artifact scripts, manifests, or build tools. It downloads the current-run artifact by ID, checks the uploaded digest and run attempt, rejects unsafe archives and unapproved entries, and admits only the exact policy-listed PE files. The caller's build still determines the unsigned bytes: this service verifies which repository/workflow/run supplied them and preserves hashes, but **does not claim that a build-produced manifest is a provenance attestation or that the binary is benign**. Protect the caller's default branch and workflow file accordingly.

The service pins its GitHub Actions by commit SHA, disables dependency caching, uses bounded archive/file limits, never uses caller-selected globs or identity settings, signs with SHA-256 and RFC 3161 timestamping, verifies Authenticode status, exact publisher subject, and pinned signing/timestamp roots, and records original-to-signed evidence. Signer roots and timestamp roots must be independently verified against current Microsoft documentation before activating signing.

The Shadow policy entry is enabled, but missing Azure IDs and certificate-verification values make the pre-login check fail closed. No cloud/Entra settings, repository secrets, Shadow workflow, workflow dispatches, or releases have been changed.

Official references: [Microsoft Entra flexible FIC (preview)](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials), [FIC setup](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-set-up-flexible-federated-identity-credential), [federation limits](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations), [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc), and the [Azure Artifact Signing action](https://github.com/Azure/artifact-signing-action).
