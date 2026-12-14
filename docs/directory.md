# Signed-release qualification for the project directory

The directory is [miyako.github.io](https://miyako.github.io), an Astro site
whose project list lives in `src/data/projects.ts` in
`miyako/miyako.github.io`. A project is added only when its **latest GitHub
release** contains binaries that are signed for both Windows and macOS.
Discovery, release notes and a repository name never qualify a product.

The configured candidate is `miyako/shadow`; its `0.4.0` release passed and the
site gains a Component entry. `docling-4d` is already listed on the site and is
not configured here, so the daily run does not download its large package.
Configuring another product is a reviewed data change, not an inference.

## What is verified

`scripts/directory_qualify.py` verifies the release artifacts themselves, not an
evidence file. Evidence is only cross-checked after the independent checks pass.

| Platform | Checks |
|---|---|
| Windows | The exact PE member is extracted from the exact release asset; `osslsigncode verify` succeeds offline with the Microsoft Identity Verification Root CA 2020 pinned by policy; the Authenticode digest matches the bytes; the timestamp signature is valid (the short-lived signer leaf is accepted at its signing time); the signer subject equals `azure.expected_subject` in `policy/signing-policy.json` |
| Windows evidence | If configured, `evidence_member` must bind the same repository/owner IDs, an allowlisted caller workflow, the central signer workflow, `refs/heads/main`, `workflow_dispatch`, the policy SHA, the signed SHA-256, the profile EKU and both pinned roots |
| macOS | The exact Mach-O member is extracted; `codesign --verify --strict` succeeds; the chain is `Developer ID Application -> Developer ID Certification Authority -> Apple Root CA`; the Team ID and full authority string equal the reviewed values; the hardened runtime flag and a secure timestamp are present |
| Installable package | When a `package` is configured, it must contain a Windows binary and a macOS binary whose SHA-256 values are byte-identical to the verified platform artifacts |
| Site entry | The candidate names a reviewable `name`, `description`, category `Plugin` or `Component`, tags, and optionally a language, note or featured flag; the repository is public and not archived |

The Windows root is taken from `policy/signing-policy.json`
(`azure.signer_root_sha256`) and downloaded from the official Microsoft PKI URL.
A hash mismatch stops the run. The signer leaf is intentionally not pinned: it
is short-lived, which is why timestamp verification is mandatory.

**Notarization:** Apple notarization of a standalone Mach-O cannot be proven
offline. A standalone executable is not stapled; Gatekeeper retrieves its ticket
online at launch, and `spctl` reports "does not seem to be an app" for it. The
report records the `stapler`/`spctl` results without treating them as a failure.
A valid Developer ID signature with hardened runtime and a secure timestamp is
the macOS gate. For an `.app` bundle or disk image this can be tightened later.

## Configuration

`policy/directory-candidates.json` is an explicit, reviewed allowlist:

- `directory` names the site repository (`miyako/miyako.github.io`), branch
  (`master`) and TypeScript project list (`src/data/projects.ts`).
- `windows.root_ca_url` is the official Microsoft root certificate URL; its
  SHA-256 is pinned in central policy.
- Each candidate supplies the reviewed site metadata (`project`) and the exact
  release assets, archive members and macOS identity. Wildcards are refused.
- The `package` asset is optional. The directory site does not require a
  particular release asset name; the package check only runs when configured.
- The candidate repository must already be authorized by
  `policy/signing-policy.json`; directory qualification never grants signing
  authorization.
- macOS identity pins both the complete authority string and the Team ID.

To add a product, add one candidate object with the reviewed metadata, asset and
member paths and macOS identity, then run the verifier. Do not infer asset paths
from an inventory; inspect the actual release.

## Commands

Verify every configured candidate and write a report:

```bash
python3 scripts/directory_qualify.py verify --output /path/to/report.json
```

Verify one candidate and keep the downloaded artifacts for inspection:

```bash
python3 scripts/directory_qualify.py verify \
  --repository miyako/shadow \
  --workdir /path/to/workdir \
  --output /path/to/report.json
```

Append qualified projects to a checkout of the site:

```bash
python3 scripts/directory_qualify.py update \
  --report /path/to/report.json \
  --directory /path/to/miyako.github.io
```

`update --check` exits `2` when the project list would change and writes
nothing. The updater only inserts missing project objects into the `projects`
array before the closing bracket (after the last entry of the same category
when there is one), detects existing entries by repository URL or the
`github('name')` helper, leaves every existing entry untouched, and is
idempotent. It does not commit, push, open a pull request or merge anything.

The verifier needs `gh` (authenticated, or `GH_TOKEN` in CI), `openssl`,
`osslsigncode` and, on macOS, the system `codesign`/`spctl`/`stapler` tools.
Run it on macOS: the Windows checks work there, and the macOS checks do not work
on Linux or Windows.

## Automation

`.github/workflows/directory-qualify.yml` runs on demand and daily at 05:17 UTC
on a macOS runner. It installs `osslsigncode`, verifies every candidate and
uploads the JSON report. A scheduled failure means a configured candidate's
latest release no longer passes the gate, which must be reviewed; the workflow
never removes an existing site entry by itself.

Manual `apply=true` additionally clones `miyako/miyako.github.io`, inserts
missing qualified projects, runs `npm ci` and `npm run build` to validate the
Astro site, pushes a `qualify-signed-projects-<run-id>` branch and opens a pull
request. That step needs a `DIRECTORY_TOKEN` secret with **contents** and
**pull requests: write** on the site repository. Without the secret the
verification still runs; the apply step fails with an explicit message. The
site's branch protection and review process remain the merge gate.

Because `open-directory-pr` needs the verification job, any unqualified
candidate blocks the apply job for that run. Inspect the report instead of
publishing a partial update.

## Scope and revocation

- Only the latest non-draft, non-prerelease release is checked.
- The updater never rewrites or removes an existing site entry. Remove a
  candidate from the configuration and revert its entry through review if the
  product should no longer be listed.
- Removing a repository from `policy/signing-policy.json` revokes central
  signing for future runs; it also makes the candidate configuration invalid at
  the next verification.
- The gate proves which repository/release supplied the bytes and that the
  binaries are signed. It does not prove that the build is benign.
