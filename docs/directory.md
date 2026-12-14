# Signed-release qualification for the project directory

The directory is [miyako.github.io](https://miyako.github.io), an Astro site
whose project list lives in `src/data/projects.ts` in
`miyako/miyako.github.io`. The `directory-qualify` workflow checks one
repository at a time and only opens a directory pull request when the latest
release passes the requested signature checks and the project is not already
listed.

## Workflow inputs

| Input | Default | Meaning |
|---|---|---|
| `repository` | required | Project name (`shadow` means `miyako/shadow`) or `owner/repository` |
| `check_windows` | checked | Verify Windows Authenticode signatures |
| `check_macos` | unchecked | Verify macOS Developer ID signatures |

There are no `all`, `discover`, or `apply` inputs. Applying the result is the
normal mode: a qualified, unlisted repository gets a pull request automatically.

## What is checked

`scripts/directory_qualify.py check` builds the candidate from live metadata:

- The repository must be public, not archived and not disabled. If its URL or
  `github('name')` helper is already present in `src/data/projects.ts`, the run
  exits before downloading release assets and the pull-request job is skipped.
- The latest non-draft, non-prerelease release must contain the installable
  package ZIP. Components must name it `{repoName}.zip`, where `repoName` is
  the repository name (`shadow` → `shadow.zip`, `llama-cpp` →
  `llama-cpp.zip`). Plugins name it after the plugin (for example `BASE64-2.0.6.zip`),
  so the release's single `.zip` asset is used; if several `.zip` assets
  exist, the `.4DX` basename authorized by the signing policy identifies the
  installable one, and an ambiguous release is rejected.
- GitHub topics supply the directory metadata. `4d-component` produces a
  Component entry and `4d-plugin` produces a Plugin entry. A repository with
  neither topic whose name starts with `4d-plugin-` is a Plugin (most plugin
  repositories carry no topics); other repositories default to Component.
  Plugin entries are named after the repository, like the existing ones; the
  generated description and tags are for review.
- When `check_windows` is enabled, `policy/signing-policy.json` decides which
  files must be signed. Each authorized file is matched inside the installable
  package ZIP
  as a PE member: paths containing `/` match by archive suffix (for example
  `Windows/llama-server.exe`), while bare names match by basename (for example
  `shadow-cli.exe`). Ambiguous or missing matches fail the check.
- Every matched Windows member is verified with `osslsigncode` against the
  Microsoft Identity Verification Root CA 2020 pinned by policy. The Authenticode
  digest must match the bytes, the timestamp signature must be valid, and the
  signer subject must equal `azure.expected_subject`. osslsigncode 2.8 (the
  ubuntu-24.04 package) prints the subject as an OpenSSL one-line DN of raw
  string bytes; each component must then equal the expected value encoded as
  UTF-8 or UTF-16BE (4D's certificate uses BMPString), byte for byte.
  Revocation: osslsigncode 2.9 and later run offline with `-ignore-crl`; 2.8
  has no equivalent (`-ignore-cdp` makes verification fail for want of a CRL),
  so there the CRLs named in the certificates are downloaded and checked. An
  adjacent
  `<member>.signing-evidence.json` is cross-checked only after the independent
  signature check succeeds.
- When `check_macos` is enabled, Mach-O members under `bin/macOS/` in the same
  ZIP are verified with `codesign --verify --strict`, the Developer ID chain,
  configured Team ID/authority, hardened runtime flag and secure timestamp. The
  expected identity is `macos_identity` in `policy/directory.json`.
  Stapler/spctl results are recorded but do not fail the check for standalone
  Mach-O files.

The resolved package ZIP is treated as the installable package, so there is no
separate package byte-equality step.

Download and expansion guards default to 256 MiB per release asset, 512 MiB
total ZIP expansion, 128 MiB per member and 2048 members. Large native-library
plugins can raise `expanded_bytes` and `member_bytes` consciously in the
optional `limits` object of `policy/directory.json`; unknown keys and
non-positive values are rejected.

## Commands

Check one repository and write a report:

```bash
python3 scripts/directory_qualify.py check \
  --repository shadow \
  --output /path/to/report.json
```

Check only macOS signatures:

```bash
python3 scripts/directory_qualify.py check \
  --repository shadow \
  --no-windows --macos \
  --output /path/to/report.json
```

Insert qualified projects into a checkout of the site:

```bash
python3 scripts/directory_qualify.py update \
  --report /path/to/report.json \
  --directory /path/to/miyako.github.io
```

`update --check` exits `2` when the project list would change and writes
nothing. The updater only inserts missing project objects into the `projects`
array before the closing bracket (after the last entry of the same category
when there is one), detects existing entries by repository URL or the
`github('name')` helper, leaves existing entries untouched, and is idempotent.
It does not commit, push, open a pull request or merge anything.

The verifier needs `gh` (authenticated, or `GH_TOKEN` in CI), `openssl`,
`osslsigncode` for Windows checks, and the system `codesign`/`spctl`/`stapler`
tools for macOS checks. The workflow runs on `macos-latest`.

## Automation

`.github/workflows/directory-qualify.yml` is manual-only. It checks out the
repository, installs `osslsigncode`, runs the requested checks, and uploads the
JSON report. If the repository is already listed, the verify job succeeds and
the pull-request job is skipped.

When the check qualifies an unlisted repository, the `open-directory-pr` job
clones `miyako/miyako.github.io`, inserts the generated project entry, runs
`npm ci` and `npm run build` to validate the Astro site, pushes a
`qualify-signed-projects-<run-id>` branch and opens a pull request. It needs a
`DIRECTORY_TOKEN` secret with **contents** and **pull requests: write** on the
site repository. Without the secret the verification still runs; the apply step
fails with an explicit message. The site's branch protection and review process
remain the merge gate.

A repository must already be authorized by `policy/signing-policy.json` when
the Windows check is enabled; directory qualification never grants signing
authorization. `miyako/shadow` and `miyako/llama-cpp` are enrolled. `miyako/php`
has the `4d-component` topic and a `php.zip` release asset, but it is not in
the signing policy, so its Windows check currently fails until it is enrolled.

## Scope and revocation

- Only the latest non-draft, non-prerelease release is checked.
- The updater never rewrites or removes an existing site entry. Remove a
  repository from the directory through review if the product should no longer
  be listed.
- Removing a repository from `policy/signing-policy.json` revokes central
  signing for future runs and makes the Windows directory check fail.
- The gate proves which repository/release supplied the bytes and that the
  requested binaries are signed. It does not prove that the build is benign.
