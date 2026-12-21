# Fleet rollout: Windows signing for `4d-plugin-*`

Hand-off and progress tracker. The per-repository status lives in
[`fleet-inventory.tsv`](fleet-inventory.tsv). Update that file, not this one, as
repositories move; refresh discovery columns with `scripts/fleet_inventory.py`.
Edit this file only when a wave, decision or known issue changes.

Last updated: 2026-12-21.

## Where things stand

| | |
|---|---|
| Already signed | `4d-plugin-curl-v3`, `4d-plugin-CLD2` (plus non-plugin `shadow`, `4d-pdf-printer`, `docling-4d`) |
| Signer pin | `sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4` for most callers; `4d-plugin-4D-for-OCI` and the eleven CLI components pinned `adab6fef75ee63367b1f10c8091e06aa7b89b4d9` for per-entry size limits (the FIC accepted it; see "Freeze the signer pin") |
| Tooling | `scripts/fleet_patch.py` (rewrites a release.yml), `scripts/fleet_inventory.py` (inventory), `scripts/enroll.py` (probe, plan, apply policy) |
| Pilots | Done. OTP v1.0.6, HTML2MD v1.0.7 and unicode-normalize v1.0.6 released signed and listed on miyako.github.io |
| Batch 1 | 20 enrolled (PR #17 merged); base64 canary signed ([run](https://github.com/miyako/4d-plugin-base64/actions/runs/49206890958)) |
| Batch 2 | 20 (discount … get-windows-version) enrolled (#18 merged) |
| Batch 3 | 17 (gmime … kana) enrolled (#19 merged); hidapi, HL7, kiosk-v2 held for hand-fix |
| Batch 4 | 20 (lha … phonenumber) enrolled (#20 merged) |
| Batch 5 | 20 (picture-to-ico … script) enrolled (#22 merged) |
| Batch 6 | 20 (set-application-icon … text-convert) enrolled (#23 merged) |
| Batch 7 | 20 (tidy-html5 … xmlsec) enrolled (#24 merged) |
| Batch 8 | 4 (xpdf, zint-v2, zip, zxing) enrolled (#26 merged) |
| Hand-fix | 6 (hidapi, HL7, kiosk-v2, log-event, maddy, system-beep) enrolled (#27 merged); contract tests edited by hand |
| Next step | T1 rollout complete: every T1 plugin is enrolled. No more canaries (D2): each plugin's first real release is its check. After a verified signed release, list the plugin on miyako.github.io (procedure step 6) |

### Confirmation of the two reference repositories (2026-12-14)

Both latest releases were downloaded and the Windows binary checked with
`osslsigncode verify`. Each release zip contains exactly one PE file (the
`.4DX`); there are no other `.exe`/`.dll` files to sign.

| Release | File | Authenticode digest | Signer | Timestamp |
|---|---|---|---|---|
| `4d-plugin-curl-v3` v4.9.14 (`cURL-4.9.14.zip`) | `cURL.bundle/Contents/Windows64/cURL.4DX` | SHA-256, current = calculated | `C=JP, S=Tokyo-to, O/CN=株式会社フォーディー・ジャパン` | RFC 3161, Microsoft Public RSA Timestamping CA 2020, 2026-12-13 22:57:59Z |
| `4d-plugin-CLD2` v1.0.6 (`CLD2-1.0.6.zip`) | `CLD2.bundle/Contents/Windows64/CLD2.4DX` | SHA-256, current = calculated | same | RFC 3161, same CA, 2026-12-13 21:12:35Z |

`osslsigncode` reports the overall result as "failed" only because the Linux
host has no copy of the Microsoft Identity Verification Root CA 2020. Windows
chain validation of the same signer was recorded earlier in the README. Both
`release.yml` files call the pinned central signer and the macOS job packages
the signed `.4DX` from the same run.

## Inventory (353 repositories)

Counts come from `fleet-inventory.tsv` as of 2026-12-14.

| Tier | Meaning | main | master | other | Total |
|---|---|---:|---:|---:|---:|
| T0-signed | already calls the signer | 2 | | | 2 |
| **T1-single-4dx** | standard release.yml; one `.4DX` handed from `build-windows` to `build-macos`. `fleet_patch.py` applies mechanically | 37 | 110 | 3 | **150** |
| T2-multi-or-dir | Windows upload is a directory or several files (DLLs, `.exe`, licenses, Resources) | 8 | 7 | | 15 |
| T3-no-release-workflow | no `release.yml`; Windows build would need adding | 4 | 4 | | 8 |
| P-private | private; not readable anonymously | 16 | 1 | | 17 |
| NA-no-windows-release | release builds macOS only: nothing to sign | 25 | 51 | | 76 |
| X-archived / X-fork | out of scope | | | | 85 |

The three "other" default branches are `PDF2TEXT-v2` (`pdftoxml`) and
`svg-converter`/`svg-converter-light` (`v2`).

T1 release styles: 78 `tag-input` (classic template: tag push or a dispatch
with a `tag` input), 52 `preflight` (newer: `release.py preflight` decides the
version from source), 20 `dispatch` (dispatch with no inputs).

## Tested solution for T1

`scripts/fleet_patch.py patch .github/workflows/release.yml` rewrites the file
in place and refuses anything outside the known shape. It makes these changes:

1. Removes the `push: tags` trigger. The central policy only accepts
   `workflow_dispatch` on `refs/heads/main`. A tag pushed by `bump-version.yml`
   with `GITHUB_TOKEN` never started a run anyway.
2. Adds a `windows-signing-canary` boolean input, only where
   `workflow_dispatch` already takes inputs (the `tag-input` style). When it is
   true, the run builds and signs Windows but skips `build-macos`, so nothing is
   notarized or published. Zero-input workflows (`preflight` and `dispatch`
   styles) stay zero-input: they refuse an already released version anyway and
   their contract tests forbid inputs. Their next real release is the check, and
   it fails closed. Override with `--canary` or `--no-canary`.
3. `build-windows` gets `contents: read`, a guard that fails unless the run was
   dispatched manually on main, and the pinned `upload-artifact`
   (`windows-unsigned-<run>-<attempt>`, one day retention), which exposes the id
   and digest.
4. Adds a `sign-windows` job: the pinned central reusable workflow.
5. Adds `verify-signed-windows`, a ~10 s ubuntu job. It binds `evidence.json`
   to this repository, run, attempt, commit and uploaded digest, and checks the
   signed hash, the original hash and the valid/timestamped flags.
6. `build-macos` now needs both jobs. It downloads only `signed/<name>.4DX` into
   `winbuild/` and rechecks its hash, so the existing merge, codesign and notarize
   steps are unchanged. Because it is fail-closed, macOS minutes are spent only
   after signing has succeeded.

The central policy entry for a T1 repository is: `caller_workflow_ref =
<repo>/.github/workflows/release.yml@refs/heads/main`, `files = [<policy_file>]`
(the `policy_file` column of the inventory).

Validation done on 2026-12-14:

* The patch applies to all 150 T1 `release.yml` files, and actionlint 1.7.7
  reports 0 findings on all 150 results.
* `tests/test_fleet_patch.py` covers the tag-input and dispatch-only shapes,
  `path: |` blocks, product names with spaces, and refusals.
* A no-OIDC dry run on this repository's runners executed the patched jobs for
  four representative plugins against their real sources. The real signer was
  swapped for a mock that copies the central intake checks: exact archive entry
  name, digest, PE magic. Results:

  | Sample | Style / branch | Result |
  |---|---|---|
  | [base64](https://github.com/miyako/4d-windows-signing/actions/runs/49187229132) | tag-input, MSBuild, master | pass (archive entry `BASE64.4DX`, run 68 s) |
  | [hash](https://github.com/miyako/4d-windows-signing/actions/runs/49187229052) | tag-input, `.4dbase` path, master | pass (`Hash.4DX`, 53 s) |
  | [HTML2MD](https://github.com/miyako/4d-windows-signing/actions/runs/49187229045) | preflight, CMake, `path: \|`, main | pass (`HTML2MD.4DX`, 73 s) |
  | [media-access-control](https://github.com/miyako/4d-windows-signing/actions/runs/49187426094) | script-driven MSBuild, unnamed steps, spaces in name, main | the [first run](https://github.com/miyako/4d-windows-signing/actions/runs/49187229065) caught a real bug: the product name was truncated at its first space, which affected 39 repositories. Passed after the fix (`Media Access Control.4DX`) |

  The dry-run workflows were removed afterwards. Their generator is only a
  harness, so it is not committed.
* **Not yet proven:** the real Azure signing of a file name that contains
  spaces (`Media Access Control.4DX`), and the classic `tag-input` style end to
  end. Wave 1 covers both.

## Decisions needed (owner)

* **D1 – default branches: DECIDED 2026-12-14.** For every T1/T2 repository,
  rename `master` to `main` (no `master` remains), and for the three outliers
  (`4d-plugin-PDF2TEXT-v2` `pdftoxml`, `4d-plugin-svg-converter` and
  `-light` `v2`) rename the default to `main` and delete their stale, divergent
  `master`. This covers 120 repositories (117 `master` + 3 outliers); macOS-only,
  T3, private and archived repositories are not touched. Run it with the owner's
  `gh` login (the cloud-session proxy refuses rename and settings writes):

  ```bash
  scripts/rename_default_branches.sh            # dry run
  scripts/rename_default_branches.sh --apply    # rename; re-runnable
  python3 scripts/fleet_inventory.py            # refresh; blocked rows become todo
  ```

  Before deleting each outlier `master`, the script writes a local
  `branch-backups/<repo>-master.bundle`. Keep these somewhere durable; they hold
  that branch's unique commits (roughly 16, 1 and 4). Raw file URLs under
  `/master/` stop working; web links redirect. No repository had a `main` branch
  before the rename (checked 2026-12-14). 52 of these repositories have CI
  workflows with `branches: [master]` filters, which stop triggering after the
  rename until the filter says `main`. All 52 were fixed on 2026-12-14 by direct
  commits to `main` (`scripts/fix_ci_branch_filters.sh`).
* ~~**D2 – canaries.**~~ **Decided:** canary the pilots and once after each
  tooling change (base64, batch 1). Otherwise each plugin's first real release
  is its check, and it fails closed: if signing fails, nothing is published.
* **D3 – committed third-party DLLs and T2 repositories.** Some T2 uploads
  include third-party DLLs (for example `4d-plugin-poppler`: 38 committed
  Windows64 DLLs, `pdfium`, `RTF2TEXT`). Should 4D's certificate sign
  third-party binaries, or only the 4D-built `.4DX`/`.exe`? The central intake
  admits only listed PE files, so non-PE content (licenses, `Resources/`) must
  go in a separate artifact in any case.
  **vosk: DECIDED 2026-12-14 – sign them.** Its four committed runtime DLLs
  were checked byte for byte against the official Vosk 0.3.45 Windows wheel
  on PyPI and are now signed with `vosk.4DX` (5-file policy entry; the
  caller pins their SHA-256 so a changed DLL fails before signing). The same
  rule (verify against upstream, then sign) is the proposed answer for the
  T2 repositories, still to be confirmed per repository.

## Freeze the signer pin

The owner-scoped FIC is bound to the exact `job_workflow_ref` SHA. Any change
to `sign-windows.yml` creates a new SHA. Callers would then need re-pinning and
an FIC update, or a second FIC kept while both pins are in use. Batch any
central workflow changes before Wave 1, or keep the current SHA throughout.
`fleet_patch.SIGNER_PIN` and `enroll.PIN` must equal the FIC SHA. Policy changes
do **not** change the SHA; they apply from `main` at run time.

## Per-repository procedure (T1)

Cost per repository: one ubuntu probe (~15 s). The optional canary adds one
Windows build, ~1–3 min of signing on Windows and ~10 s on ubuntu.

1. **Caller PR** in the plugin repository:
   * run `python3 scripts/fleet_patch.py patch <clone>/.github/workflows/release.yml`;
   * run `python3 scripts/fleet_contract_tests.py <clone>` when the repository
     has `.github/tests/`. It rewrites the assertion literals the patch changes
     on purpose (`needs: [version, build-windows]`, `windows-binaries`, the
     upload/download step names) and lists anything else that needs review. Run
     the repository's own tests before and after; the failure set must not grow
     (macOS/pwsh-only tests fail on Linux either way);
   * add the subject probe workflow,
     `.github/workflows/windows-signing-subject-probe.yml`, which is exactly
     `enroll.probe_workflow("<repo with canonical case>", "<id>")`. The name
     must match `GITHUB_REPOSITORY` byte for byte, so take it from the
     inventory, not the clone URL;
   * merge to `main`. Until the policy merges, a release fails closed at the
     signer's preflight, before any macOS minutes. Do not release in that gap.
2. **Observe the subject:** dispatch the probe on main, then run
   `enroll.py probe-evidence <repo> <id> <run>` and record the subject in the
   inventory. Repositories created before mid-2026 normally use the legacy
   `repo:miyako/<name>:ref:refs/heads/main`, newer ones the immutable
   `repo:miyako@1725068/<name>@<id>:ref:refs/heads/main`. CLD2 shows this
   cannot be predicted from age alone, so always observe it.
3. **Policy PR** (this repository): add each approval with the
   existing-integration shape (`caller_workflows: [".github/workflows/release.yml"]`,
   `nonpublishing_workflow: ".github/workflows/release.yml"`, `files:
   [<policy_file>]`), then run `enroll.py prepare-batch` → review → `apply` →
   PR → merge. One policy PR covers a whole batch.
4. **Canary (if D2 requires it):** dispatch `release.yml` on main with
   `windows-signing-canary=true` (`tag-input` style needs an existing tag).
   `preflight`-style repositories stop at `version` if the current version is
   already released: canary them right after a version bump, or let the next real
   release serve as the canary.
5. Set `status=done` and `evidence=<run URL>` in the inventory. Optionally
   delete the probe workflow in a later commit.
6. **List it** on [miyako.github.io](https://github.com/miyako/miyako.github.io):
   add the plugin's entry to `src/data/projects.ts` once its first signed
   release is verified (`osslsigncode verify` or `Get-AuthenticodeSignature`
   on the released `.4DX`). Every plugin listed there is assumed to be signed,
   so there is no per-plugin marker.

## Waves

| Wave | Scope | Runner cost | Gate to start |
|---|---|---|---|
| 0 | ~~D1 rename~~ done. Answer D2–D3. Freeze the pin. Merge this tooling (PR #15, which also enrolls the pilots). | none | — |
| 1 – pilot | `4d-plugin-OTP` (tag-input), `4d-plugin-HTML2MD` (preflight, CMake), `4d-plugin-unicode-normalize` (dispatch, spaced name `Unicode Normalize.4DX`), all on main | 3 probes (done) + 1 canary (OTP) + the next real release of HTML2MD and unicode-normalize | policy PR merged |
| 2–9 | remaining 147 T1 repositories (all on `main` now), batches 1–8 of `fleet_rollout.py --batch N --size 20`, by name | 1 probe each (~15 s ubuntu); canary on the first `tag-input` repository of each batch | pilot green |
| 10 | 15 T2 repositories, each individually (`files` list, split non-PE content) | 1 canary each | D3 |
| 11 | 8 T3 and 17 private repositories: decide whether they are still shipped | — | owner review |

Each batch with `scripts/fleet_rollout.py` (state in `WORKDIR/report.json`; resumable):

```bash
python3 scripts/fleet_rollout.py prepare --workdir ~/fleet/b1 --batch 1   # clone, test, patch, verdict; no push
```

```bash
python3 scripts/fleet_rollout.py push --workdir ~/fleet/b1 --apply        # ready repos only, to main
```

```bash
python3 scripts/fleet_rollout.py probe --workdir ~/fleet/b1               # dispatch probes, verify, write approvals.json
```

```bash
python3 scripts/enroll.py plan ~/fleet/b1/approvals.json > ~/fleet/b1/plan.json   # prints the digest to approve
```

Then run `enroll.py apply ~/fleet/b1/plan.json --approve-digest <digest>`, open the
policy PR, and once the owner merges it, run a canary and update the inventory.
Repositories with the `review` verdict are skipped and listed in `report.tsv`
with the reason.

Stay within free-plan concurrency: no more than about 20 concurrent jobs and 5
macOS jobs. Dispatch canaries sequentially or in small groups. Public
repositories pay no minutes for standard hosted runners, but the 17 private
repositories do.

## Known issues and risks

* **File name case.** The policy file name must equal the archive entry
  exactly. The dry runs show upload-artifact uses the spelling from the
  workflow's `path:`, so names follow `PRODUCT_NAME`. Recheck this if a
  repository renames its product.
* **tag-input style builds the tag, not main.** The evidence `commit` is the
  main SHA the workflow ran from, while the binary is built from the `tag`
  input checkout. This matches today's behaviour. Moving these repositories to
  build `github.sha` (as CLD2 and curl do) is a separate improvement.
* **Spaces in Azure file lists.** 39 policy files contain spaces. The central
  service accepts them (`safe_relative_path` forbids only `,`, `:` and similar),
  and so does `enroll.py` for existing callers. The pinned
  `Azure/artifact-signing-action` v2.0.0 joins the list with commas and passes
  it to Microsoft's signing module, whose quoting could not be inspected here.
  Proven: `Unicode Normalize.4DX` signed in unicode-normalize v1.0.5 and
  v1.0.6 (signtool quotes each path).
* **Spaces in release asset names.** GitHub stores `A B-1.0.zip` as
  `A.B-1.0.zip`. The fleet's `release.py` (50 repositories) rejects that as a
  "malformed upload response", after the tag and the first asset already exist.
  This is not signing-related, but the first release of any spaced-name plugin
  hits it. Fixed in unicode-normalize `79c5e48`, and `fleet_rollout.py prepare`
  applies the same fix to the 9 affected T1 repositories (common-string-algorithm,
  file-information, get-folder-size, help-menu, media-key,
  native-encoding-detection, raw-keydown, system-beep, virtual-key).
* **Repository contract tests pin workflow text.** Many plugins have
  `.github/tests/test_lifecycle.py` (or ownership tests) that assert on the
  literal `release.yml`. For example, they forbid `inputs.`, `branches:` and
  `refs/heads/master`, and they require `windows-binaries`. `fleet_patch.py`
  changes exactly these strings, so a caller PR must update the repository's
  test contract in the same commit (`scripts/fleet_contract_tests.py`) and run
  the repository's own tests before merging. In the pilots this was all that
  was needed: HTML2MD 1 and unicode-normalize 2 new failures before, 0 after. Seen in at least 16 of the 52 CI-filter repositories (for example
  crc32, discount, dpi-util). Count the rest during each wave.
* **Rebuilds overwrite signed binaries.** A `build.yml` that commits freshly
  built executables back into the component replaces the signed bytes whenever
  it runs after `windows-signing.yml`. Seen in the `pdfdistill-*` trio, where a
  queued build shipped unsigned binaries between the signing PR and the
  publish. Those three now skip the install while signing evidence exists.
  Check any other repository whose build job writes into `Resources/bin`.
* **Private repositories** were not scanned. Attach them to a session to
  classify them.

## Progress log

* 2026-12-14 – Confirmed signed releases for curl-v3 v4.9.14 and CLD2 v1.0.6.
  Inventoried 353 repositories. Wrote `fleet_patch.py`, `fleet_inventory.py`
  and tests. Dry-ran 4 samples on runners (see above). Waiting on D1–D3.
* 2026-12-14 – D1 decided: rename to `main` and delete the leftover `master`
  (120 repositories). The rename API and settings writes are blocked from the
  cloud session, so `scripts/rename_default_branches.sh` is ready for the owner
  to run. It was dry-run against `4d-plugin-base64` (rename) and
  `4d-plugin-svg-converter` (rename plus backup and delete of `master`).
* 2026-12-14 – The owner ran the rename and all 120 repositories are on `main`.
  The script's "FAILED" lines were a race: GitHub completes renames
  asynchronously. The script now waits up to 60 s. Because of that false
  failure, `4d-plugin-svg-converter` still has its `master`; re-run
  `scripts/rename_default_branches.sh --apply miyako/4d-plugin-svg-converter`
  to back it up and delete it. CI branch filters were switched to `main`, with
  direct commits, in 9 of 52 repositories (trash, capture-v2, cpp-markdown,
  crc32, data-matrix, devices, diff-match-patch, discount, dpi-util). Push CI
  runs were confirmed to start on `main`.
* 2026-12-14 – The owner re-ran both scripts. `4d-plugin-svg-converter` now has
  only `main` (and its audit branch): done. The CI fixer pushed nothing because
  it used `mapfile`, which macOS's bash 3.2 lacks. It is now bash 3.2
  compatible and prints a pushed count. 43 repositories still need
  `scripts/fix_ci_branch_filters.sh --apply --inventory`.
* 2026-12-14 – Owner ran the fixed CI script: pushed 43 of 43. Verified from a
  fresh fetch: all 52 repositories are on `main` and no workflow mentions
  `master`. D1 is complete: 120 repositories on `main`, with no `master` left
  in the three outliers.
* 2026-12-14 – After the CI-filter fix, `4d-plugin-zbar` and
  `4d-plugin-windows-services` went red. Their ownership tests asserted the
  literal `branches: [..., master]` (zbar also simulated pushes to
  `refs/heads/master`). Both tests now expect `main` (zbar `8f6497a`,
  windows-services `557cd14`) and CI is green again. A grep of `.github` in all 52
  repositories found no other test or release script depending on `master`.
* 2026-12-14 – Pilots. `fleet_patch.py` adds the canary input only to workflows
  that already take inputs; `fleet_contract_tests.py` updates repository test
  literals; `enroll.py` accepts spaces in existing-caller file names (service
  rules). Pushed to main: OTP `22d72a9`, HTML2MD `588fbae` (+ tests),
  unicode-normalize `c1d0337` (+ tests): patched `release.yml` plus subject
  probe. Probes green and verified with `enroll.py probe-evidence`: OTP
  [legacy](https://github.com/miyako/4d-plugin-OTP/actions/runs/49200380050),
  HTML2MD [immutable](https://github.com/miyako/4d-plugin-HTML2MD/actions/runs/49200382346),
  unicode-normalize [legacy](https://github.com/miyako/4d-plugin-unicode-normalize/actions/runs/49200384554).
  Policy entries applied with `enroll.py apply` (plan digest
  `1a4f8c7b…afed11`, resulting policy `fa07822e…`) and committed to the
  tooling PR. **Do not release these three until that PR is merged.**
  miyako.github.io now lists CLD2 and curl-v3 (`f6746c6`; badge dropped in
  `0f6216f` because listing implies signed); add each newly signed plugin
  there (procedure step 6).
* 2026-12-14 – Dry `fleet_rollout.py prepare` over all 147 remaining T1
  repositories (nothing pushed): 140 `ready`, meaning the patch applies,
  actionlint is clean, and repository tests show no new failures after
  `fleet_contract_tests.py`. 7 need a hand edit of their own contract tests,
  listed in the inventory `notes` as `hand-fix:` (butteraugli, hidapi, HL7,
  kiosk-v2, log-event, maddy, system-beep). The causes are tests that walk
  `jobs[*].steps` (the reusable `sign-windows` job has none), compare exact
  step lists, forbid `refs/heads/main` (the main-only guard needs it), or
  assert on the original workflow from git history, which must not be
  rewritten. No repository was refused by the patcher.
* 2026-12-14 – Policy PR #15 merged (`5b3489a`). Pilot results:
  * OTP canary ([run 49203151273](https://github.com/miyako/4d-plugin-OTP/actions/runs/49203151273)):
    built, signed (signtool `Succeeded`), evidence bound to the run, macOS and
    publication skipped.
  * HTML2MD [v1.0.7](https://github.com/miyako/4d-plugin-HTML2MD/releases/tag/v1.0.7):
    released. The released `.4DX` passes `osslsigncode verify` (digest match,
    4D Japan signer, Microsoft RFC3161 timestamp).
  * unicode-normalize: v1.0.5 signed correctly, but publication stopped after
    the zip because of the `release.py` asset-name bug above. The tag, release
    and zip are kept as the repository's recovery policy requires, and the
    owner decides whether to delete it. After the fix,
    [v1.0.6](https://github.com/miyako/4d-plugin-unicode-normalize/releases/tag/v1.0.6)
    released completely and is verified signed.
  * miyako.github.io: the Signed badge was dropped because listing implies
    signed. HTML2MD and unicode-normalize were added; OTP will be added after
    its next real release.
  * Artifacts cannot be downloaded from the cloud session (blob host blocked),
    so verify published release assets instead.
* 2026-12-14 – Batch 1 (20 repositories, activate … direct-print). All were
  prepared `ready` except butteraugli, whose contract tests were fixed by hand:
  the `needs` list, the main guard allowed exactly twice, the reusable job has
  no `steps`, and the signed hand-off steps are no longer compared with the
  original. All 20 were pushed to main. 13 repositories had to be attached to
  the session first, because pushes need per-repository session access. All
  20 probes passed with legacy subjects. Policy applied with `enroll.py`
  (plan digest `f1cff215…02142`, resulting policy `e5e46365…`) and added to
  PR #17. common-string-algorithm got the release.py asset-name fix.
* 2026-12-14 – D2 decided: one canary per tooling change, not per batch. The
  base64 canary
  ([run 49206890958](https://github.com/miyako/4d-plugin-base64/actions/runs/49206890958))
  confirmed that the automated path signs (`BASE64.4DX`, evidence check passed,
  nothing published). From batch 2 on, each plugin's first real release is its
  check, and it fails closed.
* 2026-12-14 – Batch 2 (20 repositories, discount … get-windows-version).
  All 20 prepared `ready`, were pushed after the canary passed, and were probed.
  factur-x-PoDoFo and factur-x-QPDF use immutable subjects; the rest are
  legacy. file-information and get-folder-size got the release.py asset-name
  fix. Policy plan digest `3763bfdc…ec3c3`, resulting policy `f2053fd5…`.
* 2026-12-14 – Batch 2 policy merged (#18). Batch 3 (gmime … kana): 17 of 20
  prepared `ready`, pushed and probed. hidapi, HL7 and kiosk-v2 were skipped
  (known hand-fix: their contract tests need manual changes). HTML2PDF and
  HTML2PDF-WebKit use immutable subjects; the rest are legacy. help-menu got
  the release.py asset-name fix. Both HTML2PDF repositories ship
  `HTML2PDF.4DX`; policy entries are per repository, so they do not clash.
  Policy plan digest `a20f1308…737e7`, resulting policy `876588a7…`.
* 2026-12-14 – Batch 3 policy merged (#19). Batch 4 (lha … phonenumber): from
  now on, batches list the next 20 `todo` repositories by name with the 6
  hand-fix repositories left out (log-event and maddy fall in this range).
  All 20 prepared `ready`, pushed and probed. libarchive uses an immutable
  subject. Six policy files have spaces; their publish steps are already safe
  (media-key and native-encoding-detection have the asset-name fix,
  media-access-control already handled spaces, message-file-drop and
  pdf-text-extraction publish with `action-gh-release`, msoffice-crypt with
  `gh release upload`). Policy plan digest `02a52c1b…954d2`, resulting policy
  `ab600d30…`.
* 2026-12-14 – Batch 4 policy merged (#20; the owner's directory workflow
  commit landed with it in #21, signing policy unchanged). Batch 5
  (picture-to-ico … script): all 20 prepared `ready`, pushed and probed, all
  legacy subjects. Three policy files have spaces: picture-to-ico and
  raw-keydown have the asset-name fix, rotate-image publishes with
  `action-gh-release`. Policy plan digest `bb6d0585…9f75d`, resulting
  policy `409df6c8…`.
- Batch 5 policy merged (#22). Batch 6
  (set-application-icon … text-convert): all 20 prepared `ready`, pushed and
  probed. sodium has an immutable subject (repository id 1402771874); the
  other 19 are legacy. Ten policy files have spaces: set-application-icon,
  shell-execute-v2 and split-pictures have the asset-name fix,
  structure-access already accepts GitHub's dotted name, and
  simple-postgres-client, simple-sqlite-client, svg-converter,
  svg-converter-light, system-notification and text-convert publish with
  `action-gh-release`. Policy plan digest `e3220d7e…b5ce`, resulting policy
  `00467377…`. Remaining `todo`: 24 regular plus 6 hand-fix.
- Batch 6 policy merged (#23). Batch 7 (tidy-html5 … xmlsec): all 20
  prepared `ready` (actionlint clean), pushed and probed, all legacy
  subjects. Five policy files have spaces: virtual-key and
  windows-services have the asset-name fix; time-and-number,
  xls-basic-excel and xml-minify publish with `action-gh-release`. vosk still ships its 4 committed
  Windows64 DLLs unsigned; only the `.4DX` is signed (D3). Policy plan
  digest `13da1ab6…012c`, resulting policy `7f055a47…`. Remaining `todo`:
  4 regular (xpdf, zint-v2, zip, zxing) plus 6 hand-fix.
- Batch 7 policy merged (#24). Batch 8 (xpdf, zint-v2, zip, zxing): all 4
  prepared `ready` (actionlint clean), pushed and probed, all legacy
  subjects. No policy file has a space; all four publish with
  `action-gh-release`. Policy plan digest `dcf07e57…4f5f`, resulting policy
  `be2c6d52…`. This is the last regular T1 batch; remaining `todo`: the 6
  hand-fix repos.
- Batch 8 policy merged (#26). Hand-fix (hidapi, HL7, kiosk-v2,
  log-event, maddy, system-beep): each repository's own contract tests were
  edited by hand where the automatic rewrite could not be used, then the
  before/after test runs were compared (pwsh installed so the native tests
  run). hidapi: the probe workflow is excluded from the workflow glob, and
  the original-history `needs` line is no longer rewritten. HL7: the
  `refs/heads/main` ban allows the two guard lines in release.yml only;
  original and current step names are asserted separately. kiosk-v2: the
  upload-step regex ends at the `sign-windows` job. log-event: steps read
  with `.get("steps", [])`, new `needs`, staging step and `artifact-ids`
  asserted. maddy: release.yml adds `shell: bash` to the staging step (the
  repository requires `shell:` on every step); its tests allow `shasum` in
  the closed PATH and add a digest-mismatch test for the staging step.
  system-beep: the two new Windows steps are dropped from the step-by-step
  baseline comparison and asserted directly; the upload test expects
  `System.Beep-` (release.py has the asset-name fix). No new test failures
  in any of the six; kiosk-v2 (12 failures, 1 error) and maddy (28
  failures) have the same macOS-only failures before and after. All six
  pushed and probed, all legacy subjects. Spaced policy files: Log Event
  publishes with `gh release upload`; System Beep has the asset-name fix.
  Policy plan digest `67ee8689…03d9`, resulting policy `766c8b69…`.
  Remaining `todo`: none.
- Hand-fix policy merged (#27; policy `766c8b69…` on main). Every T1
  plugin is now in the policy and can sign; the T1 rollout is complete. Each plugin's
  first real release is its check (D2), then it is listed on
  miyako.github.io (procedure step 6).
- OTP v1.0.6 ([run 49230484035](https://github.com/miyako/4d-plugin-OTP/actions/runs/49230484035))
  and base64 v2.0.6 ([run 49230487341](https://github.com/miyako/4d-plugin-base64/actions/runs/49230487341))
  released signed: version bumped with each repository's `bump-version`
  (source unchanged since v1.0.5 / v2.0.5 apart from the workflows), then
  `release.yml` dispatched on main with the new tag. Released `.4DX` files
  verified with `osslsigncode` and listed on miyako.github.io. Note:
  `directory-qualify` cannot list plugins yet; it looks for
  `<repository>.zip` (for example `4d-plugin-OTP.zip`) but plugin releases
  publish `<Name>-<version>.zip`, so plugins are listed by hand (step 6).
- vosk runtime DLLs: `libvosk.dll`, `libstdc++-6.dll`, `libgcc_s_seh-1.dll`
  and `libwinpthread-1.dll` had no signature and shipped next to the signed
  `vosk.4DX`. All four are byte-identical to
  `vosk-0.3.45-py3-none-win_amd64.whl` on PyPI (wheel sha256 `6994ddc6…10ac`,
  matching PyPI's digest). vosk `4d494b7`: build-windows checks the four
  DLLs against pinned SHA-256 values and uploads them with `vosk.4DX`;
  verify-signed-windows binds all five; build-macos stages them with a
  checksum check and replaces the committed unsigned DLLs in the bundle.
  Policy entry edited by hand (enroll.py adds entries only) and checked by
  re-planning the approval with five files against live state (entry equal,
  pin present on main). `enroll.py` now accepts `.dll` for existing callers;
  the pinned signer already accepted any listed PE file. Canary after the
  policy PR merges.
- splitter (T3, but it does release): its own CMake **Build** pipeline
  (`build.yml` → `native.yml` → `sign-macos.yml` → release) already merged
  an unsigned Windows x64 `Splitter.4DX` into the cross-platform bundle.
  splitter `4d9786a`: `windows-unsigned` extracts the tested binary from the
  verified `windows-x64` package and uploads it; `sign-windows` calls the
  pinned signer; `verify-signed-windows` binds the evidence to the run and
  requires `original_sha256` to equal the tested binary; `sign-macos.yml`
  merges only that signed copy and records `unsignedBinarySha256`,
  `binarySha256` and `authenticode` in `windowsInput`; `release.py` refuses
  provenance without them; release notes and READMEs updated. The
  repository's 27 Python tests pass (new negative cases for missing or false
  Authenticode provenance). Probe: immutable subject
  `repo:miyako@1725068/4d-plugin-splitter@1446790900:ref:refs/heads/main`.
  Policy entry (`build.yml@refs/heads/main`, `Splitter.4DX`) applied with
  plan digest `0f92200c…c99d`, resulting policy `447b9a0f…` (replanned on top of the quickdraw entry from #36). The other 7 T3
  repositories: `template` is not a plugin; `document-converter`, `mdb`
  and `ultralight` are macOS-only; `speech-synthesizer`, `pdf-metadata` and
  `source-highlight` have no build or release workflow.
- vosk: 5-file canary ([run 49233566939](https://github.com/miyako/4d-plugin-vosk/actions/runs/49233566939))
  signed `vosk.4DX` and the four DLLs; pre-signing hashes equal the pins.
  v2.0.2 released ([run 49234714295](https://github.com/miyako/4d-plugin-vosk/actions/runs/49234714295)):
  all five Windows files in the released zip verified with `osslsigncode`
  (digest match, 4D Japan signer, RFC 3161 timestamp) and listed on
  miyako.github.io. The zip also carries `vosk.exp`, a linker export file
  (not PE, unsigned), as earlier releases did.
- pdf-metadata (T3, no workflows): sources live in `pdfio/` (`PDFio.sln`,
  `PDFio.xcodeproj`, `Info.plist`, `test/`) next to a vendored
  `pdfio-master/`. The Windows link uses static `jsoncpp.lib`, `pdfio1.lib`
  and `zlib.lib` (archives of `.obj` members, no DLL imports), so the only
  PE file is `PDFio.4DX`. pdf-metadata `705232c` adds `release.yml` (the
  fleet tag-input workflow with `SRC_DIR: pdfio` and `BASE_DIR: pdfio/test`),
  `bump-version.yml` (the version is only in `pdfio/Info.plist`; the
  pbxproj has no `MARKETING_VERSION`, so the bump writes Info.plist alone)
  and the probe. Probe ([run 49240561599](https://github.com/miyako/4d-plugin-pdf-metadata/actions/runs/49240561599)):
  legacy subject `repo:miyako/4d-plugin-pdf-metadata:ref:refs/heads/main`.
  Policy entry (`release.yml@refs/heads/main`, `PDFio.4DX`) applied with
  plan digest `a8e7433d…f3a6`, resulting policy `b957d62f…c310`. The
  existing `1.0.0` release was built by hand; the first workflow release
  will be `v1.0.1`.
- splitter v0.2.1 released by Build [run 49239722896](https://github.com/miyako/4d-plugin-splitter/actions/runs/49239722896):
  `Splitter.bundle/Contents/Windows64/Splitter.4DX` in the released zip
  verified with `osslsigncode` (digest match, 4D Japan signer, RFC 3161
  timestamp); its SHA-256 `8fe8bbb1…64f7` equals `windowsInput.binarySha256`
  in the release's `signing-provenance.json`. Listed on miyako.github.io.
- pdf-metadata: the first `v1.0.1` release dispatch failed in the Windows
  build: the committed `pdfio/lib/windows64/pdfio1.lib` holds 17 `/GL`
  (link-time code generation) objects from a 2023 MSVC, which the runner's
  MSVC 14.44 refuses to link (C1047, LNK1257). `zlib.lib` and `jsoncpp.lib`
  are ordinary COFF objects. pdf-metadata `84060ad`: build-windows restores
  the `zlib_native` 1.2.11 NuGet packages (headers only; SHA-256 pinned)
  and rebuilds `pdfio1.lib` from `pdfio-master/` (PDFio 1.1.1, the source
  the committed library was built from, per its embedded paths) with the
  project's `Release|x64` static settings before linking the plugin.
  Canary on `v1.0.1` ([run 49242514563](https://github.com/miyako/4d-plugin-pdf-metadata/actions/runs/49242514563))
  built, signed and verified `PDFio.4DX`; no linker warnings. Bumped to
  1.0.2 (`6b57a32`) and released by Build & Release
  [run 49248679911](https://github.com/miyako/4d-plugin-pdf-metadata/actions/runs/49248679911)
  (`v1.0.2`, no release `v1.0.1`). `verify-signed-windows` passed
  (signature valid and timestamped, `PDFio.4DX` `c22c1ddd…b920` →
  `9223cef7…21f3`). `PDFio.bundle/Contents/Windows64/PDFio.4DX` in the
  released `PDFio-1.0.2.zip` has SHA-256 `9223cef7…21f3`, and its
  certificate table holds the 4D Japan signer and an RFC 3161 timestamp.
  Listed on miyako.github.io.
- speech-synthesizer: its default branch was `master`, and the Entra FIC
  (`sub` pattern `repo:*:ref:refs/heads/main`), the signer and `enroll.py`
  all require `refs/heads/main`, so the owner renamed it to `main`.
  speech-synthesizer `74acfc6` adds the tag-input `release.yml` (`SRC_DIR`
  and `BASE_DIR` under `"Speech Synthesizer/"`, `MACOS_DEPLOYMENT_TARGET`
  11.5 as in the Xcode target), `bump-version.yml` (version only in
  `Info.plist`) and the probe, and moves `ownership-regressions.yml` to
  `main`. The Windows link uses only static `jsoncpp.lib` (ordinary COFF
  objects, no `/GL`), so `Speech Synthesizer.4DX` is the only PE file.
  Probe ([run 49243890575](https://github.com/miyako/4d-plugin-speech-synthesizer/actions/runs/49243890575)):
  legacy subject `repo:miyako/4d-plugin-speech-synthesizer:ref:refs/heads/main`.
  Policy entry (`release.yml@refs/heads/main`, `Speech Synthesizer.4DX`)
  applied with plan digest `8de882dd…7fd5`, resulting policy `bcf6e8f6…72dc`.
- speech-synthesizer canary: the first ([run 49244610015](https://github.com/miyako/4d-plugin-speech-synthesizer/actions/runs/49244610015))
  failed with C1083: `sphelper.h` (SAPI helpers `SpEnumTokens`,
  `SpGetDescription`, `SpGetTokenFromId`) includes ATL's `atlbase.h`,
  which the Visual Studio 18 image lacks. speech-synthesizer `fa67572`
  installs the `VC.ATL` component and builds with the toolset whose MSVC
  folder received it (14.52, v145), as the fleet's ATL/MFC plugins do.
  Canary [run 49244903434](https://github.com/miyako/4d-plugin-speech-synthesizer/actions/runs/49244903434)
  signed and verified `Speech Synthesizer.4DX`. The `v1.0.1` release run
  ([49246914573](https://github.com/miyako/4d-plugin-speech-synthesizer/actions/runs/49246914573))
  signed Windows but stopped at the Developer ID import: the repository has
  no Apple signing/notarization secrets. Nothing was published.
  After the owner added them, the re-run published `v1.0.1`: the zip's
  `Speech Synthesizer.4DX` verified with `osslsigncode` (digest match,
  4D Japan signer, RFC 3161 timestamp); the zip carries no 32-bit
  `Contents/Windows`. Listed on miyako.github.io.
- Vosk-like T1 plugins. A listing of the latest release zip of all 150 T1
  plugins found committed, unsigned Windows executables next to the
  `.4DX` in 7 of them. T1's test (one `.4DX` uploaded by build-windows)
  could not see them: they are committed in the bundle and shipped by
  build-macos. Each committed copy is byte-identical to the one in the
  latest release. Each `release.yml` now pins their SHA-256, fails on any
  unpinned `.dll`/`.exe`/`.4dx` in `Contents/Windows64`, uploads them with
  the `.4DX`, binds every file in verify-signed-windows (sorted path list,
  per-file hashes, valid timestamped signature), stages them against the
  signed manifest and replaces the committed unsigned copies in the
  bundle. Names may contain spaces, so the lists are newline-separated.
  Simulated locally, including a dropped file, a file changed before
  verification and a file swapped after it (all refused).

  | Plugin | commit | files signed |
  |---|---|---|
  | extract | `bcdc87f` | `Universal Document Parser.4DX`, `pdfium.dll` |
  | gs | `f73d4f6` | `GS.4DX`, `gsdll64.dll` |
  | haru | `6e41b2c` | `Haru.4DX`, `libharu.2.3.0.dll`, `libpng.1.5.13.dll`, `libz.1.2.7.dll` |
  | imagemagick-v2 | `df82d5a` | `ImageMagick.4DX`, `gsdll64.dll`, `gswin64.exe`, `gswin64c.exe` |
  | midi | `353903a` | `midi.4DX`, `timidity.exe` |
  | svg-converter | `1d96337` | `SVG Converter.4DX` and 25 DLLs |
  | svg-converter-light | `ca6234c` | `SVG Converter Light.4DX` and 9 DLLs |

  The 7 policy entries' `files` were edited by hand (enroll.py adds entries
  only) and checked by re-planning the 7 approvals with the new lists
  (plan digest `f711a6fb…7aad`, a no-op against the edited policy,
  `5d5ade15…4f78`). Largest set: svg-converter, 26 files, 21 MB (limits 64
  files, 256 MiB). The provenance of these third-party files was not
  traced upstream (unlike vosk's PyPI check); the pins freeze the bytes
  already shipped. Not affected: proxy (`vcruntime140.dll` is
  Microsoft-signed), python (`wininst-*.exe` installer stubs in the
  bundled standard library, never run by the plugin), devices and etpan
  (`.html` only). play-sound `131817e` removes the committed 32-bit
  `Contents/Windows/Sound.4DX` and fails the release if a
  `Contents/Windows` folder reappears; the Win32 project configurations
  remain but are not built by release.yml.
- Releases of the 7 plugins with runtime files (all 7 policy entries from
  #44): extract v1.0.4, gs v2.4.9, haru v2.1.1, imagemagick-v2 v2.7.1, midi
  v2.1.1, svg-converter v2.1.2 and svg-converter-light v1.0.1. Every
  `.4DX`, `.dll` and `.exe` under `Contents/Windows64` in each released
  zip (50 files) verified with `osslsigncode` (digest match, 4D Japan
  signer, RFC 3161 timestamp). svg-converter's nonpublishing canary
  ([run 49250186324](https://github.com/miyako/4d-plugin-svg-converter/actions/runs/49250186324))
  preceded them. The first gs and svg-converter release runs
  (49251136442, 49251771594) signed Windows, but their macOS jobs never got
  a runner (7 macOS release jobs queued at once) and were cancelled after
  25-30 minutes with no steps; no release was created. Re-dispatched runs
  49257016518 and 49257022148 published. All 7 listed on miyako.github.io.
- factur-x-QPDF v1.0.4 (bumped and released by the owner, run
  49247757587): `facturx.4DX` verified signed; listed on miyako.github.io.
- Stale repository tests after the fleet patch. Some repositories test
  their own release.yml. factur-x-QPDF's CI (`Build and Test`) failed on
  the fleet patch `f6d3788`: its test still required build-macos to need
  only `[version, build-windows]` and `actions/download-artifact@v4`.
  Fixed in `8958c1c` (full needs list, pinned action; 32 tests pass).
  factur-x-PoDoFo (`7594db2`) and msoffice-crypt (`7838040`) had the same
  stale assertions in tests their CI does not run; PoDoFo also asserted
  that `refs/heads/main` never appears, which now requires exactly the two
  references the signing gate adds (dispatch guard, evidence check).
  Both suites passed before the fleet patch and pass again (26 and 39
  tests). hidapi's matching assertions read the original workflow from git
  history by design and already require the signing jobs in the current
  one; unchanged (66 tests pass).
- io v1.0.5 (bumped and released by the owner, Build run 49247686783):
  `IO.4DX` in `IO-1.0.5.zip` has SHA-256 `c9fdd77b…42f5`, the signed hash
  `verify-signed-windows` recorded; listed on miyako.github.io. Open: io's
  `Ownership tests` (native-ownership) has failed since the fleet patch
  `d404c28`, because a test asserts that files are unchanged from its
  audit baseline and the patch edited `.github/tests/test_lifecycle.py`
  ("Unexpected baseline edit"); the 1.0.5 bump also changed three version
  files. The release is unaffected. Fix on io branch
  `claude/loving-cray-vsqigq` (`b522a4e`): `.github/` is left to the
  lifecycle tests and only version values may differ in the version files.
  Not merged yet.
* 2026-12-14 – T2 survey. All 15 T2 repositories have published releases
  (an earlier zip scan wrongly reported none). Six ship only their `.4DX`:
  compact-enc-det, pngcrush, get-localized-name, input-scope, PDFA-PoDoFo and
  poppler (built static; its release now fails unless `POPPLER_LINKAGE` is
  `static`). Their upload was narrowed from a folder to the one file, then
  `fleet_patch.py` applied; the repositories' own contract tests were updated
  for the signing jobs. All six were pushed to main and probed (PDFA-PoDoFo
  uses an immutable subject). Policy plan digest `aac2be4f…02951`, resulting
  policy `cf51a5a2…478ea`. The other nine T2 rows record what each ships;
  4D-for-OCI is held (its v1.0.7 zip ships no Windows files, and Oracle's
  `oraociei.dll`, 316 MB, exceeds the signer's 128 MiB file limit).
* 2026-12-14 – T2 multi-PE: ecl, pacparser, pdfium and RTF2TEXT now sign
  their `.4DX` together with their committed DLLs (D3 proposal: sign,
  SHA-256 pinned in build-windows as committed; not yet compared with an
  upstream release). ecl's `vcruntime140.dll` is not re-signed: build-windows
  requires a valid Microsoft Authenticode signature, then hands it to
  build-macos in its own artifact checked against a SHA-256 manifest.
  RTF2TEXT's `native.py` merges the signed DLLs only after checking that the
  signer's originals equal the committed bytes. Pushed to main (ecl `bea8c1e`,
  pacparser `3d351bd`, pdfium `e7dfd2a`, RTF2TEXT `c6e1660`) and probed;
  policy plan digest `cea95378…6f720`.
* 2026-12-14 – Latent publish failure in the `repository.py` family. Those
  releases refuse untracked files in the checkout at final publish, and the
  signed artifact was downloaded into it (`signed-windows/`). `fleet_patch.py`
  now downloads it to `$RUNNER_TEMP/signed-windows`. Already-patched callers
  need the same two-line change: compact-enc-det, pngcrush,
  get-localized-name and input-scope (fixed on main), and seven T1 callers
  (shell-execute-v2 `5917d4d`, screen-capture `06e2614`, etpan `a72fe07`,
  com4d-v3 `6ac5fda`, udp `221b11f`, tz `ae1730e`, stomp `52806f6`; fixed
  on main the same day). None of them had released since being patched.
* 2026-12-14 – poppler canary (run 49277990584) failed in build-windows,
  before signing: the vcpkg binary cache had expired, and MSVC 14.52 (runner
  image 20261207) cannot compile poppler at the pinned vcpkg baseline
  (`can't delete an incomplete type 'Array'`). The 2026-11-10 release had
  built from cache on MSVC 14.51. Needs a build fix in the repository.
* 2026-12-14 – zbar: signs only `ZBAR.4DX`. Its `licenses/` folder (not PE)
  now travels in a separate `windows-licenses` artifact and is copied into
  `Resources/licenses` as before. The ownership preservation test now allows
  `release.yml` to change. Pushed to main (`095baf9`) and probed; policy plan
  digest `be113948…a3f40`.
* 2026-12-14 – zbar canary (run 49284639566, v2.2.9) passed: signed and
  verified `ZBAR.4DX` (`470d3c3a…` -> `814a7963…`, valid and timestamped);
  `windows-licenses` uploaded separately; macOS and publication skipped.
* 2026-12-14 – Canaries for the T2 multi-PE callers. pacparser (run
  49295132410) and pdfium (run 49295139127) passed: both files signed and
  verified, originals equal to the pinned DLLs. ecl (run 49295126100)
  failed closed before signing: the runner's `vcruntime140.dll` is signed by
  Microsoft as "Microsoft Windows Software Compatibility Publisher", which the
  pass-through check did not accept. Fixed at ecl `6b804ff` (that name or
  "Microsoft Corporation", and the certificate's O must be Microsoft
  Corporation). The re-run (run 49295886027) passed: `ECL.4DX` and `ecl.dll`
  signed and verified, `vcruntime140.dll` passed through Microsoft-signed.
* 2026-12-14 – Last T2 callers. custom-url-scheme signs `Protocol.4DX` and
  `url-redirect.exe`, both built in CI (no pins; any other file to ship fails
  the build). xslt-v2 signs only `XSLT.4DX`; its VC++ runtime is passed
  through like ecl's. PDFA-Ghostscript signs `PDFA.4DX`, `gswin64c.exe` and
  `gsdll64.dll`: choco Ghostscript is pinned to 10.07.1 and both Ghostscript
  binaries to the v1.0.3 bytes (D3 answer for this repository); `gs_lib` (not
  PE) travels in its own artifact. Its dispatch has no inputs, so it has no
  canary: its next release is the check. Pushed to main (custom-url-scheme
  `885aa32`, xslt-v2 `8809352`, PDFA-Ghostscript `1f8b2aa`; immutable
  subject) and probed; policy plan digest `7b4738de…5511c`. T2 is complete
  apart from 4D-for-OCI (held) and poppler's build fix.
* 2026-12-21 – Listing-gate remediation. `miyako.github.io` now checks every
  listed Plugin and CLI-wrapping Component (`scripts/verify_signing.py`, plus
  `signing-exemptions.json` for reviewed claims such as uzu's Apple-only GPU
  plugin). The first pass failed 16 of 75 entries. Fifteen are fixed by
  re-releasing with both platforms signed: the eleven CLI components now ship a
  signed Windows ARM64 executable (`pdfdistill-qpdf` 20.0.11,
  `pdfdistill-lopdf` 20.0.16, `pdfdistill-pdfcpu` 20.0.10, `CTranslate2`,
  `onnx-genai`, `fulgur`, `curl`, `wavplay`, `ppt-rs`, `xls-rs`, `crane`),
  `Unlimited-SVG` signed its ARM64 CLI and opted in to Apple notarization,
  `DraftEmail` opted in to Apple notarization, and `4d-plugin-4D-for-OCI`
  re-released after the Oracle client library (`oraociei.dll`, 302 MiB) was
  signed through a per-entry size limit in the policy. `llamafile` is the one
  remaining exception: its binary is a Cosmopolitan APE, so it is not a plain
  Mach-O or PE and cannot carry an Authenticode signature without destroying
  the polyglot container.
* 2026-12-21 – `4d-plugin-4D-for-OCI` and the eleven components moved to signer
  pin `adab6fef75ee63367b1f10c8091e06aa7b89b4d9`, the first revision with
  per-entry `limits`; the FIC accepted the newer pin without an update.
* 2026-12-21 – The `pdfdistill-*` `ship` job rebuilt the CLI on every main push
  and committed the fresh (unsigned) executable over the signed bytes whenever
  a queued build landed after the signing PR. `build.yml` in the three
  repositories now refuses to overwrite an executable that carries signing
  evidence; a genuine CLI update is an explicit `workflow_dispatch` with
  `reship=true`.
