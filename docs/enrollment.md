# Fleet enrollment

The tooling prepares changes; it does not configure Azure, merge branches, dispatch workflows, or publish releases. It supports a manual verifier building exact `.exe` and `.4DX` files from a PowerShell script already on the repository's `main`. Other builds require a separately reviewed integration. No repository is authorized by its name or by discovery.

## Trust and activation

The owner-scoped Microsoft Entra flexible FIC is **preview** and has been installed on the existing app without changing its exact Shadow or PDF-printer FICs. It matches issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, `sub` pattern `repo:*:ref:refs/heads/main`, exact owner ID `1725068`, and exact `job_workflow_ref` `miyako/4d-windows-signing/.github/workflows/sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4`. The subject wildcard matches observed immutable-format Docling and legacy-format Curl-style defaults; each repository's actual subject still must be observed before enrollment. Custom subjects require separate review. This expression does not constrain repository ID: Entra alone trusts any matching repository owned by this owner. The pinned reusable workflow's no-OIDC preflight and its independent signing-job checks enforce the central per-repository allowlist. The boundary depends on that workflow, its pinned actions, GitHub runners, and protected central policy; Entra cannot prove preflight ran.

Docling's default subject was observed exactly as `repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main`; the nonpublishing pre-enrollment canary confirmed central denial before OIDC/signing. Shadow's successful signer run exercised the exact reusable workflow SHA used by the FIC. Docling's allowlist entry is now merged; its nonpublishing signing canary must verify the shared FIC before release migration. The exact Shadow and PDF-printer credentials remain intact. Later workflow-pin changes must be coordinated with a FIC update. No client secret is needed. The profile is fixed at `fourD-japan/fourD-public`; the existing profile-scoped signer role is not changed. The central policy controls signing immediately after merge, so review every policy change before merging.

## Discover and approve

Authenticate `gh` with sufficient repository read access. `python3 scripts/enroll.py discover` inventories owned `4d-plugin-*` candidates; use `--include miyako/REPO` for each explicitly identified component or CLI. This is a read-only inventory, not authorization. Private repositories are included only if the authenticated account can access them. Archived, forked, disabled, or non-`main` repositories cannot be enrolled by this tool.

Inspect a selected batch without writing to GitHub or changing policy:

```bash
python3 scripts/enroll.py inspect miyako/4d-plugin-example miyako/CLI > /path/to/inspection.json
```

For the full discovered cohort, feed the discovery snapshot directly into inspection:

```bash
python3 scripts/enroll.py discover > /path/to/inventory.json
python3 scripts/enroll.py inspect --inventory /path/to/inventory.json > /path/to/inspection.json
```

Inventory mode selects only recorded active, non-fork, main-default candidates, then rechecks their live status, owner and repository IDs. A changed identity fails inspection; refresh discovery instead of trusting a reused repository name. Malformed inventories and duplicate names are rejected. Selection is still not eligibility or signing approval. Discovery and inventory inspection use sorted repository order for repeatable reports; API reads still reflect each repository's individual main revision, not an atomic fleet snapshot.

In the recorded 92-repository snapshot, 72 contain a `release.yml`; 51 also contain a Visual Studio project and 26 also contain a CMake file (the groups can overlap). Sampled release workflows include Windows MSBuild, CMake and PowerShell builds but also contain publication paths; ULID separates native builds from a publication-gated release. These filenames and samples are triage evidence only, not proof that any workflow is safe to dispatch or that a repository qualifies.

The report binds workflow hashes and candidate build-file paths to each repository's immutable ID and current main commit. It fetches one recursive tree per repository and refuses truncated evidence. `contains_signer_pin` is only a literal string check, not validation of executable workflow behavior. Build-file presence is not proof of a qualifying Windows artifact. Every report sets `authorized: false`, even for a currently enrolled repository: this command supplies evidence for review, not live authorization status. It never infers an OIDC subject or dispatches a workflow; obtain the listed missing evidence before creating approvals. API errors fail the batch rather than silently omitting repositories.

## Prepare a subject probe

For explicitly selected repositories, prepare a standalone non-signing probe without touching their existing release workflow. The input is a reviewed JSON array with objects shaped as follows (these are **probe-branch** approvals, not signing approvals):

```json
[
  {
    "repository": "miyako/4d-plugin-example",
    "repository_id": "123456",
    "owner_id": "1725068",
    "review_evidence": "Reviewed the exact repository and proposed non-signing probe"
  }
]
```

```bash
mkdir -p /path/to/durable-probe-plans
python3 scripts/enroll.py probe-prepare-batch /path/to/probe-approvals.json --output-dir /path/to/durable-probe-plans > /path/to/probe-results.json
python3 scripts/enroll.py probe-apply /path/to/durable-probe-plans/REPOSITORY_ID-PLAN_SHA256.json --approve-digest PLAN_SHA256
```

The batch command performs only reads, saves independent digest-named plans, reports per-repository errors and can be retried. It checks each live owner and repository ID, current main SHA and existing workflow. `probe-apply` rechecks the full plan and creates only a deterministic review branch containing the probe workflow; it refuses conflicts, unrelated branch changes and changed main. It never merges, edits policy or dispatches. Review and merge the probe branch through the repository's normal process, then dispatch **only this probe** on main and retain its observed subject and run URL. The standalone job checks repository and owner IDs, main ref, workflow/event, SHA and audience before printing the subject; it does not print the token, check out code, access release secrets or call the signer. No subject is inferred from repository names. A standalone probe does not establish the reusable signer's `job_workflow_ref` or prove Azure authentication. If an existing probe file differs, inspect and use the repository's established probe instead of overwriting it.

For probes generated by this exact tool version, extract verified, non-secret evidence from a particular completed run attempt:

```bash
python3 scripts/enroll.py probe-evidence miyako/4d-plugin-example 123456 RUN_ID --attempt 1 > /path/to/subject-evidence.json
```

This read-only command verifies the live repository ID and owner, run and attempt, dispatch event, main ref, exact generated probe bytes at the run SHA, single successful probe job and one actual subject line in its log. It prints only structured evidence, not the log or token. It refuses changed probe versions and ambiguous or failed runs; independently review unsupported probes. Save and independently back up the evidence outside disposable worktrees. It is not a cryptographic verification of the JWT, proof of future subject configuration, artifact qualification or signing authorization. Revalidate relevant settings and evidence when enrolling.

After observing the actual subject, separately review the Windows build, exact artifact and nonpublishing caller, and create a signing approval. Neither a probe plan nor its successful run authorizes signing.

CLD2's [main-only subject probe](https://github.com/miyako/4d-plugin-CLD2/actions/runs/49059935585) observed `repo:miyako@1725068/4d-plugin-CLD2@1341110594:ref:refs/heads/main`. Its [signed nonpublishing canary](https://github.com/miyako/4d-plugin-CLD2/actions/runs/49062866332) verified the same-run `CLD2.4DX` signature and macOS bundle handoff; downloaded artifacts, PE binding, Authenticode and timestamp chains were independently verified. The exact `release.yml` manual-main caller is proposed as an additional policy entry after that handoff. No publishing release was dispatched; Apple notarization and 4D host loading were not tested by the canary. Production's create-only release preflight still requires a new version because 1.0.5 already exists.

## Signing approval

Curl's main-only non-signing [subject probe](https://github.com/miyako/4d-plugin-curl-v3/actions/runs/49020718286) observed `repo:miyako/4d-plugin-curl-v3:ref:refs/heads/main` on commit `79371fea1e7cc57bf8052a3d55eda94f61cfa12c`. Its proposed policy entry authorizes only repository ID `353384057`, `release.yml` on main, manual dispatch, and raw `cURL.4DX`. The reviewed nonpublishing path requires `windows-signing-canary=true`; the default is a publishing workflow and must not be dispatched for verification. The hosted Windows [synthetic .4DX test](https://github.com/miyako/4d-plugin-template/actions/runs/48977171093/job/150641240322) verified SignTool, Authenticode and tamper rejection with a self-signed, untimestamped certificate. This is not Artifact Signing or 4D-host evidence: the actual central signing canary remains required after policy merge, without changing the trusted signer pin or existing credentials.

Create an operator-reviewed JSON array outside the repository. Each object explicitly approves the exact owner/repository IDs, publisher, observed OIDC subject, evidence of qualification and subject, build script, and source artifact:

```json
[
  {
    "repository": "miyako/4d-plugin-example",
    "repository_id": "123456",
    "owner_id": "1725068",
    "oidc_subject": "repo:miyako/4d-plugin-example:ref:refs/heads/main",
    "subject_evidence": "Reference to an observed non-signing OIDC probe",
    "qualification_evidence": "Reference to the reviewed Windows plugin build",
    "publisher_profile": "fourD-japan/fourD-public",
    "build_script": "scripts/build-windows.ps1",
    "artifact": "dist/Example.4DX"
  }
]
```

For multiple files, replace `artifact` with `"artifacts": ["dist/docling.exe", "dist/engine/docling-rs.exe"]`.

A caller that uploads more than one unsigned artifact per run must also list every accepted upload name in `artifact_names`; the default is the single canonical `windows-unsigned-<run>-<attempt>` upload. Paths are literal, not globs; the generated policy uses upload-artifact's common directory as the archive root, yielding `docling.exe` and `engine/docling-rs.exe` in this example. Review those exact policy paths in the plan.

For a caller that signs independently reused subsets, use `artifact_suffix_file_sets` instead of `artifact_names` or `caller_file_sets`. This finite mapping binds each existing `artifact-suffix` input to a distinct, exact set of archive paths; the repository entry's `files` must equal the union of all mapped sets:

```json
{
  "files": ["arm64/Plugin.4DX", "x64/Plugin.4DX"],
  "artifact_suffix_file_sets": {
    "arm64": ["arm64/Plugin.4DX"],
    "x64": ["x64/Plugin.4DX"]
  }
}
```

Each map key is a lowercase 1-16 character slug and must be explicitly present in the caller's `artifact-suffix` input. The upload must contain exactly that suffix's mapped paths, and its name is exactly `windows-unsigned-<suffix>-<run_id>-<run_attempt>`; unknown or omitted suffixes fail preflight before OIDC. Sets must be nonempty and disjoint, paths remain literal and safe (no globs), and the map cannot be combined with `artifact_names` or `caller_file_sets`. Unmapped policy entries retain the existing default behavior. The signer revalidates the mapping and suffix before requesting OIDC, then independently validates the selected artifact's run identity, digest and exact contents.

For an existing, separately reviewed integration, omit `build_script` and `artifact`/`artifacts`, and instead provide:

```json
{
  "caller_workflows": [".github/workflows/ci.yml", ".github/workflows/build.yml"],
  "nonpublishing_workflow": ".github/workflows/ci.yml",
  "caller_evidence": "Reference to review of both workflows and the nonpublishing canary",
  "files": ["docling.exe", "engine/docling-rs.exe"]
}
```

Keep all identity, subject, qualification, and publisher fields from the first example in the same object. `files` are the exact paths *inside* the uploaded artifact, not build paths. Each listed workflow must already exist on `main` and contain the exact central signer pin. Plans bind the main commit and each workflow's SHA-256; applying changes only the central policy, never those existing workflows. The string check does not parse or validate workflow behavior: review every caller, permissions, upload contract, build code, and nonpublishing claim before approval. An approved publishing caller can sign when manually dispatched even though the designated canary does not publish.

For immutable default subjects, use the actual observed `repo:miyako@1725068/NAME@REPOSITORY_ID:ref:refs/heads/main`. Evidence text records the operator's review; the tool cannot independently prove a claim from text. Confirm each actual subject using a non-signing probe without logging tokens. Review the build script and everything it invokes: although the generated caller has only read permissions and no injected secrets, arbitrary build code can perform external network operations. Neither this tool nor GitHub permissions alone can prove it is nonpublishing.

## Caller pin and signed-artifact layout

Enrollment records both known OIDC `sub` formats as `oidc_subjects`;
`scripts/enroll_component.py` never writes the singular `oidc_subject`. The entry
is therefore readable only by signer revisions that understand the list. A
caller that pins the older revision `64b109de5473650452815bffe045dc2006abfaf4`,
or any revision that predates list support, passes the repository allowlist and
then fails at *Authorize caller and prepare exact PE files* with
`Signing refused: Allowlist entry is incomplete`, because such a revision
compares `claims["sub"]` against a singular `entry["oidc_subject"]` that a fresh
enrollment no longer writes. Pin
`8c4ca99b3b7b373683a15901226d9bc28b86f972` or a later revision: the enrollment
tooling accepts the enrolled pin or any later one and rejects older revisions.
The publishing caller is subject to the same rule as the nonpublishing canary; an
observed Chattebox-style failure moved only the caller pin, never the shared
policy.

The signed artifact name embeds the run identity,
`windows-signed-<run_id>-<run_attempt>` (plus the optional `artifact-suffix`
input), so a caller that downloads by `artifact-ids` must also pass
`merge-multiple: true`. Without it `actions/download-artifact` adds one directory
level and a caller expecting the documented `evidence.json`, `original/` and
`signed/` layout at the download root fails with `central signed artifact
contains unexpected or missing files`. Download by `artifact-ids`, never by the
mutable name, and flatten.

## Plan, review, apply

```bash
python3 scripts/enroll.py plan /path/to/approvals.json > /path/to/plan.json
python3 scripts/enroll.py apply /path/to/plan.json --approve-digest PLAN_SHA256
```

`plan` prints the SHA-256 approval digest to stderr and writes the deterministic plan to stdout. Review the entire plan, the proposed central policy entry, the caller generated by `workflow()` in `scripts/enroll.py`, and the repository's build code before using that digest. The tool re-resolves the exact IDs and main commit, checks the approved script exists, refuses an existing different caller file or conflicting policy entry, and checks for changes again before applying.

For explicitly reviewed approval records across multiple repositories, prepare independent plans:

```bash
mkdir -p /path/to/durable-plans
python3 scripts/enroll.py prepare-batch /path/to/approvals.json --output-dir /path/to/durable-plans > /path/to/batch-result.json
```

Each successful plan is atomically saved as `<repository-id>-<plan-sha256>.json`; rerunning verifies and reuses an identical file without overwriting it. The command reports each failure and exits nonzero if any record fails, while retaining successful plans for review or retry. It validates duplicate IDs/names before contacting GitHub and makes no GitHub writes. Keep plans and results outside disposable worktrees. This only prepares the same digest-bound plans as `plan`: it neither approves nor applies them, observes OIDC subjects, or dispatches anything. Review each plan and its evidence. Plans independently bind the current local policy, so after applying or merging a policy change regenerate and review the remaining plans before applying them; old digest-named files are preserved as historical evidence, not proof of freshness. The existing `apply` command rechecks live identity, exact main SHA and workflow content and rejects stale plans.

`apply` modifies the local central policy and creates a deterministic, create-only branch in each caller repository; it never pushes to `main` or edits an existing unrelated workflow. An unchanged approved plan can be retried after interruption; an existing branch is accepted only if it has exactly the expected parent and file change. If main or policy changes, create and review a new plan. Partial remote failures leave the local policy and any already-created branches in place: inspect and retry rather than merging an incomplete batch. Commit and propose the central policy change through the protected branch process; separately review and merge each generated caller branch using the repository's normal process. No pull requests are automatically opened.

Review the policy diff for removals, not only additions. A plan or branch prepared before another enrollment merged legitimately adds its own entry and, when that branch is merged later, silently drops the entry merged in between: `policy-check.yml` fails such a pull request with the dropped repositories listed, and the affected repository then reports `Repository is not explicitly allowlisted` until the entry is restored. Rebase the branch onto the base branch and keep only your entry; label a pull request `policy-removal-approved` only for a deliberate revocation.

The generated manual workflow is the starter template for both existing and new qualifying repositories. It builds without OIDC, uploads only the listed files, and passes its upload ID and digest to the immutable central workflow. The policy authorizes only the exact archive paths produced by `upload-artifact`, exact repository/owner IDs, exact caller workflow on `main`, `workflow_dispatch`, and the observed subject. The service independently checks the run/attempt, SHA, archive digest and exact PE files, then verifies signer and timestamp and returns evidence; it does not publish.

After the caller and policy are both on protected `main`, the shared FIC is installed, and the build is reviewed as nonpublishing, manually dispatch the Docling canary and inspect its signed artifact and evidence. Because Docling has no matching exact central FIC, a successful Azure login proves the shared FIC path. Do not remove either exact Shadow or PDF-printer credential. This tool deliberately has no dispatch command; the owning repository session performs the canary only after the policy merge.
