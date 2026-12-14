#!/usr/bin/env bash
# Rename the default branch of the signing-relevant 4d-plugin-* repositories to `main`.
#
# Decision D1 (docs/fleet-rollout.md): repositories in tiers T1/T2 whose
# default branch is not `main` get it renamed with GitHub's rename API, which
# keeps history, retargets open pull requests, moves branch protection and
# redirects web links. Renaming `master` leaves no `master` behind.
# For the three repositories whose default is neither (pdftoxml / v2), the
# default is renamed to `main` and the stale, divergent `master` is deleted
# after a local git bundle backup of it is written to $BACKUP_DIR.
#
# Needs `gh` authenticated as the repository owner (admin). It cannot run from a
# Claude cloud session: that proxy refuses branch-rename and settings writes.
#
#   scripts/rename_default_branches.sh                 # dry run: print the plan
#   scripts/rename_default_branches.sh --apply         # do it
#   scripts/rename_default_branches.sh --apply miyako/4d-plugin-base64   # only these
#
# Re-runnable: repositories already on `main` are skipped. Afterwards run
# `python3 scripts/fleet_inventory.py` to refresh docs/fleet-inventory.tsv.

set -euo pipefail
cd "$(dirname "$0")/.."

apply=false
if [[ "${1:-}" == "--apply" ]]; then apply=true; shift; fi
only=("$@")
backup_dir="${BACKUP_DIR:-$PWD/branch-backups}"
inventory=docs/fleet-inventory.tsv

selected() {
  [[ ${#only[@]} -eq 0 ]] && return 0
  local r; for r in "${only[@]}"; do [[ "$r" == "$1" ]] && return 0; done; return 1
}

has_branch() { gh api "repos/$1/branches/$2" --silent >/dev/null 2>&1 </dev/null; }

failures=0
while IFS=$'\t' read -r repo branch <&3; do
  selected "$repo" || continue
  current=$(gh api "repos/$repo" --jq .default_branch </dev/null)
  if [[ "$current" == "main" ]]; then
    echo "ok      $repo already on main"
    if [[ "$branch" != "master" ]] && has_branch "$repo" master; then
      echo "        $repo still has a master branch (run again with --apply to delete it)"
    else
      continue
    fi
  elif [[ "$current" != "$branch" ]]; then
    echo "SKIP    $repo: default is '$current', inventory says '$branch'"; failures=$((failures+1)); continue
  elif has_branch "$repo" main; then
    echo "SKIP    $repo: a 'main' branch already exists next to '$current'"; failures=$((failures+1)); continue
  fi

  delete_master=false
  if [[ "$branch" != "master" ]] && has_branch "$repo" master; then delete_master=true; fi

  if [[ "$current" != "main" ]]; then
    echo "rename  $repo: $current -> main"
    if $apply; then
      gh api -X POST "repos/$repo/branches/$current/rename" -f new_name=main --silent </dev/null
      # GitHub completes a rename asynchronously; wait up to ~60 s before judging it.
      for _ in $(seq 1 20); do
        [[ "$(gh api "repos/$repo" --jq .default_branch </dev/null)" == "main" ]] && break
        sleep 3
      done
      [[ "$(gh api "repos/$repo" --jq .default_branch </dev/null)" == "main" ]] \
        || { echo "FAILED  $repo: default branch is not main 60 s after rename; re-run later"; failures=$((failures+1)); continue; }
    fi
  fi

  if $delete_master; then
    echo "delete  $repo: master (backup: $backup_dir/${repo#*/}-master.bundle)"
    if $apply; then
      mkdir -p "$backup_dir"
      tmp=$(mktemp -d)
      git clone --quiet --bare --single-branch --branch master "https://github.com/$repo" "$tmp/repo.git"
      git -C "$tmp/repo.git" bundle create "$backup_dir/${repo#*/}-master.bundle" master
      git bundle verify "$backup_dir/${repo#*/}-master.bundle" >/dev/null
      rm -rf "$tmp"
      gh api -X DELETE "repos/$repo/git/refs/heads/master" --silent </dev/null
    fi
  fi
done 3< <(awk -F'\t' 'NR>1 && $6 ~ /^T[12]-/ && $3 != "main" {print $1 "\t" $3}' "$inventory")

$apply || echo "(dry run: nothing changed; pass --apply to perform)"
exit $(( failures > 0 ))
