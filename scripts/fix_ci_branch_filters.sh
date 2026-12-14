#!/usr/bin/env bash
# Commit "master -> main" in GitHub Actions branch filters straight to each repo's main.
#
#   scripts/fix_ci_branch_filters.sh [--apply] REPO...      # e.g. miyako/4d-plugin-trash
#   scripts/fix_ci_branch_filters.sh [--apply] --inventory  # every repo flagged in the inventory notes
#
# Without --apply it clones, rewrites and shows the diff, but does not push.
# Skips a repository whose default branch is not yet `main`, or with nothing to change.
# Uses scripts/fix_branch_filters.py; refuses to push if any `master` remains in a workflow.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
apply=false
if [[ "${1:-}" == "--apply" ]]; then apply=true; shift; fi
if [[ "${1:-}" == "--inventory" ]]; then
  # No mapfile: macOS ships bash 3.2.
  repos=()
  while IFS= read -r line; do repos+=("$line"); done \
    < <(awk -F'\t' '$12 ~ /CI workflow branch filter names master: run/ {print $1}' "$here/../docs/fleet-inventory.tsv")
else
  repos=("$@")
fi
if [[ ${#repos[@]} -eq 0 ]]; then echo "no repositories given" >&2; exit 2; fi
echo "${#repos[@]} repositories"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0
pushed=0
for repo in "${repos[@]}"; do
  dir="$work/${repo#*/}"
  if ! git clone -q --depth 1 "https://github.com/$repo" "$dir"; then
    echo "FAILED  $repo: clone"; status=1; continue
  fi
  branch=$(git -C "$dir" branch --show-current)
  if [[ "$branch" != "main" ]]; then echo "SKIP    $repo: default branch is $branch"; continue; fi
  if ! python3 "$here/fix_branch_filters.py" "$dir" >/dev/null; then
    echo "FAILED  $repo: a workflow still mentions master"; status=1; continue
  fi
  if git -C "$dir" diff --quiet; then echo "ok      $repo: nothing to change"; continue; fi
  files=$(git -C "$dir" diff --name-only | tr '\n' ' ')
  if ! $apply; then echo "would   $repo: $files"; git -C "$dir" --no-pager diff -U0 | grep '^[-+] '; continue; fi
  git -C "$dir" commit -qam "CI: trigger on main after default branch rename${COMMIT_TRAILER:+

$COMMIT_TRAILER}"
  if git -C "$dir" -c push.negotiate=true push -q origin main; then
    echo "pushed  $repo: $files"; pushed=$((pushed+1))
  else
    echo "FAILED  $repo: push"; status=1
  fi
done
echo "pushed $pushed of ${#repos[@]}"
exit $status
