"""Allowlist regression detection for the central Windows signing policy.

Merge order, not intent, decides whether a stale policy branch revokes a
repository that another branch enrolled: a branch created before that
enrollment merges cleanly and silently drops the entry. An enrolled repository
then fails with "Repository is not explicitly allowlisted" until someone reads
the diff, so the pull request has to fail instead.
"""


def entries(policy):
    """Map repository ID to repository name for one signing policy."""
    result = {}
    for entry in (policy or {}).get("repositories") or []:
        if not isinstance(entry, dict):
            continue
        identifier = str(entry.get("repository_id") or "")
        if identifier:
            result[identifier] = str(entry.get("repository"))
    return result


def dropped_entries(base_policy, head_policy):
    """Describe every allowlisted repository the proposed policy no longer lists."""
    base = entries(base_policy)
    head = entries(head_policy)
    return [
        "{} ({})".format(base[identifier], identifier)
        for identifier in sorted(base, key=lambda value: base[value].casefold())
        if identifier not in head
    ]
