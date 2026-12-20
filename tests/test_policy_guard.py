"""A stale policy branch must not revoke another repository's enrollment."""

from scripts.policy_guard import dropped_entries


def policy(*entries):
    return {
        "schema_version": 1,
        "repositories": [
            {"repository": name, "repository_id": identifier} for name, identifier in entries
        ],
    }


def test_additions_only_pass():
    assert dropped_entries(
        policy(("miyako/shadow", "1463546635")),
        policy(("miyako/shadow", "1463546635"), ("miyako/Parakeet", "1502863081")),
    ) == []


def test_unchanged_policy_passes():
    base = policy(("miyako/shadow", "1463546635"), ("miyako/Parakeet", "1502863081"))
    assert dropped_entries(base, base) == []


def test_stale_branch_that_also_enrolls_is_reported():
    # Observed: an enrollment branch created before another enrollment merged
    # kept its own new entry and dropped the one merged meanwhile.
    base = policy(("miyako/shadow", "1463546635"), ("miyako/Parakeet", "1502863081"))
    head = policy(("miyako/shadow", "1463546635"), ("miyako/Qwen3-TTS", "1501270516"))
    assert dropped_entries(base, head) == ["miyako/Parakeet (1502863081)"]


def test_removals_are_sorted_case_insensitively():
    base = policy(
        ("miyako/zeta", "3"),
        ("miyako/Alpha", "1"),
        ("miyako/kept", "4"),
    )
    head = policy(("miyako/kept", "4"))
    assert dropped_entries(base, head) == ["miyako/Alpha (1)", "miyako/zeta (3)"]


def test_empty_base_passes():
    assert dropped_entries({}, policy(("miyako/shadow", "1463546635"))) == []


def test_malformed_entries_are_ignored():
    base = {"repositories": [{"repository": "miyako/shadow", "repository_id": "1463546635"}, None, {}]}
    assert dropped_entries(base, {"repositories": []}) == ["miyako/shadow (1463546635)"]
