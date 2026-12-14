import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import enroll_component as ec  # noqa: E402
import signing_service as service  # noqa: E402


class NormalizeRepositoryTest(unittest.TestCase):
    def test_bare_name_defaults_to_miyako(self):
        self.assertEqual(ec.normalize_repository("UUID"), "miyako/UUID")

    def test_owner_name_is_preserved(self):
        self.assertEqual(ec.normalize_repository("miyako/UUID"), "miyako/UUID")

    def test_other_owner_is_rejected(self):
        with self.assertRaises(service.SigningError):
            ec.normalize_repository("other/UUID")


class SigningWorkflowTest(unittest.TestCase):
    def mappings(self):
        return [
            {
                "member": "UUID.4dbase/Resources/bin/Windows/uuid.exe",
                "rel": "uuid.exe",
                "basename": "uuid.exe",
                "source": "UUID/Resources/bin/Windows/uuid.exe",
            }
        ]

    def test_generated_workflow_is_valid_yaml_with_required_jobs(self):
        yaml = __import__("yaml")
        text = ec.signing_workflow("miyako/UUID", "874032296", self.mappings())
        data = yaml.safe_load(text)
        triggers = data.get(True) or data.get("on") or {}
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(set(data["jobs"]), {"stage", "sign", "apply"})
        self.assertEqual(data["jobs"]["apply"]["needs"], ["stage", "sign"])
        self.assertIn("sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4",
                      data["jobs"]["sign"]["uses"])
        self.assertIn("uuid.exe.signing-evidence.json", text)
        self.assertIn("Resources/bin/Windows/uuid.exe", text)

    def test_policy_entry_shape_is_accepted(self):
        entry = {
            "repository": "miyako/UUID",
            "repository_id": "874032296",
            "owner_id": "1725068",
            "caller_workflow_ref": "miyako/UUID/.github/workflows/windows-signing.yml@refs/heads/main",
            "oidc_subject": "repo:miyako/UUID:ref:refs/heads/main",
            "ref": "refs/heads/main",
            "event": "workflow_dispatch",
            "files": ["uuid.exe"],
        }
        self.assertEqual(
            service.policy_repository({"repositories": [entry]}, "miyako/UUID"), entry
        )

    def test_policy_entry_with_subject_candidates_is_accepted(self):
        entry = {
            "repository": "miyako/UUID",
            "repository_id": "874032296",
            "owner_id": "1725068",
            "caller_workflow_ref": "miyako/UUID/.github/workflows/windows-signing.yml@refs/heads/main",
            "oidc_subjects": ec.subject_candidates(
                {"repository": "miyako/UUID", "repository_id": "874032296",
                 "owner_id": "1725068"}
            ),
            "ref": "refs/heads/main",
            "event": "workflow_dispatch",
            "files": ["uuid.exe"],
        }
        self.assertEqual(
            service.policy_repository({"repositories": [entry]}, "miyako/UUID"), entry
        )


class SubjectCandidatesTest(unittest.TestCase):
    def test_both_oidc_subject_formats(self):
        info = {"repository": "miyako/UUID", "repository_id": "874032296",
                "owner_id": "1725068"}
        self.assertEqual(ec.subject_candidates(info), [
            "repo:miyako/UUID:ref:refs/heads/main",
            "repo:miyako@1725068/UUID@874032296:ref:refs/heads/main",
        ])


class PublishTriggerTest(unittest.TestCase):
    PUBLISH = """name: Publish

on:
  push:
    branches:
    - main
    paths:
      - '*/Project/Resources/**'
  workflow_dispatch:

jobs:
  publish:
    runs-on: macos-latest
"""

    def mappings(self):
        return [{"source": "UUID/Resources/bin/Windows/uuid.exe"}]

    def test_appends_missing_resource_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "publish.yml"
            path.write_text(self.PUBLISH, encoding="utf-8")
            added = ec.patch_publish_trigger(path, ec.publish_patterns(self.mappings()))
            self.assertEqual(added, ["UUID/Resources/**"])
            text = path.read_text(encoding="utf-8")
            self.assertIn("- 'UUID/Resources/**'", text)
            yaml = __import__("yaml")
            data = yaml.safe_load(text)
            self.assertIn("UUID/Resources/**", data[True]["push"]["paths"])

    def test_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "publish.yml"
            path.write_text(self.PUBLISH, encoding="utf-8")
            ec.patch_publish_trigger(path, ec.publish_patterns(self.mappings()))
            self.assertEqual(ec.patch_publish_trigger(
                path, ec.publish_patterns(self.mappings())), [])

    def test_skips_without_existing_push_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "publish.yml"
            path.write_text("name: Publish\non:\n  workflow_dispatch:\n", encoding="utf-8")
            self.assertEqual(ec.patch_publish_trigger(
                path, ec.publish_patterns(self.mappings())), [])
            self.assertFalse((Path(tmp) / "publish.yml").read_text().count("Resources/**") > 1)


if __name__ == "__main__":
    unittest.main()
