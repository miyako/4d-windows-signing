import json
import sys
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


if __name__ == "__main__":
    unittest.main()
