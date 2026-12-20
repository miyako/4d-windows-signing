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


class CliBuiltEnrollmentTest(unittest.TestCase):
    """Policy-only enrollment for repositories that build their own CLI."""

    INFO = {
        "repository": "miyako/Example",
        "repository_id": "1447575121",
        "owner_id": "1725068",
    }
    SHA = "a" * 40

    def stubs(self, publish_text=None, template=None, release_workflow=None,
              signer_pin=None, comparison="ahead"):
        import base64
        from unittest import mock

        release_workflow = release_workflow or ec.PUBLISH_WORKFLOW
        signer_pin = signer_pin or ec.enroll.PIN
        signing_text = (
            "name: Windows signing canary\n"
            f"  uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@{signer_pin}\n"
        )
        publish = publish_text if publish_text is not None else (
            "name: Publish\n"
            f"      uses: miyako/4d-windows-signing/.github/workflows/sign-windows.yml@{signer_pin}\n"
        )
        template = template if template is not None else {
            "repository": "Example", "initialized": True, "cli": "example-cli",
        }
        blobs = [
            {"type": "blob", "path": ec.SIGNING_WORKFLOW},
            {"type": "blob", "path": release_workflow},
            {"type": "blob", "path": "template.json"},
            {"type": "blob", "path": "cli/main.cpp"},
        ]

        def fake_gh(path, method="GET", body=None):
            if path.endswith("/branches/main"):
                return {"commit": {"sha": self.SHA}}
            if "/compare/" in path:
                return {"status": comparison}
            if "/contents/" in path:
                target = path.split("/contents/", 1)[1].split("?ref=", 1)[0]
                if target == ec.SIGNING_WORKFLOW:
                    text = signing_text
                elif target == release_workflow:
                    text = publish
                elif target == "template.json":
                    text = json.dumps(template)
                else:
                    self.fail(f"unexpected contents path {path}")
                return {"content": base64.b64encode(text.encode()).decode(), "encoding": "base64"}
            self.fail(f"unexpected api path {path}")

        fake_tree = mock.patch.object(
            ec.enroll, "get_tree",
            lambda repository, sha: {"tree": blobs},
        )
        return mock.patch.object(ec.enroll, "gh", fake_gh), fake_tree

    def entry(self):
        return ec.cli_component_plan("miyako/Example", dict(self.INFO))["entry"]

    def test_plan_builds_a_valid_policy_entry(self):
        gh_patch, tree_patch = self.stubs()
        with gh_patch, tree_patch:
            plan = ec.cli_component_plan("miyako/Example", dict(self.INFO))
        self.assertEqual(plan["mode"], "cli-built")
        self.assertEqual(plan["files"], ["example-cli.exe"])
        self.assertEqual(
            service.policy_repository({"repositories": [plan["entry"]]}, "miyako/Example"),
            plan["entry"],
        )
        self.assertEqual(
            plan["entry"]["caller_workflow_ref"],
            "miyako/Example/.github/workflows/windows-signing.yml@refs/heads/main",
        )
        self.assertEqual(
            plan["entry"]["additional_caller_workflow_refs"],
            ["miyako/Example/.github/workflows/publish.yml@refs/heads/main"],
        )
        self.assertEqual(len(service.entry_subjects(plan["entry"])), 2)

    def test_plan_accepts_the_component_template_release_workflow(self):
        gh_patch, tree_patch = self.stubs(release_workflow=ec.RELEASE_WORKFLOWS[0])
        with gh_patch, tree_patch:
            plan = ec.cli_component_plan("miyako/Example", dict(self.INFO))
        self.assertEqual(
            plan["entry"]["additional_caller_workflow_refs"],
            ["miyako/Example/.github/workflows/build.yml@refs/heads/main"],
        )

    def test_plan_accepts_a_later_signer_revision(self):
        later = "b" * 40
        gh_patch, tree_patch = self.stubs(
            release_workflow=ec.RELEASE_WORKFLOWS[0], signer_pin=later, comparison="ahead")
        with gh_patch, tree_patch:
            plan = ec.cli_component_plan("miyako/Example", dict(self.INFO))
        self.assertEqual(plan["mode"], "cli-built")

    def test_plan_rejects_a_signer_revision_before_the_enrolled_pin(self):
        earlier = "c" * 40
        gh_patch, tree_patch = self.stubs(signer_pin=earlier, comparison="diverged")
        with gh_patch, tree_patch:
            with self.assertRaises(service.SigningError):
                self.entry()

    def test_detection_requires_the_canary_and_a_release_workflow(self):
        canary, build, publish = ec.SIGNING_WORKFLOW, *ec.RELEASE_WORKFLOWS
        self.assertEqual(ec.cli_release_workflow("miyako/Example", {canary, build}), build)
        self.assertEqual(ec.cli_release_workflow("miyako/Example", {canary, publish}), publish)
        self.assertEqual(ec.cli_release_workflow("miyako/Example", {canary, build, publish}),
                         build)
        self.assertIsNone(ec.cli_release_workflow("miyako/Example", {canary}))
        self.assertIsNone(ec.cli_release_workflow("miyako/Example", {build}))

    def test_unpinned_caller_is_rejected(self):
        gh_patch, tree_patch = self.stubs(publish_text="name: Publish\n")
        with gh_patch, tree_patch:
            with self.assertRaises(service.SigningError):
                self.entry()

    def test_missing_pin_in_canary_is_rejected(self):
        import base64
        from unittest import mock
        gh_patch, tree_patch = self.stubs()
        tree = mock.patch.object(ec.enroll, "get_tree", lambda r, s: {"tree": [
            {"type": "blob", "path": ec.SIGNING_WORKFLOW},
            {"type": "blob", "path": ec.PUBLISH_WORKFLOW},
            {"type": "blob", "path": "template.json"},
        ]})
        original_gh = gh_patch.new

        def missing_canary(path, method="GET", body=None):
            if "/contents/" in path and ec.SIGNING_WORKFLOW in path:
                return {"content": base64.b64encode(b"name: x\n").decode(),
                        "encoding": "base64"}
            return original_gh(path, method, body)

        gh = mock.patch.object(ec.enroll, "gh", missing_canary)
        with gh, tree:
            with self.assertRaises(service.SigningError):
                self.entry()

    def test_uninitialized_or_mismatched_template_is_rejected(self):
        for bad in (
            {"repository": "Other", "initialized": True, "cli": "example-cli"},
            {"repository": "Example", "initialized": False, "cli": "example-cli"},
            {"repository": "Example", "initialized": True, "cli": "Example CLI"},
        ):
            gh_patch, tree_patch = self.stubs(template=bad)
            with gh_patch, tree_patch:
                with self.assertRaises(service.SigningError):
                    self.entry()

    def test_policy_plan_prefers_the_cli_built_path(self):
        from unittest import mock
        plan = {
            "repository": "miyako/Example",
            "mode": "cli-built",
            "entry": {"repository": "miyako/Example", "files": ["example-cli.exe"],
                      "oidc_subjects": ["repo:miyako/Example:ref:refs/heads/main"]},
            "files": ["example-cli.exe"],
        }
        with mock.patch.object(ec, "repository_info", lambda repo: dict(self.INFO)), \
                mock.patch.object(ec, "cli_built_callers_present", lambda repo: True), \
                mock.patch.object(ec, "cli_component_plan", lambda repo, info: plan), \
                mock.patch.object(ec, "component_files",
                                  lambda repo, work: self.fail("must not inspect releases")):
            result = ec.policy_plan("Example")
        self.assertEqual(result["mode"], "cli-built")
        self.assertNotIn("mappings", result)

    def test_caller_stage_rejects_cli_built_repository(self):
        from unittest import mock
        with mock.patch.object(ec, "repository_info", lambda repo: dict(self.INFO)), \
                mock.patch.object(ec, "cli_built_callers_present", lambda repo: True):
            with self.assertRaises(service.SigningError) as caught:
                ec.caller("Example", False)
        self.assertIn("policy stage", str(caught.exception))
