import copy
import fnmatch
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import enroll
from scripts import signing_service as service


def approval():
    return {
        "repository": "miyako/4d-plugin-example",
        "repository_id": "123456",
        "owner_id": enroll.OWNER_ID,
        "oidc_subject": "repo:miyako/4d-plugin-example:ref:refs/heads/main",
        "subject_evidence": "Observed from a non-signing OIDC probe",
        "qualification_evidence": "Maintained Windows plugin",
        "publisher_profile": enroll.PROFILE,
        "build_script": "scripts/build-windows.ps1",
        "artifact": "dist/Example.4DX",
    }


def repo():
    return {"id": 123456, "full_name": "miyako/4d-plugin-example",
            "owner": {"id": 1725068}, "default_branch": "main",
            "archived": False, "disabled": False, "fork": False}


def existing_approval():
    item = approval()
    del item["artifact"]
    del item["build_script"]
    item.update({
        "caller_workflows": [".github/workflows/ci.yml", ".github/workflows/build.yml"],
        "nonpublishing_workflow": ".github/workflows/ci.yml",
        "caller_evidence": "Reviewed both callers and their exact upload paths",
        "files": ["docling.exe", "engine/docling-rs.exe"],
    })
    return item


class EnrollmentTests(unittest.TestCase):
    def test_batch_prepares_independently_and_resumes_without_overwriting(self):
        first = approval()
        second = {**approval(), "repository": "miyako/4d-plugin-second", "repository_id": "234567"}
        plan = {"enrollments": [{"entry": {"repository_id": "123456"}}], "version": 1}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            def prepare(items, policy, policy_bytes):
                if items[0] == second:
                    raise service.SigningError("missing reviewed caller")
                return plan
            with patch.object(enroll, "make_plan", side_effect=prepare):
                results = enroll.prepare_batch([first, second], {}, b"policy", path)
                self.assertEqual([r["status"] for r in results], ["prepared", "failed"])
                self.assertIn("missing reviewed caller", results[1]["error"])
                saved = Path(results[0]["plan"])
                self.assertEqual(saved.read_bytes(), enroll.canonical(plan))
                self.assertEqual(results[0]["sha256"], enroll.digest(saved.read_bytes()))
                self.assertEqual(enroll.prepare_batch([first, second], {}, b"policy", path), results)
                self.assertEqual(len(list(path.iterdir())), 1)
                saved.write_text("unexpected content")
                retried = enroll.prepare_batch([first], {}, b"policy", path)
                self.assertEqual(retried[0]["status"], "failed")
                self.assertIn("Existing plan differs", retried[0]["error"])
                self.assertEqual(saved.read_text(), "unexpected content")

    def test_batch_rejects_duplicate_identities_before_any_api_calls(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(enroll, "make_plan") as plan:
            for other in (
                approval(),
                {**approval(), "repository": "miyako/4d-plugin-other"},
                {**approval(), "repository_id": "2"},
            ):
                with self.subTest(other=other), self.assertRaisesRegex(service.SigningError, "Duplicate"):
                    enroll.prepare_batch([approval(), other], {}, b"policy", Path(directory))
            plan.assert_not_called()

    def test_inventory_filters_candidates_without_approving_them(self):
        active = {
            "repository": repo()["full_name"], "repository_id": "123456",
            "owner_id": enroll.OWNER_ID, "default_branch": "main",
            "archived": False, "disabled": False, "fork": False,
        }
        inventory = [active]
        for key, value in (("archived", True), ("disabled", True), ("fork", True),
                           ("default_branch", "master")):
            inventory.append({**active, "repository": f"miyako/{key}", key: value})
        self.assertEqual(enroll.inventory_identities(inventory), {repo()["full_name"]: "123456"})
        for invalid in (
            {**active, "owner_id": "1"}, {**active, "repository_id": "not-an-id"},
            {**active, "archived": "false"}, {**active, "repository": "../outside"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(service.SigningError):
                enroll.inventory_identities([invalid])
        with self.assertRaisesRegex(service.SigningError, "Duplicate"):
            enroll.inventory_identities([active, active])
        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "gh") as gh:
            with self.assertRaisesRegex(service.SigningError, "ID changed"):
                enroll.inspect_repositories([repo()["full_name"]], {repo()["full_name"]: "999"})
            gh.assert_not_called()

    def test_inspection_binds_evidence_to_main_without_authorizing_or_writing(self):
        sha = "a" * 40
        pin = (service.SERVICE_WORKFLOW + enroll.PIN).encode()
        tree = {"tree": [
            {"path": ".github/workflows/build.yml", "type": "blob"},
            {"path": "src/plugin.vcxproj", "type": "blob"},
            {"path": "scripts/build.ps1", "type": "blob"},
            {"path": "README.md", "type": "blob"},
            {"path": "nested", "type": "tree"},
        ]}
        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "get_tree", return_value=tree) as get_tree, \
             patch.object(enroll, "get_content", return_value=pin) as get_content, \
             patch.object(enroll, "gh", return_value={"commit": {"sha": sha}}) as gh:
            report = enroll.inspect_repositories([repo()["full_name"]])[0]
            self.assertFalse(report["authorized"])
            self.assertEqual(report["repository_id"], "123456")
            self.assertEqual(report["main_sha"], sha)
            self.assertEqual(report["build_evidence_paths"],
                             ["scripts/build.ps1", "src/plugin.vcxproj"])
            self.assertEqual(report["workflows"], [{
                "path": ".github/workflows/build.yml", "sha256": enroll.digest(pin),
                "contains_signer_pin": True,
            }])
            gh.assert_called_once_with("repos/miyako/4d-plugin-example/branches/main")
            get_tree.assert_called_once_with(repo()["full_name"], sha)
            get_content.assert_called_once_with(
                repo()["full_name"], ".github/workflows/build.yml", sha, tree)

    def test_inspection_rejects_duplicates_bad_sha_and_truncated_tree(self):
        with self.assertRaisesRegex(service.SigningError, "Duplicate"):
            enroll.inspect_repositories(["miyako/example", "miyako/EXAMPLE"])
        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "gh", return_value={"commit": {"sha": "main"}}):
            with self.assertRaisesRegex(service.SigningError, "invalid main commit"):
                enroll.inspect_repositories([repo()["full_name"]])
        with patch.object(enroll, "gh", return_value={"tree": [], "truncated": True}):
            with self.assertRaisesRegex(service.SigningError, "truncated"):
                enroll.get_tree(repo()["full_name"], "a" * 40)

    def test_explicit_approval_generates_exact_manual_caller(self):
        entry, content = enroll.build_entry(approval(), repo())
        text = content.decode()
        self.assertEqual(entry["files"], ["Example.4DX"])
        self.assertEqual(entry["caller_workflow_ref"],
                         "miyako/4d-plugin-example/" + enroll.WORKFLOW + "@refs/heads/main")
        self.assertIn("run: ./scripts/build-windows.ps1", text)
        self.assertIn("path: |\n            dist/Example.4DX", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn(service.SERVICE_WORKFLOW + enroll.PIN, text)
        self.assertNotIn("secrets:", text)
        self.assertNotIn("releases:", text)

    def test_rejects_unapproved_identity_profile_subject_and_paths(self):
        cases = {
            "repository_id": "999",
            "owner_id": "999",
            "oidc_subject": "repo:other/other:ref:refs/heads/main",
            "subject_evidence": "",
            "qualification_evidence": "",
            "publisher_profile": "other/profile",
            "artifact": "dist/*.exe",
            "build_script": "scripts/a.ps1;echo bad",
        }
        for field, value in cases.items():
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                enroll.build_entry({**approval(), field: value}, repo())

    def test_supports_observed_immutable_subject(self):
        item = approval()
        item["oidc_subject"] = (
            "repo:miyako@1725068/4d-plugin-example@123456:ref:refs/heads/main"
        )
        self.assertEqual(enroll.build_entry(item, repo())[0]["oidc_subject"], item["oidc_subject"])

    def test_multiple_artifacts_preserve_upload_common_root(self):
        item = approval()
        del item["artifact"]
        item["artifacts"] = ["dist/docling.exe", "dist/engine/docling-rs.exe"]
        entry, content = enroll.build_entry(item, repo())
        self.assertEqual(entry["files"], ["docling.exe", "engine/docling-rs.exe"])
        self.assertIn("            dist/docling.exe\n            dist/engine/docling-rs.exe",
                      content.decode())
        item["artifacts"] = ["docling.exe", "engine/docling-rs.exe"]
        self.assertEqual(enroll.build_entry(item, repo())[0]["files"],
                         ["docling.exe", "engine/docling-rs.exe"])
        item["artifacts"] = ["dist/docling.exe", "dist/DOCLING.exe"]
        with self.assertRaisesRegex(service.SigningError, "unique"):
            enroll.build_entry(item, repo())

    def test_existing_callers_require_exact_refs_and_nonpublishing_review(self):
        item = existing_approval()
        entry, content = enroll.build_entry(item, repo())
        self.assertIsNone(content)
        self.assertEqual(entry["files"], ["docling.exe", "engine/docling-rs.exe"])
        self.assertEqual(entry["caller_workflow_ref"],
                         item["repository"] + "/" + item["caller_workflows"][0] + "@refs/heads/main")
        self.assertEqual(entry["additional_caller_workflow_refs"],
                         [item["repository"] + "/" + item["caller_workflows"][1] + "@refs/heads/main"])
        for field, value in (("caller_evidence", ""), ("nonpublishing_workflow", "other.yml"),
                             ("caller_workflows", [".github/workflows/*.yml"]),
                             ("files", ["../escape.exe"])):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                enroll.build_entry({**item, field: value}, repo())

    def test_existing_callers_are_digest_bound_and_never_create_branches(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            original = enroll.POLICY.read_bytes()
            path.write_bytes(original)
            policy = service.load_policy(path)
            pin = (service.SERVICE_WORKFLOW + enroll.PIN).encode()
            contents = {".github/workflows/ci.yml": b"ci " + pin,
                        ".github/workflows/build.yml": b"build " + pin}
            def read_content(name, workflow_path, sha):
                return contents.get(workflow_path)
            def fake_gh(api_path, *args):
                return {"commit": {"sha": "a" * 40}}
            with patch.object(enroll, "get_repo", return_value=repo()), \
                 patch.object(enroll, "gh", side_effect=fake_gh), \
                 patch.object(enroll, "get_content", side_effect=read_content), \
                 patch.object(enroll, "ensure_caller_branch") as branch:
                plan = enroll.make_plan([existing_approval()], policy, original)
                plan = json.loads(enroll.canonical(plan))
                hashes = plan["enrollments"][0]["existing_workflow_sha256"]
                self.assertEqual(hashes[".github/workflows/ci.yml"], enroll.digest(contents[".github/workflows/ci.yml"]))
                contents[".github/workflows/ci.yml"] += b" changed"
                with self.assertRaisesRegex(service.SigningError, "stale"):
                    enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)
                self.assertEqual(path.read_bytes(), original)
                contents[".github/workflows/ci.yml"] = b"ci " + pin
                enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)
                branch.assert_not_called()
                result = path.read_bytes()
                self.assertEqual(enroll.digest(result), plan["result_policy_sha256"])
                enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)
                self.assertEqual(path.read_bytes(), result)
                contents[".github/workflows/build.yml"] = b"wrong pin"
                with self.assertRaisesRegex(service.SigningError, "exact signer pin"):
                    enroll.make_plan([existing_approval()], policy, original)

    def test_shared_fic_has_exact_owner_and_workflow_not_repo_name_authorization(self):
        fic = enroll.fic()
        expression = fic["claimsMatchingExpression"]["value"]
        self.assertIn("claims['repository_owner_id'] eq '1725068'", expression)
        self.assertIn("claims['job_workflow_ref'] eq '" + service.SERVICE_WORKFLOW + enroll.PIN + "'", expression)
        self.assertIn("claims['sub'] matches 'repo:*:ref:refs/heads/main'", expression)
        self.assertNotIn("subject", fic)
        default_subjects = (
            "repo:miyako/docling-4d:ref:refs/heads/main",
            "repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main",
            "repo:miyako/4d-plugin-curl-v3:ref:refs/heads/main",
        )
        def matches(subject, owner_id, workflow_ref):
            return (
                fnmatch.fnmatchcase(subject, "repo:*:ref:refs/heads/main")
                and owner_id == enroll.OWNER_ID
                and workflow_ref == service.SERVICE_WORKFLOW + enroll.PIN
            )

        for subject in default_subjects:
            with self.subTest(subject=subject):
                self.assertTrue(matches(subject, enroll.OWNER_ID, service.SERVICE_WORKFLOW + enroll.PIN))
        for subject, owner, workflow_ref in (
            ("repo:other/docling-4d:ref:refs/heads/main", "999", service.SERVICE_WORKFLOW + enroll.PIN),
            ("repo:miyako/docling-4d:ref:refs/heads/release", "1725068", service.SERVICE_WORKFLOW + enroll.PIN),
            ("repo:miyako/docling-4d:ref:refs/heads/main", "1725068", service.SERVICE_WORKFLOW + "0" * 40),
        ):
            with self.subTest(subject=subject, owner=owner, workflow_ref=workflow_ref):
                self.assertFalse(matches(subject, owner, workflow_ref))

    def test_plan_refuses_existing_workflow_or_missing_script(self):
        policy = {"repositories": []}
        def fake_gh(path, *args):
            return {"commit": {"sha": "a" * 40}}
        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "gh", side_effect=fake_gh):
            with patch.object(enroll, "get_content", side_effect=[None]):
                with self.assertRaisesRegex(service.SigningError, "script is missing"):
                    enroll.make_plan([approval()], policy, b"policy")
            with patch.object(enroll, "get_content", side_effect=[b"script", b"existing"]):
                with self.assertRaisesRegex(service.SigningError, "refusing to overwrite"):
                    enroll.make_plan([approval()], policy, b"policy")

    def test_apply_requires_matching_approval_and_rechecks_live_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            original = enroll.POLICY.read_bytes()
            path.write_bytes(original)
            policy = service.load_policy(path)
            entry, content = enroll.build_entry(approval(), repo())
            updated = copy.deepcopy(policy)
            updated["repositories"].append(entry)
            plan = {"version": 1, "policy_sha256": enroll.digest(original),
                    "result_policy_sha256": enroll.digest(enroll.policy_content(updated)),
                    "central_workflow_ref": service.SERVICE_WORKFLOW + enroll.PIN,
                    "enrollments": [{"approval": approval(), "entry": entry, "main_sha": "a" * 40,
                                     "workflow_sha256": enroll.digest(content), "workflow_exists": False}]}
            with patch.object(enroll, "make_plan", return_value=plan), \
                 patch.object(enroll, "ensure_caller_branch") as branch:
                with self.assertRaisesRegex(service.SigningError, "digest"):
                    enroll.apply(plan, "0" * 64, path)
                self.assertEqual(path.read_bytes(), original)
                enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)
                branch.assert_called_once()
                updated = json.loads(path.read_text())
                self.assertEqual(updated["repositories"][:-1], policy["repositories"])
                self.assertEqual(updated["repositories"][-1], entry)
                enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)
                self.assertEqual(branch.call_count, 2)
            stale = copy.deepcopy(plan)
            stale["enrollments"][0]["main_sha"] = "b" * 40
            with patch.object(enroll, "make_plan", return_value=stale):
                with self.assertRaisesRegex(service.SigningError, "stale"):
                    enroll.apply(plan, enroll.digest(enroll.canonical(plan)), path)

    def test_existing_unmodified_enrollment_branch_is_idempotent(self):
        entry, content = enroll.build_entry(approval(), repo())
        item = {"approval": approval(), "entry": entry, "main_sha": "a" * 40,
                "workflow_sha256": enroll.digest(content), "workflow_exists": False}
        name = enroll.BRANCH_PREFIX + enroll.digest(("a" * 40 + item["workflow_sha256"]).encode())[:16]
        tree_before = {"tree": [{"path": "other", "mode": "100644", "type": "blob", "sha": "x"}]}
        tree_after = {"tree": tree_before["tree"] + [
            {"path": enroll.WORKFLOW, "mode": "100644", "type": "blob", "sha": "y"}]}
        def fake_gh(path, method="GET", body=None):
            if path.endswith("/branches/main"):
                return {"commit": {"sha": "a" * 40}}
            if "matching-refs" in path:
                return [{"ref": "refs/heads/" + name, "object": {"sha": "b" * 40}}]
            if "git/commits" in path:
                return {"parents": [{"sha": "a" * 40}]}
            if "git/trees/" + "a" * 40 in path:
                return tree_before
            if "git/trees/" + "b" * 40 in path:
                return tree_after
            self.fail(f"Unexpected mutation: {method} {path}")
        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "gh", side_effect=fake_gh), \
             patch.object(enroll, "get_content", return_value=content):
            enroll.ensure_caller_branch(item)
            tree_after["tree"].append({"path": "unrelated", "mode": "100644", "type": "blob", "sha": "z"})
            with self.assertRaisesRegex(service.SigningError, "unexpected changes"):
                enroll.ensure_caller_branch(item)

    def test_creates_only_expected_branch_and_workflow(self):
        entry, content = enroll.build_entry(approval(), repo())
        item = {"approval": approval(), "entry": entry, "main_sha": "a" * 40,
                "workflow_sha256": enroll.digest(content), "workflow_exists": False}
        calls = []

        def fake_gh(path, method="GET", body=None):
            calls.append((path, method, body))
            if path.endswith("/branches/main"):
                return {"commit": {"sha": "a" * 40}}
            if "matching-refs" in path:
                return []
            return {}

        with patch.object(enroll, "get_repo", return_value=repo()), \
             patch.object(enroll, "gh", side_effect=fake_gh):
            enroll.ensure_caller_branch(item)
        writes = [call for call in calls if call[1] != "GET"]
        self.assertEqual([call[1] for call in writes], ["POST", "PUT"])
        self.assertTrue(writes[0][2]["ref"].startswith("refs/heads/" + enroll.BRANCH_PREFIX))
        self.assertEqual(writes[0][2]["sha"], "a" * 40)
        self.assertTrue(writes[1][0].endswith("/contents/" + enroll.WORKFLOW))
        self.assertNotEqual(writes[1][2]["branch"], "main")


if __name__ == "__main__":
    unittest.main()
