import base64
import io
import json
import os
import re
import tempfile
import textwrap
import urllib.error
import urllib.request
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import signing_service as service


WORKFLOW_SHA = "1" * 40
REPOSITORY = "miyako/shadow"
CALLER_WORKFLOW = (
    "miyako/shadow/.github/workflows/windows-signing.yml@refs/heads/main"
)
BUILD_WORKFLOW = "miyako/shadow/.github/workflows/build.yml@refs/heads/main"


def test_policy():
    return {
        "schema_version": 1,
        "enabled": True,
        "federation_mode": "flexible-fic-preview",
        "service_repository": service.SERVICE_REPOSITORY,
        "service_repository_id": "1492237873",
        "service_owner_id": "1725068",
        "limits": {
            "archive_bytes": 100000,
            "expanded_bytes": 100000,
            "file_count": 8,
            "file_bytes": 100000,
        },
        "azure": {},
        "repositories": [
            {
                "repository": REPOSITORY,
                "repository_id": "1463546635",
                "owner_id": "1725068",
                "caller_workflow_ref": CALLER_WORKFLOW,
                "oidc_subject": (
                    "repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main"
                ),
                "ref": "refs/heads/main",
                "event": "workflow_dispatch",
                "files": ["dist/Plugin.4DX"],
            }
        ],
    }


def docling_entry():
    return {
        "repository": "miyako/docling-4d",
        "repository_id": "1484596653",
        "owner_id": "1725068",
        "caller_workflow_ref": "miyako/docling-4d/.github/workflows/ci.yml@refs/heads/main",
        "additional_caller_workflow_refs": [
            "miyako/docling-4d/.github/workflows/build.yml@refs/heads/main"
        ],
        "oidc_subject": "repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main",
        "ref": "refs/heads/main",
        "event": "workflow_dispatch",
        "files": ["docling.exe", "engine/docling-rs.exe"],
    }


def test_context():
    return {
        "repository": REPOSITORY,
        "repository_id": "1463546635",
        "repository_owner_id": "1725068",
        "workflow_ref": CALLER_WORKFLOW,
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "run_id": "12345",
        "run_attempt": "1",
        "sha": "2" * 40,
        "service_workflow_sha": WORKFLOW_SHA,
        "policy_sha": "3" * 40,
    }


def test_claims():
    return {
        "iss": "https://token.actions.githubusercontent.com",
        "repository": REPOSITORY,
        "repository_id": "1463546635",
        "repository_owner_id": "1725068",
        "workflow_ref": CALLER_WORKFLOW,
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "sub": "repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main",
        "run_id": "12345",
        "run_attempt": "1",
        "aud": "api://AzureADTokenExchange",
        "job_workflow_ref": service.SERVICE_WORKFLOW + WORKFLOW_SHA,
        "job_workflow_sha": WORKFLOW_SHA,
    }


def minimal_pe():
    header = bytearray(68)
    header[:2] = b"MZ"
    header[0x3C:0x40] = (64).to_bytes(4, "little")
    header[64:68] = b"PE\0\0"
    return bytes(header)


MSIX_PUBLISHER = (
    "CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, "
    "L=渋谷区, S=Tokyo-to, C=JP"
)


def msix_limits():
    return {**test_policy()["limits"], "file_bytes": 1000000,
            "expanded_bytes": 1000000, "archive_bytes": 1000000}


def msix_package(publisher=MSIX_PUBLISHER, extra=None, omit=None, doctype=False):
    manifest = (
        ('<!DOCTYPE Package [<!ENTITY x "y">]>' if doctype else "")
        + '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
        + f'<Identity Name="Test.App" Publisher="{publisher}" Version="1.0.0.0" '
        + 'ProcessorArchitecture="x64"/></Package>'
    )
    entries = {
        "AppxManifest.xml": manifest.encode("utf-8"),
        "AppxBlockMap.xml": b"<BlockMap/>",
        "[Content_Types].xml": b"<Types/>",
        "App.exe": minimal_pe(),
        **(extra or {}),
    }
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as package:
        for name, value in entries.items():
            if name != omit:
                package.writestr(name, value)
    return data.getvalue()


_DEFAULT_MEMBER = object()


def msix_bundle(publisher=MSIX_PUBLISHER, member=_DEFAULT_MEMBER):
    manifest = (
        '<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle" SchemaVersion="5.0">'
        f'<Identity Name="Test.App" Publisher="{publisher}" Version="1.0.0.0"/></Bundle>'
    )
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as bundle:
        bundle.writestr("AppxMetadata/AppxBundleManifest.xml", manifest.encode("utf-8"))
        bundle.writestr("AppxBlockMap.xml", b"<BlockMap/>")
        bundle.writestr("[Content_Types].xml", b"<Types/>")
        if member is _DEFAULT_MEMBER:
            member = msix_package()
        if member is not None:
            bundle.writestr("App_1.0.0.0_x64.msix", member)
    return data.getvalue()


class SigningServiceTests(unittest.TestCase):
    def test_no_oidc_preflight_gates_signing_on_exact_caller(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "sign-windows.yml").read_text()
        preflight = workflow.split("  preflight:\n", 1)[1].split("\n  sign:\n", 1)[0]
        self.assertNotIn("id-token:", preflight)
        self.assertNotIn("uses:", preflight)
        self.assertIn("  sign:\n    needs: preflight\n", workflow)
        policy_step = preflight.split(
            "- name: Check caller against central policy without OIDC", 1)[1]
        code = policy_step.split("          python3 - <<'PY'\n", 1)[1].rsplit(
            "          PY", 1)[0]
        code = textwrap.dedent(code)
        environment = {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REPOSITORY_ID": "1463546635",
            "GITHUB_REPOSITORY_OWNER_ID": "1725068",
            "CALLER_WORKFLOW_REF": CALLER_WORKFLOW,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "ARTIFACT_SUFFIX": "",
        }

        def run_preflight(policy, caller):
            payload = json.dumps({
                "encoding": "base64",
                "content": base64.b64encode(json.dumps(policy).encode()).decode(),
            }).encode()
            with patch.dict(os.environ, caller, clear=True):
                opener = Mock()
                opener.open.return_value = io.BytesIO(payload)
                with patch("urllib.request.build_opener", return_value=opener):
                    exec(compile(code, "<workflow preflight>", "exec"), {})

        policy = test_policy()
        policy["repositories"][0]["additional_caller_workflow_refs"] = [BUILD_WORKFLOW]
        mapped = "miyako/shadow/.github/workflows/setup.yml@refs/heads/main"
        policy["repositories"][0]["caller_file_sets"] = {mapped: ["setup.exe"]}
        run_preflight(policy, environment)
        run_preflight(policy, {**environment, "CALLER_WORKFLOW_REF": BUILD_WORKFLOW})
        run_preflight(policy, {**environment, "CALLER_WORKFLOW_REF": mapped})
        for field, value in (
            ("GITHUB_REPOSITORY", "miyako/other"),
            ("GITHUB_REPOSITORY_ID", "9"),
            ("GITHUB_REPOSITORY_OWNER_ID", "9"),
            ("CALLER_WORKFLOW_REF", "miyako/shadow/.github/workflows/other.yml@refs/heads/main"),
            ("GITHUB_REF", "refs/heads/other"),
            ("GITHUB_EVENT_NAME", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(SystemExit):
                run_preflight(policy, {**environment, field: value})
        policy["repositories"][0]["caller_file_sets"] = {
            "miyako/shadow/.github/workflows/*.yml@refs/heads/main": ["setup.exe"]
        }
        with self.assertRaises(SystemExit):
            run_preflight(policy, environment)
        policy["repositories"] = []
        with self.assertRaises(SystemExit):
            run_preflight(policy, environment)

        policy = test_policy()
        entry = policy["repositories"][0]
        entry["files"] = ["arm64/Plugin.4DX", "x64/Plugin.4DX"]
        entry["artifact_suffix_file_sets"] = {
            "arm64": ["arm64/Plugin.4DX"],
            "x64": ["x64/Plugin.4DX"],
        }
        run_preflight(policy, {**environment, "ARTIFACT_SUFFIX": "x64"})
        for suffix in ("", "unknown", "bad/Suffix"):
            with self.subTest(suffix=suffix), self.assertRaises(SystemExit):
                run_preflight(policy, {**environment, "ARTIFACT_SUFFIX": suffix})
        entry["artifact_suffix_file_sets"]["x64"] = ["../outside.exe"]
        with self.assertRaises(SystemExit):
            run_preflight(policy, {**environment, "ARTIFACT_SUFFIX": "x64"})

    def test_policy_accepts_alternate_oidc_subject_formats(self):
        policy = test_policy()
        entry = policy["repositories"][0]
        entry.pop("oidc_subject")
        entry["oidc_subjects"] = [
            "repo:miyako/shadow:ref:refs/heads/main",
            "repo:miyako@1725068/shadow@1463546635:ref:refs/heads/main",
        ]
        claims, context = test_claims(), test_context()
        service.validate_identity(policy, claims, context)
        claims["sub"] = "repo:miyako/shadow:ref:refs/heads/main"
        service.validate_identity(policy, claims, context)
        claims["sub"] = "repo:miyako/other:ref:refs/heads/main"
        with self.assertRaises(service.SigningError):
            service.validate_identity(policy, claims, context)
        entry["oidc_subjects"] = [
            "repo:miyako/shadow:ref:refs/heads/main",
            "repo:miyako/shadow:ref:refs/heads/main",
        ]
        with self.assertRaises(service.SigningError):
            service.policy_repository(policy, REPOSITORY)
        entry["oidc_subjects"] = []
        with self.assertRaises(service.SigningError):
            service.policy_repository(policy, REPOSITORY)

    def test_incomplete_entry_names_the_missing_keys(self):
        policy = test_policy()
        policy["repositories"][0].pop("caller_workflow_ref")
        with self.assertRaisesRegex(service.SigningError,
                                    "incomplete: missing caller_workflow_ref"):
            service.policy_repository(policy, REPOSITORY)

    def test_oidc_job_actions_use_immutable_pins_and_fixed_source(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "sign-windows.yml").read_text()
        sign = workflow.split("\n  sign:\n", 1)[1]
        actions = re.findall(r"^\s+- uses: ([^\s#]+)", sign, flags=re.MULTILINE)
        self.assertTrue(actions)
        for action in actions:
            with self.subTest(action=action):
                self.assertRegex(action, r"^[^@\s]+@[0-9a-f]{40}$")
        self.assertEqual(sign.count("repository: miyako/4d-windows-signing"), 2)

    def test_artifact_signing_does_not_pass_an_eku_selector(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "sign-windows.yml").read_text()
        signing = workflow.split("      - name: Sign approved files", 1)[1].split(
            "\n      - name:", 1
        )[0]
        self.assertIn("uses: Azure/artifact-signing-action@", signing)
        self.assertNotRegex(signing, r"(?m)^\s+enhanced-key-usage:")
        self.assertNotRegex(signing, r"(?i)(?:^|\s)/u(?:\s|$)")
        self.assertIn("./signing-service/scripts/Verify-Signatures.ps1", workflow)

    def test_exact_shadow_policy_and_reusable_workflow_are_accepted(self):
        entry = service.validate_identity(test_policy(), test_claims(), test_context())
        self.assertEqual(entry["repository_id"], "1463546635")

    def test_disabled_signing_fails_closed(self):
        policy = test_policy()
        policy["enabled"] = False
        with self.assertRaisesRegex(service.SigningError, "disabled"):
            service.validate_identity(policy, test_claims(), test_context())

    def test_rejects_changed_immutable_repository_id(self):
        claims = test_claims()
        claims["repository_id"] = "9"
        with self.assertRaisesRegex(service.SigningError, "repository_id"):
            service.validate_identity(test_policy(), claims, test_context())

    def test_rejects_environment_and_wrong_branch_subjects(self):
        for subject in (
            "repo:miyako@1725068/shadow@1463546635:environment:windows-signing",
            "repo:miyako@1725068/shadow@1463546635:ref:refs/heads/other",
        ):
            with self.subTest(subject=subject):
                claims = test_claims()
                claims["sub"] = subject
                with self.assertRaisesRegex(service.SigningError, "'sub'"):
                    service.validate_identity(test_policy(), claims, test_context())

    def test_rejects_unapproved_caller_workflow(self):
        claims = test_claims()
        claims["workflow_ref"] = "miyako/shadow/.github/workflows/other.yml@refs/heads/main"
        with self.assertRaisesRegex(service.SigningError, "workflow_ref"):
            service.validate_identity(test_policy(), claims, test_context())

    def test_exact_additional_caller_preserves_existing_caller_restrictions(self):
        policy = test_policy()
        policy["repositories"][0]["additional_caller_workflow_refs"] = [BUILD_WORKFLOW]
        service.validate_identity(policy, test_claims(), test_context())
        claims, context = test_claims(), test_context()
        claims["workflow_ref"] = context["workflow_ref"] = BUILD_WORKFLOW
        service.validate_identity(policy, claims, context)
        for field, value in (
            ("workflow_ref", "miyako/shadow/.github/workflows/other.yml@refs/heads/main"),
            ("ref", "refs/heads/feature"),
            ("event_name", "push"),
            ("repository_id", "9"),
            ("repository_owner_id", "9"),
        ):
            with self.subTest(field=field):
                bad_claims, bad_context = claims.copy(), context.copy()
                bad_claims[field] = value
                if field in bad_context:
                    bad_context[field] = value
                with self.assertRaises(service.SigningError):
                    service.validate_identity(policy, bad_claims, bad_context)
        with self.assertRaisesRegex(service.SigningError, "workflow_ref"):
            service.validate_identity(policy, claims, test_context())

    def test_rejects_invalid_additional_workflow_refs(self):
        for refs in (
            "not-a-list",
            [CALLER_WORKFLOW],
            ["miyako/shadow/.github/workflows/*.yml@refs/heads/main"],
            ["miyako/shadow/.github/workflows/build.yml@refs/heads/other"],
            ["miyako/other/.github/workflows/build.yml@refs/heads/main"],
            [BUILD_WORKFLOW, BUILD_WORKFLOW],
        ):
            with self.subTest(refs=refs):
                policy = test_policy()
                policy["repositories"][0]["additional_caller_workflow_refs"] = refs
                with self.assertRaises(service.SigningError):
                    service.policy_repository(policy, REPOSITORY)

    def test_rejects_invalid_caller_file_sets(self):
        for mapping in (
            [],
            {CALLER_WORKFLOW: ["setup.exe"]},
            {BUILD_WORKFLOW: ["setup.exe"]},
            {"miyako/shadow/.github/workflows/*.yml@refs/heads/main": ["setup.exe"]},
            {"miyako/shadow/.github/workflows/setup.yml@refs/heads/other": ["setup.exe"]},
            {"miyako/other/.github/workflows/setup.yml@refs/heads/main": ["setup.exe"]},
            {"miyako/shadow/.github/workflows/setup.yml@refs/heads/main": []},
            {"miyako/shadow/.github/workflows/setup.yml@refs/heads/main": ["*.exe"]},
            {"miyako/shadow/.github/workflows/setup.yml@refs/heads/main": ["A.exe", "a.exe"]},
        ):
            with self.subTest(mapping=mapping):
                policy = test_policy()
                policy["repositories"][0]["additional_caller_workflow_refs"] = [BUILD_WORKFLOW]
                policy["repositories"][0]["caller_file_sets"] = mapping
                with self.assertRaises(service.SigningError):
                    service.policy_repository(policy, REPOSITORY)

    def test_removing_shadow_from_central_policy_revokes_signing(self):
        policy = test_policy()
        policy["repositories"] = []
        with self.assertRaisesRegex(service.SigningError, "not explicitly allowlisted"):
            service.validate_identity(policy, test_claims(), test_context())

    def test_rejects_non_sha_central_workflow_reference(self):
        claims = test_claims()
        claims["job_workflow_ref"] = service.SERVICE_WORKFLOW + "refs/heads/main"
        with self.assertRaisesRegex(service.SigningError, "full commit SHA"):
            service.validate_identity(test_policy(), claims, test_context())

    def test_rejects_mismatched_central_workflow_sha(self):
        claims = test_claims()
        claims["job_workflow_sha"] = "2" * 40
        with self.assertRaisesRegex(service.SigningError, "do not match"):
            service.validate_identity(test_policy(), claims, test_context())

    def test_rejects_unsafe_and_non_exact_policy_paths(self):
        for value in (
            "../Plugin.exe", "/Plugin.exe", "C:/Plugin.exe", ".", "dist/CON.exe",
            "dist/file:stream.exe", "dist/file,name.exe",
        ):
            with self.subTest(value=value), self.assertRaises(service.SigningError):
                service.safe_relative_path(value)

    def test_extracts_only_exact_pe_file_and_returns_original_hash(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("dist/Plugin.4DX", minimal_pe())
        with tempfile.TemporaryDirectory() as temporary:
            hashes = service.extract_exact_files(
                archive.getvalue(),
                ["dist/Plugin.4DX"],
                Path(temporary),
                test_policy()["limits"],
            )
            self.assertEqual(hashes["dist/Plugin.4DX"], service.sha256(minimal_pe()))

    def test_rejects_unapproved_archive_entries(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("dist/Plugin.4DX", minimal_pe())
            bundle.writestr("payload.ps1", b"untrusted")
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(service.SigningError, "not approved"):
                service.extract_exact_files(
                    archive.getvalue(),
                    ["dist/Plugin.4DX"],
                    Path(temporary),
                    test_policy()["limits"],
                )

    def test_rejects_non_pe_files(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("dist/Plugin.4DX", b"not a PE file")
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(service.SigningError, "valid PE"):
                service.extract_exact_files(
                    archive.getvalue(),
                    ["dist/Plugin.4DX"],
                    Path(temporary),
                    test_policy()["limits"],
                )

    def test_strips_api_bearer_token_on_cross_host_redirect(self):
        request = urllib.request.Request(
            "https://api.github.com/artifact",
            headers={"Authorization": "Bearer do-not-forward"},
        )
        redirected = service.StripCrossHostAuthorization().redirect_request(
            request, None, 302, "Found", {}, "https://artifact-storage.example/file"
        )
        self.assertNotIn("Authorization", redirected.headers)

    def test_rejects_http_redirect(self):
        request = urllib.request.Request("https://api.github.com/artifact")
        with self.assertRaises(urllib.error.HTTPError):
            service.StripCrossHostAuthorization().redirect_request(
                request, None, 302, "Found", {}, "http://example.test/file"
            )

    def test_checked_in_policy_preserves_shadow_pdf_printer_and_docling(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        self.assertIs(policy["enabled"], True)
        self.assertEqual(policy["federation_mode"], "flexible-fic-preview")
        entry = service.policy_repository(policy, REPOSITORY)
        self.assertEqual(entry["repository_id"], "1463546635")
        self.assertEqual(entry["owner_id"], "1725068")
        self.assertEqual(entry["caller_workflow_ref"], CALLER_WORKFLOW)
        self.assertEqual(entry["additional_caller_workflow_refs"], [BUILD_WORKFLOW])
        self.assertEqual(entry["oidc_subject"], test_claims()["sub"])
        self.assertEqual(entry["ref"], "refs/heads/main")
        self.assertEqual(entry["event"], "workflow_dispatch")
        self.assertEqual(entry["files"], ["shadow-cli.exe"])
        self.assertEqual(
            policy["azure"]["tenant_id"],
            "6ca416f0-3212-4a05-90a8-6e37f458bd72",
        )
        self.assertEqual(
            policy["azure"]["client_id"],
            "baeb21d6-c3d2-4f82-a2bc-7bb81e5ce6f4",
        )
        self.assertEqual(
            policy["azure"]["subscription_id"],
            "137e397b-ee4b-4586-b8f5-9562c2fb55a1",
        )
        self.assertEqual(
            policy["azure"]["profile_eku"],
            "1.3.6.1.4.1.311.97.463203905.194164305.189419576.777365369",
        )
        self.assertEqual(
            policy["azure"]["expected_subject"],
            "CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, "
            "L=渋谷区, S=Tokyo-to, C=JP",
        )
        expected_root = "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270"
        self.assertEqual(policy["azure"]["signer_root_sha256"], [expected_root])
        self.assertEqual(policy["azure"]["timestamp_root_sha256"], [expected_root])
        service.validate_azure_ids(policy["azure"])
        service.validate_certificate_policy(policy["azure"])
        policy["azure"]["signer_root_sha256"] = []
        with self.assertRaisesRegex(service.SigningError, "signer_root_sha256"):
            service.validate_certificate_policy(policy["azure"])
        with self.assertRaisesRegex(service.SigningError, "not explicitly allowlisted"):
            service.policy_repository(policy, "miyako/unapproved")
        docling = service.policy_repository(policy, "miyako/docling-4d")
        self.assertEqual(docling, docling_entry())
        pdf_printer = service.policy_repository(policy, "miyako/4d-pdf-printer")
        self.assertEqual(pdf_printer["repository_id"], "1436676651")
        self.assertEqual(pdf_printer["files"], ["GenericPrintToPDF.msixbundle"])
        openid = service.policy_repository(policy, "miyako/openid")
        self.assertEqual(openid["repository_id"], "1454174084")
        self.assertEqual(openid["files"], ["oidc-cli.exe"])

    def test_docling_policy_checks_both_callers_and_immutable_identity(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/docling-4d")
        self.assertEqual(entry["files"], ["docling.exe", "engine/docling-rs.exe"])
        self.assertEqual(entry["repository_id"], "1484596653")
        self.assertEqual(entry["owner_id"], "1725068")
        self.assertEqual(entry["oidc_subject"],
                         "repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main")
        refs = [
            "miyako/docling-4d/.github/workflows/ci.yml@refs/heads/main",
            "miyako/docling-4d/.github/workflows/build.yml@refs/heads/main",
        ]
        self.assertEqual([entry["caller_workflow_ref"], *entry["additional_caller_workflow_refs"]], refs)
        for ref in refs:
            claims, context = test_claims(), test_context()
            for value in (claims, context):
                value.update(repository="miyako/docling-4d", repository_id="1484596653",
                             repository_owner_id="1725068", workflow_ref=ref)
            claims["sub"] = entry["oidc_subject"]
            service.validate_identity(policy, claims, context)
            for field, wrong in (("sub", "repo:miyako/docling-4d:ref:refs/heads/main"),
                                 ("repository_id", "1"),
                                 ("workflow_ref", "miyako/docling-4d/.github/workflows/other.yml@refs/heads/main")):
                invalid = {**claims, field: wrong}
                with self.subTest(ref=ref, field=field), self.assertRaises(service.SigningError):
                    service.validate_identity(policy, invalid, context)

    def test_openid_policy_checks_both_callers_and_immutable_identity(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/openid")
        self.assertEqual(entry["files"], ["oidc-cli.exe"])
        self.assertEqual(entry["repository_id"], "1454174084")
        self.assertEqual(entry["owner_id"], "1725068")
        self.assertEqual(entry["oidc_subject"],
                         "repo:miyako@1725068/openid@1454174084:ref:refs/heads/main")
        refs = [
            "miyako/openid/.github/workflows/windows-signing.yml@refs/heads/main",
            "miyako/openid/.github/workflows/publish.yml@refs/heads/main",
        ]
        self.assertEqual([entry["caller_workflow_ref"], *entry["additional_caller_workflow_refs"]], refs)
        for ref in refs:
            claims, context = test_claims(), test_context()
            for value in (claims, context):
                value.update(repository="miyako/openid", repository_id="1454174084",
                             repository_owner_id="1725068", workflow_ref=ref)
            claims["sub"] = entry["oidc_subject"]
            service.validate_identity(policy, claims, context)
            for field, wrong in (("sub", "repo:miyako/openid:ref:refs/heads/main"),
                                 ("repository_id", "1"),
                                 ("workflow_ref", "miyako/openid/.github/workflows/other.yml@refs/heads/main")):
                invalid = {**claims, field: wrong}
                with self.subTest(ref=ref, field=field), self.assertRaises(service.SigningError):
                    service.validate_identity(policy, invalid, context)

    def test_curl_policy_accepts_only_observed_subject_and_exact_caller_identity(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/4d-plugin-curl-v3")
        self.assertEqual(entry["files"], ["cURL.4DX"])
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/4d-plugin-curl-v3", repository_id="353384057",
                         repository_owner_id="1725068",
                         workflow_ref="miyako/4d-plugin-curl-v3/.github/workflows/release.yml@refs/heads/main")
        claims["sub"] = "repo:miyako/4d-plugin-curl-v3:ref:refs/heads/main"
        service.validate_identity(policy, claims, context)
        for field, wrong in (
            ("sub", "repo:miyako@1725068/4d-plugin-curl-v3@353384057:ref:refs/heads/main"),
            ("repository_id", "1"),
            ("repository_owner_id", "1"),
            ("workflow_ref", "miyako/4d-plugin-curl-v3/.github/workflows/build.yml@refs/heads/main"),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_cld2_policy_accepts_only_observed_subject_and_exact_callers(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/4d-plugin-CLD2")
        self.assertEqual(entry["files"], ["CLD2.4DX"])
        claims, context = test_claims(), test_context()
        refs = [
            "miyako/4d-plugin-CLD2/.github/workflows/windows-signing-canary.yml@refs/heads/main",
            "miyako/4d-plugin-CLD2/.github/workflows/release.yml@refs/heads/main",
        ]
        self.assertEqual([entry["caller_workflow_ref"], *entry["additional_caller_workflow_refs"]], refs)
        for ref in refs:
            for value in (claims, context):
                value.update(repository="miyako/4d-plugin-CLD2", repository_id="1341110594",
                             repository_owner_id="1725068", workflow_ref=ref)
            claims["sub"] = "repo:miyako@1725068/4d-plugin-CLD2@1341110594:ref:refs/heads/main"
            service.validate_identity(policy, claims, context)
            for field, wrong in (
                ("sub", "repo:miyako/4d-plugin-CLD2:ref:refs/heads/main"),
                ("repository_id", "1"),
                ("repository_owner_id", "1"),
                ("workflow_ref", "miyako/4d-plugin-CLD2/.github/workflows/other.yml@refs/heads/main"),
                ("ref", "refs/heads/other"),
                ("event_name", "push"),
            ):
                with self.subTest(ref=ref, field=field), self.assertRaises(service.SigningError):
                    service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_4d_chart_policy_accepts_only_observed_subject_and_exact_callers(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/4d-plugin-4D-Chart")
        self.assertEqual(entry["files"], ["Chart.4DX"])
        claims, context = test_claims(), test_context()
        refs = [
            "miyako/4d-plugin-4D-Chart/.github/workflows/windows-signing-verifier.yml@refs/heads/main",
            "miyako/4d-plugin-4D-Chart/.github/workflows/release.yml@refs/heads/main",
        ]
        self.assertEqual([entry["caller_workflow_ref"], *entry["additional_caller_workflow_refs"]], refs)
        for ref in refs:
            for value in (claims, context):
                value.update(repository="miyako/4d-plugin-4D-Chart", repository_id="1502192815",
                             repository_owner_id="1725068", workflow_ref=ref)
            claims["sub"] = "repo:miyako@1725068/4d-plugin-4D-Chart@1502192815:ref:refs/heads/main"
            service.validate_identity(policy, claims, context)
            for field, wrong in (
                ("sub", "repo:miyako/4d-plugin-4D-Chart:ref:refs/heads/main"),
                ("repository_id", "1"),
                ("repository_owner_id", "1"),
                ("workflow_ref", "miyako/4d-plugin-4D-Chart/.github/workflows/test.yml@refs/heads/main"),
                ("ref", "refs/heads/other"),
                ("event_name", "push"),
            ):
                with self.subTest(ref=ref, field=field), self.assertRaises(service.SigningError):
                    service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_4d_draw_policy_accepts_only_exact_subject_and_release_caller(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/4d-plugin-4D-Draw")
        self.assertEqual(entry["files"], ["Draw.4DX"])
        self.assertNotIn("additional_caller_workflow_refs", entry)
        ref = "miyako/4d-plugin-4D-Draw/.github/workflows/release.yml@refs/heads/main"
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/4d-plugin-4D-Draw", repository_id="1506908655",
                         repository_owner_id="1725068", workflow_ref=ref)
        claims["sub"] = "repo:miyako@1725068/4d-plugin-4D-Draw@1506908655:ref:refs/heads/main"
        service.validate_identity(policy, claims, context)
        for field, wrong in (
            ("sub", "repo:miyako/4d-plugin-4D-Draw:ref:refs/heads/main"),
            ("repository_id", "1"),
            ("repository_owner_id", "1"),
            ("workflow_ref", "miyako/4d-plugin-4D-Draw/.github/workflows/test.yml@refs/heads/main"),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_4d_write_policy_accepts_only_exact_subject_and_release_caller(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/4d-plugin-4D-Write")
        self.assertEqual(entry["files"], ["Write.4DX"])
        self.assertNotIn("additional_caller_workflow_refs", entry)
        ref = "miyako/4d-plugin-4D-Write/.github/workflows/release.yml@refs/heads/main"
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/4d-plugin-4D-Write", repository_id="1508334688",
                         repository_owner_id="1725068", workflow_ref=ref)
        claims["sub"] = "repo:miyako@1725068/4d-plugin-4D-Write@1508334688:ref:refs/heads/main"
        service.validate_identity(policy, claims, context)
        for field, wrong in (
            ("sub", "repo:miyako/4d-plugin-4D-Write:ref:refs/heads/main"),
            ("repository_id", "1"),
            ("repository_owner_id", "1"),
            ("workflow_ref", "miyako/4d-plugin-4D-Write/.github/workflows/test.yml@refs/heads/main"),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_fixerupper_policy_accepts_only_exact_release_identity(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/fixerupper-cli")
        self.assertEqual(entry["files"], ["fixerupper.exe"])
        self.assertNotIn("additional_caller_workflow_refs", entry)
        self.assertNotIn("caller_file_sets", entry)
        ref = "miyako/fixerupper-cli/.github/workflows/release.yml@refs/heads/main"
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/fixerupper-cli", repository_id="1511217253",
                         repository_owner_id="1725068", workflow_ref=ref)
        claims["sub"] = "repo:miyako@1725068/fixerupper-cli@1511217253:ref:refs/heads/main"
        service.validate_identity(policy, claims, context)
        for field, wrong in (
            ("sub", "repo:miyako/fixerupper-cli:ref:refs/heads/main"),
            ("repository_id", "1"),
            ("repository_owner_id", "1"),
            ("workflow_ref", "miyako/fixerupper-cli/.github/workflows/test.yml@refs/heads/main"),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong}, context)

    def test_docling_artifact_must_match_run_attempt_sha_and_digest(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        ref = "miyako/docling-4d/.github/workflows/ci.yml@refs/heads/main"
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/docling-4d", repository_id="1484596653",
                         repository_owner_id="1725068", workflow_ref=ref)
        claims["sub"] = "repo:miyako@1725068/docling-4d@1484596653:ref:refs/heads/main"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("docling.exe", minimal_pe())
            bundle.writestr("engine/docling-rs.exe", minimal_pe())
        payload = archive.getvalue()
        digest = service.sha256(payload)
        run = {"id": 12345, "run_attempt": 1, "head_sha": context["sha"],
               "repository": {"id": 1484596653}}
        artifact = {"id": 42, "expired": False, "name": "windows-unsigned-12345-1",
                    "digest": "sha256:" + digest,
                    "workflow_run": {"id": 12345, "head_sha": context["sha"]}}
        env = {"GITHUB_API_URL": "https://api.github.com", "GITHUB_TOKEN": "test",
               "INPUT_UNSIGNED_ARTIFACT_ID": "42", "INPUT_UNSIGNED_ARTIFACT_DIGEST": digest}

        def execute(work, run_data, artifact_data, reject=False):
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(service, "github_context", return_value=context), \
                 patch.object(service, "request_oidc_token", return_value="token"), \
                 patch.object(service, "decode_jwt_claims", return_value=claims), \
                 patch.object(service, "load_policy", return_value=policy), \
                 patch.object(service, "api_json", side_effect=[run_data, artifact_data]), \
                 patch.object(service, "download_archive", return_value=payload) as download:
                if reject:
                    download.side_effect = AssertionError("Rejected artifact was downloaded")
                service.prepare(Path("test-policy"), work)
                return download

        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary) / "work"
            execute(work, run, artifact).assert_called_once()
            evidence = json.loads((work / "evidence.json").read_text())
            self.assertEqual(evidence["source"]["commit"], context["sha"])
            self.assertEqual([item["path"] for item in evidence["files"]],
                             ["docling.exe", "engine/docling-rs.exe"])
            bad_cases = [
                ({**run, "run_attempt": 2}, artifact),
                ({**run, "head_sha": "f" * 40}, artifact),
                (run, {**artifact, "name": "windows-unsigned-12345-2"}),
                (run, {**artifact, "digest": "sha256:" + "f" * 64}),
                (run, {**artifact, "workflow_run": {"id": 12345, "head_sha": "f" * 40}}),
                (run, {**artifact, "workflow_run": {"id": 99999, "head_sha": context["sha"]}}),
            ]
            for bad_run, bad_artifact in bad_cases:
                with self.subTest(run=bad_run, artifact=bad_artifact), \
                     self.assertRaises(service.SigningError):
                    execute(work, bad_run, bad_artifact, reject=True)

    def test_moss_tts_signs_both_archived_cli_uploads(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/MOSS-TTS")
        self.assertEqual(service.artifact_names(entry), [
            "windows-unsigned-{run_id}-{attempt}",
            "windows-unsigned-arm64-{run_id}-{attempt}"])
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/MOSS-TTS", repository_id="1501270516",
                         repository_owner_id="1725068",
                         workflow_ref="miyako/MOSS-TTS/.github/workflows/build.yml@refs/heads/main")
        claims["sub"] = "repo:miyako@1725068/MOSS-TTS@1501270516:ref:refs/heads/main"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("moss-tts.exe", minimal_pe())
        payload = archive.getvalue()
        digest = service.sha256(payload)
        run = {"id": 12345, "run_attempt": 1, "head_sha": context["sha"],
               "repository": {"id": 1501270516}}
        artifact = {"id": 42, "expired": False,
                    "name": "windows-unsigned-arm64-12345-1",
                    "digest": "sha256:" + digest,
                    "workflow_run": {"id": 12345, "head_sha": context["sha"]}}
        env = {"GITHUB_API_URL": "https://api.github.com", "GITHUB_TOKEN": "test",
               "INPUT_UNSIGNED_ARTIFACT_ID": "42", "INPUT_UNSIGNED_ARTIFACT_DIGEST": digest}

        def execute(work, artifact_data, reject=False):
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(service, "github_context", return_value=context), \
                 patch.object(service, "request_oidc_token", return_value="token"), \
                 patch.object(service, "decode_jwt_claims", return_value=claims), \
                 patch.object(service, "load_policy", return_value=policy), \
                 patch.object(service, "api_json", side_effect=[run, artifact_data]), \
                 patch.object(service, "download_archive", return_value=payload) as download:
                if reject:
                    download.side_effect = AssertionError("Rejected artifact was downloaded")
                service.prepare(Path("test-policy"), work)
                return download

        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary) / "work"
            execute(work, artifact).assert_called_once()
            evidence = json.loads((work / "evidence.json").read_text())
            self.assertEqual([item["path"] for item in evidence["files"]], ["moss-tts.exe"])
            for name in ("windows-unsigned-12345-2", "windows-unsigned-msix-12345-1",
                         "moss-tts-cli-windows-arm-12345-1"):
                with self.subTest(name=name), self.assertRaisesRegex(
                        service.SigningError, "digest-bound artifact"):
                    execute(work, {**artifact, "name": name}, reject=True)

    def test_artifact_name_templates_are_restricted(self):
        self.assertEqual(
            service.artifact_names({}), ["windows-unsigned-{run_id}-{attempt}"])
        for entry in ({"artifact_names": []}, {"artifact_names": "one"},
                      {"artifact_names": ["windows-unsigned-{run_id}-{attempt}"] * 2}):
            with self.subTest(entry=entry), self.assertRaises(service.SigningError):
                service.artifact_names(entry)
        for template in ("windows-unsigned-{run_id}-{attempt}-{extra}",
                         "windows-signed-{run_id}-{attempt}",
                         "windows-unsigned-{run_id}/{attempt}",
                         "Windows-unsigned-{run_id}-{attempt}",
                         "windows-unsigned-*-{run_id}-{attempt}"):
            with self.subTest(template=template), self.assertRaisesRegex(
                    service.SigningError, "artifact_names entry is invalid"):
                service.artifact_names({"artifact_names": [template]})

    def test_artifact_suffix_file_sets_are_exact_and_disjoint(self):
        policy = test_policy()
        entry = policy["repositories"][0]
        entry["files"] = ["arm64/Plugin.4DX", "x64/Plugin.4DX"]
        entry["artifact_suffix_file_sets"] = {
            "arm64": ["arm64/Plugin.4DX"],
            "x64": ["x64/Plugin.4DX"],
        }
        approved = service.policy_repository(policy, REPOSITORY)
        self.assertEqual(service.signing_files(approved, CALLER_WORKFLOW, "x64"),
                         ["x64/Plugin.4DX"])
        self.assertEqual(service.artifact_names(approved, "x64"), [
            "windows-unsigned-x64-{run_id}-{attempt}",
        ])
        for invalid in (
            {"x64": ["x64/Plugin.4DX"]},
            {"x64": ["x64/Plugin.4DX"], "X64": ["arm64/Plugin.4DX"]},
            {"x64": ["x64/Plugin.4DX"], "arm64": ["x64/Plugin.4DX"]},
            {"x64": ["x64/Plugin.4DX"], "arm64": ["../Plugin.4DX"]},
            {"x64": ["x64/Plugin.4DX"], "arm64": []},
            {"": ["arm64/Plugin.4DX"], "x64": ["x64/Plugin.4DX"]},
            {"x64": ["x64/Plugin.4DX"], "arm64": ["arm64/Plugin.4DX"],
             "bad/suffix": ["other.exe"]},
        ):
            with self.subTest(invalid=invalid):
                candidate = test_policy()
                candidate_entry = candidate["repositories"][0]
                candidate_entry["files"] = ["arm64/Plugin.4DX", "x64/Plugin.4DX"]
                candidate_entry["artifact_suffix_file_sets"] = invalid
                with self.assertRaises(service.SigningError):
                    service.policy_repository(candidate, REPOSITORY)

        with self.assertRaisesRegex(service.SigningError, "union"):
            entry["files"] = ["arm64/Plugin.4DX"]
            service.policy_repository(policy, REPOSITORY)
        entry["files"] = ["arm64/Plugin.4DX", "x64/Plugin.4DX"]
        entry["artifact_names"] = ["windows-unsigned-{run_id}-{attempt}"]
        with self.assertRaisesRegex(service.SigningError, "cannot be combined"):
            service.policy_repository(policy, REPOSITORY)
        del entry["artifact_names"]
        entry["caller_file_sets"] = {}
        with self.assertRaisesRegex(service.SigningError, "cannot be combined"):
            service.policy_repository(policy, REPOSITORY)

        root = Path(__file__).resolve().parents[1]
        candidate = service.load_policy(root / "policy" / "signing-policy.json")
        candidate["repositories"] = [test_policy()["repositories"][0]]
        candidate_entry = candidate["repositories"][0]
        candidate_entry["files"] = ["arm64/Plugin.4DX"]
        candidate_entry["artifact_suffix_file_sets"] = {
            "arm64": ["arm64/Plugin.4DX"],
            "x64": ["x64/Plugin.4DX"],
        }
        with tempfile.TemporaryDirectory() as temporary:
            policy_path = Path(temporary) / "policy.json"
            policy_path.write_text(json.dumps(candidate), encoding="utf-8")
            with self.assertRaisesRegex(service.SigningError, "union"):
                service.load_policy(policy_path)

    def test_prepare_selects_suffix_and_rejects_unknown_before_oidc(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        entry = service.policy_repository(policy, "miyako/docling-4d")
        entry["files"] = ["docling.exe", "engine/docling-rs.exe"]
        entry["artifact_suffix_file_sets"] = {
            "docling": ["docling.exe"],
            "engine": ["engine/docling-rs.exe"],
        }
        claims, context = test_claims(), test_context()
        ref = entry["caller_workflow_ref"]
        for value in (claims, context):
            value.update(
                repository="miyako/docling-4d",
                repository_id="1484596653",
                repository_owner_id="1725068",
                workflow_ref=ref,
            )
        claims["sub"] = entry["oidc_subject"]
        context["artifact_suffix"] = "docling"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("docling.exe", minimal_pe())
        payload = archive.getvalue()
        digest = service.sha256(payload)
        run = {
            "id": 12345,
            "run_attempt": 1,
            "head_sha": context["sha"],
            "repository": {"id": 1484596653},
        }
        artifact = {
            "id": 42,
            "expired": False,
            "name": "windows-unsigned-docling-12345-1",
            "digest": "sha256:" + digest,
            "workflow_run": {"id": 12345, "head_sha": context["sha"]},
        }
        env = {
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_TOKEN": "test",
            "INPUT_UNSIGNED_ARTIFACT_ID": "42",
            "INPUT_UNSIGNED_ARTIFACT_DIGEST": digest,
            "INPUT_ARTIFACT_SUFFIX": "docling",
        }
        with tempfile.TemporaryDirectory() as temporary, \
             patch.dict(os.environ, env, clear=True), \
             patch.object(service, "github_context", return_value=context), \
             patch.object(service, "request_oidc_token", return_value="token") as oidc, \
             patch.object(service, "decode_jwt_claims", return_value=claims), \
             patch.object(service, "load_policy", return_value=policy), \
             patch.object(service, "api_json", side_effect=[run, artifact]), \
             patch.object(service, "download_archive", return_value=payload):
            work = Path(temporary) / "work"
            service.prepare(Path("unused"), work)
            oidc.assert_called_once()
            evidence = json.loads((work / "evidence.json").read_text())
            self.assertEqual([item["path"] for item in evidence["files"]],
                             ["docling.exe"])
            self.assertEqual((work / "policy-files.txt").read_text().splitlines(),
                             [str(work / "signing" / "docling.exe")])

        context["artifact_suffix"] = "unknown"
        with tempfile.TemporaryDirectory() as temporary, \
             patch.dict(os.environ, {**env, "INPUT_ARTIFACT_SUFFIX": "unknown"}, clear=True), \
             patch.object(service, "github_context", return_value=context), \
             patch.object(service, "request_oidc_token") as oidc, \
             patch.object(service, "load_policy", return_value=policy):
            with self.assertRaisesRegex(service.SigningError, "not explicitly allowlisted"):
                service.prepare(Path("unused"), Path(temporary) / "work")
            oidc.assert_not_called()

        context["artifact_suffix"] = "docling"
        bad_artifact = {**artifact, "name": "windows-unsigned-engine-12345-1"}
        with tempfile.TemporaryDirectory() as temporary, \
             patch.dict(os.environ, env, clear=True), \
             patch.object(service, "github_context", return_value=context), \
             patch.object(service, "request_oidc_token", return_value="token"), \
             patch.object(service, "decode_jwt_claims", return_value=claims), \
             patch.object(service, "load_policy", return_value=policy), \
             patch.object(service, "api_json", side_effect=[run, bad_artifact]), \
             patch.object(service, "download_archive") as download:
            with self.assertRaisesRegex(service.SigningError, "digest-bound artifact"):
                service.prepare(Path("unused"), Path(temporary) / "work")
            download.assert_not_called()

    def test_parallel_signings_can_request_distinct_artifact_names(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "sign-windows.yml").read_text()
        self.assertIn("      artifact-suffix:", workflow)
        self.assertIn("        required: false", workflow)
        self.assertIn("        default: \"\"", workflow)
        # The suffix is validated before any signing work and is only appended to
        # the upload name, so two signings in one run cannot collide by name.
        self.assertLess(
            workflow.index("name: Validate artifact suffix"),
            workflow.index("Check caller against central policy without OIDC"),
        )
        self.assertIn("[a-z0-9](?:[a-z0-9-]{0,14}[a-z0-9])?", workflow)
        self.assertIn(
            "windows-signed-${{ github.run_id }}-${{ github.run_attempt }}"
            "${{ inputs.artifact-suffix != '' "
            "&& format('-{0}', inputs.artifact-suffix) || '' }}",
            workflow,
        )
        self.assertEqual(workflow.count("retention-days: 7"), 1)

    def test_unverified_subject_stops_before_oidc_request(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            policy = service.load_policy(root / "policy" / "signing-policy.json")
            policy["azure"]["expected_subject"] = None
            policy["azure"]["signer_root_sha256"] = []
            policy["azure"]["timestamp_root_sha256"] = []
            policy_path = Path(temporary) / "policy.json"
            policy_path.write_text(json.dumps(policy))
            with patch.object(service, "github_context", return_value=test_context()):
                with patch.object(service, "request_oidc_token") as request_oidc:
                    with self.assertRaisesRegex(
                        service.SigningError, "subject has not been verified"
                    ):
                        service.prepare(
                            policy_path,
                            Path(temporary) / "work",
                        )
                    request_oidc.assert_not_called()

    def test_workflow_uses_central_policy_and_nonempty_checkout_token(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "sign-windows.yml").read_text()
        self.assertNotIn("    environment:", workflow)
        self.assertNotIn("token: ''", workflow)
        self.assertEqual(workflow.count("token: ${{ github.token }}"), 2)
        self.assertIn(
            "repository: miyako/4d-windows-signing\n          ref: refs/heads/main",
            workflow,
        )
        self.assertIn(
            "CENTRAL_POLICY_SHA: ${{ steps.policy-revision.outputs.sha }}",
            workflow,
        )
        self.assertIn(
            "CENTRAL_WORKFLOW_SHA: ${{ steps.source.outputs.sha }}",
            workflow,
        )
        self.assertNotIn("secrets.SIGNING_POLICY_SHA", workflow)
        self.assertNotIn("secrets.SIGNING_WORKFLOW_SHA", workflow)
        self.assertNotIn("secrets.AZURE_", workflow)
        self.assertIn("git -C signing-policy rev-parse HEAD", workflow)
        self.assertIn(
            "client-id: ${{ steps.prepare.outputs.client_id }}",
            workflow,
        )
        self.assertIn(
            "tenant-id: ${{ steps.prepare.outputs.tenant_id }}",
            workflow,
        )
        self.assertIn(
            "subscription-id: ${{ steps.prepare.outputs.subscription_id }}",
            workflow,
        )

    def test_accepts_unsigned_msix_package_and_bundle_with_signer_publisher(self):
        for name, payload in (
            ("dist/App.msix", msix_package()),
            ("GenericPrintToPDF.msixbundle", msix_bundle()),
        ):
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(name, payload)
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                hashes = service.extract_exact_files(
                    archive.getvalue(), [name], Path(temporary),
                    msix_limits(), MSIX_PUBLISHER,
                )
                self.assertEqual(hashes[name], service.sha256(payload))
                self.assertEqual((Path(temporary) / name).read_bytes(), payload)

    def test_rejects_unsafe_msix_packages(self):
        cases = {
            "already signed": ("App.msix", msix_package(extra={"AppxSignature.p7x": b"x"})),
            "different publisher": ("App.msix", msix_package(publisher="CN=Somebody Else")),
            "missing block map": ("App.msix", msix_package(omit="AppxBlockMap.xml")),
            "missing manifest": ("App.msix", msix_package(omit="AppxManifest.xml")),
            "DTD": ("App.msix", msix_package(doctype=True)),
            "not a ZIP": ("App.msix", b"MZ not a package"),
            "bundle publisher": ("App.msixbundle", msix_bundle(publisher="CN=Somebody Else")),
            "bundle member publisher": (
                "App.msixbundle", msix_bundle(member=msix_package(publisher="CN=Other"))
            ),
            "signed bundle member": (
                "App.msixbundle",
                msix_bundle(member=msix_package(extra={"AppxSignature.p7x": b"x"})),
            ),
            "empty bundle": ("App.msixbundle", msix_bundle(member=None)),
            "package named as bundle": ("App.msixbundle", msix_package()),
        }
        for label, (name, payload) in cases.items():
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(name, payload)
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temporary, \
                 self.assertRaises(service.SigningError):
                service.extract_exact_files(
                    archive.getvalue(), [name], Path(temporary),
                    msix_limits(), MSIX_PUBLISHER,
                )

    def test_msix_requires_verified_publisher_subject(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("App.msix", msix_package())
        with tempfile.TemporaryDirectory() as temporary, \
             self.assertRaisesRegex(service.SigningError, "publisher subject"):
            service.extract_exact_files(
                archive.getvalue(), ["App.msix"], Path(temporary), msix_limits()
            )

    def test_pe_names_still_require_pe_content(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("App.exe", msix_package())
        with tempfile.TemporaryDirectory() as temporary, \
             self.assertRaisesRegex(service.SigningError, "valid PE"):
            service.extract_exact_files(
                archive.getvalue(), ["App.exe"], Path(temporary),
                msix_limits(), MSIX_PUBLISHER,
            )

    def test_pdf_printer_policy_signs_exact_bundle_from_release_workflow(self):
        root = Path(__file__).resolve().parents[1]
        policy_path = root / "policy" / "signing-policy.json"
        policy = service.load_policy(policy_path)
        self.assertEqual(policy["azure"]["expected_subject"], MSIX_PUBLISHER)
        entry = service.policy_repository(policy, "miyako/4d-pdf-printer")
        ref = "miyako/4d-pdf-printer/.github/workflows/release.yml@refs/heads/main"
        self.assertEqual(entry["repository_id"], "1436676651")
        self.assertEqual(entry["caller_workflow_ref"], ref)
        self.assertNotIn("additional_caller_workflow_refs", entry)
        self.assertEqual(entry["files"], ["GenericPrintToPDF.msixbundle"])
        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/4d-pdf-printer", repository_id="1436676651",
                         repository_owner_id="1725068", workflow_ref=ref)
        claims["sub"] = entry["oidc_subject"]
        service.validate_identity(policy, claims, context)
        for field, wrong in (
            ("workflow_ref", "miyako/4d-pdf-printer/.github/workflows/renderer-windows.yml@refs/heads/main"),
            ("ref", "refs/heads/miyako-desktop-pdf-integration"),
            ("event_name", "push"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong},
                                          {**context, field: wrong})

        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("GenericPrintToPDF.msixbundle", msix_bundle())
        payload = archive.getvalue()
        digest = service.sha256(payload)
        run = {"id": 12345, "run_attempt": 1, "head_sha": context["sha"],
               "repository": {"id": 1436676651}}
        artifact = {"id": 42, "expired": False, "name": "windows-unsigned-12345-1",
                    "digest": "sha256:" + digest,
                    "workflow_run": {"id": 12345, "head_sha": context["sha"]}}
        env = {"GITHUB_API_URL": "https://api.github.com", "GITHUB_TOKEN": "test",
               "INPUT_UNSIGNED_ARTIFACT_ID": "42", "INPUT_UNSIGNED_ARTIFACT_DIGEST": digest}
        with tempfile.TemporaryDirectory() as temporary, \
             patch.dict(os.environ, env, clear=True), \
             patch.object(service, "github_context", return_value=context), \
             patch.object(service, "request_oidc_token", return_value="token"), \
             patch.object(service, "decode_jwt_claims", return_value=claims), \
             patch.object(service, "api_json", side_effect=[run, artifact]), \
             patch.object(service, "download_archive", return_value=payload):
            work = Path(temporary) / "work"
            service.prepare(policy_path, work)
            evidence = json.loads((work / "evidence.json").read_text(encoding="utf-8"))
            self.assertEqual([item["path"] for item in evidence["files"]],
                             ["GenericPrintToPDF.msixbundle"])
            self.assertTrue((work / "signing" / "GenericPrintToPDF.msixbundle").is_file())

    def test_pdf_printer_caller_file_sets_are_isolated_in_prepare(self):
        root = Path(__file__).resolve().parents[1]
        policy_path = root / "policy" / "signing-policy.json"
        policy = service.load_policy(policy_path)
        entry = service.policy_repository(policy, "miyako/4d-pdf-printer")
        release = "miyako/4d-pdf-printer/.github/workflows/release.yml@refs/heads/main"
        setup = "miyako/4d-pdf-printer/.github/workflows/offline-setup.yml@refs/heads/main"
        bundle_name = "GenericPrintToPDF.msixbundle"
        setup_name = "GenericPrintToPDF-setup.exe"
        self.assertEqual(entry["caller_file_sets"], {setup: [setup_name]})

        claims, context = test_claims(), test_context()
        for value in (claims, context):
            value.update(repository="miyako/4d-pdf-printer", repository_id="1436676651",
                         repository_owner_id="1725068", workflow_ref=setup)
        claims["sub"] = entry["oidc_subject"]
        for field, wrong in (
            ("workflow_ref", setup.replace("offline-setup.yml", "other.yml")),
            ("ref", "refs/heads/other"),
            ("event_name", "push"),
            ("repository_id", "9"),
            ("repository_owner_id", "9"),
        ):
            with self.subTest(field=field), self.assertRaises(service.SigningError):
                service.validate_identity(policy, {**claims, field: wrong},
                                          {**context, field: wrong})

        for ref, name, data, allowed in (
            (release, bundle_name, msix_bundle(), True),
            (release, setup_name, minimal_pe(), False),
            (release, "other.exe", minimal_pe(), False),
            (setup, setup_name, minimal_pe(), True),
            (setup, bundle_name, msix_bundle(), False),
            (setup, "other.exe", minimal_pe(), False),
            (setup, setup_name, b"not a PE", False),
        ):
            with self.subTest(ref=ref, name=name, allowed=allowed, data=data[:4]):
                claims, context = test_claims(), test_context()
                for value in (claims, context):
                    value.update(repository="miyako/4d-pdf-printer",
                                 repository_id="1436676651", repository_owner_id="1725068",
                                 workflow_ref=ref)
                claims["sub"] = entry["oidc_subject"]
                archive = io.BytesIO()
                with zipfile.ZipFile(archive, "w") as bundle:
                    bundle.writestr(name, data)
                payload = archive.getvalue()
                digest = service.sha256(payload)
                run = {"id": 12345, "run_attempt": 1, "head_sha": context["sha"],
                       "repository": {"id": 1436676651}}
                artifact = {"id": 42, "expired": False, "name": "windows-unsigned-12345-1",
                            "digest": "sha256:" + digest,
                            "workflow_run": {"id": 12345, "head_sha": context["sha"]}}
                env = {"GITHUB_API_URL": "https://api.github.com", "GITHUB_TOKEN": "test",
                       "INPUT_UNSIGNED_ARTIFACT_ID": "42",
                       "INPUT_UNSIGNED_ARTIFACT_DIGEST": digest}
                with tempfile.TemporaryDirectory() as temporary, \
                     patch.dict(os.environ, env, clear=True), \
                     patch.object(service, "github_context", return_value=context), \
                     patch.object(service, "request_oidc_token", return_value="token"), \
                     patch.object(service, "decode_jwt_claims", return_value=claims), \
                     patch.object(service, "api_json", side_effect=[run, artifact]), \
                     patch.object(service, "download_archive", return_value=payload):
                    work = Path(temporary) / "work"
                    if not allowed:
                        with self.assertRaises(service.SigningError):
                            service.prepare(policy_path, work)
                        continue
                    service.prepare(policy_path, work)
                    evidence = json.loads((work / "evidence.json").read_text(encoding="utf-8"))
                    self.assertEqual([item["path"] for item in evidence["files"]], [name])
                    self.assertEqual(evidence["source"]["workflow_ref"], ref)
                    self.assertTrue((work / "signing" / name).is_file())
                    self.assertEqual((work / "policy-files.txt").read_text().splitlines(),
                                     [str(work / "signing" / name)])

    def test_digest_normalization(self):
        digest = "a" * 64
        self.assertEqual(service.normalize_digest("sha256:" + digest), digest)
        with self.assertRaises(service.SigningError):
            service.normalize_digest("sha1:" + digest)


class EntryLimitsTest(unittest.TestCase):
    def test_entry_without_override_inherits_global_limits(self):
        policy = test_policy()
        limits = service.entry_limits(policy, {"repository": "miyako/example"})
        self.assertEqual(limits, policy["limits"])

    def test_override_merges_over_global_limits(self):
        policy = test_policy()
        limits = service.entry_limits(
            policy,
            {"repository": "miyako/example", "limits": {"file_bytes": 402653184}},
        )
        self.assertEqual(limits["file_bytes"], 402653184)
        self.assertEqual(limits["archive_bytes"], policy["limits"]["archive_bytes"])
        self.assertEqual(limits["expanded_bytes"], policy["limits"]["expanded_bytes"])
        self.assertEqual(limits["file_count"], policy["limits"]["file_count"])

    def test_invalid_overrides_are_rejected(self):
        policy = test_policy()
        bad_overrides = (
            "oops",
            ["file_bytes"],
            {"bogus": 1},
            {"file_bytes": 0},
            {"file_bytes": -1},
            {"file_bytes": "1024"},
            {"file_bytes": 1.5},
            {"file_bytes": True},
        )
        for override in bad_overrides:
            with self.assertRaises(service.SigningError):
                service.entry_limits(
                    policy, {"repository": "miyako/example", "limits": override}
                )

    def test_policy_repository_rejects_unknown_override_key(self):
        policy = test_policy()
        entry = dict(test_policy()["repositories"][0])
        entry["limits"] = {"bogus": 1}
        with self.assertRaises(service.SigningError):
            service.policy_repository({**policy, "repositories": [entry]}, REPOSITORY)


class LoadPolicyDuplicateRepositoryTest(unittest.TestCase):
    def load(self, policy):
        import copy

        root = Path(__file__).resolve().parents[1]
        base = service.load_policy(root / "policy" / "signing-policy.json")
        candidate = copy.deepcopy(base)
        candidate["repositories"] = policy
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(candidate, ensure_ascii=False), encoding="utf-8")
            return service.load_policy(path)

    def test_accepts_unique_entries(self):
        entry = test_policy()["repositories"][0]
        self.load([entry])

    def test_rejects_duplicate_repository(self):
        entry = test_policy()["repositories"][0]
        with self.assertRaisesRegex(
            service.SigningError, "lists miyako/shadow more than once"
        ):
            self.load([entry, entry])

    def test_rejects_duplicate_repository_ignoring_case(self):
        entry = test_policy()["repositories"][0]
        variant = {**entry, "repository": "Miyako/Shadow"}
        with self.assertRaisesRegex(
            service.SigningError, "lists Miyako/Shadow more than once"
        ):
            self.load([entry, variant])

    def test_rejects_duplicate_repository_id(self):
        policy = test_policy()
        other = {**policy["repositories"][0], "repository": "miyako/other"}
        with self.assertRaisesRegex(
            service.SigningError, "repository ID 1463546635 more than once"
        ):
            self.load([policy["repositories"][0], other])

    def test_rejects_non_object_entry(self):
        entry = test_policy()["repositories"][0]
        with self.assertRaisesRegex(
            service.SigningError, "repository entries must be objects"
        ):
            self.load([entry, "miyako/shadow"])

    def test_rejects_missing_repository_name(self):
        entry = test_policy()["repositories"][0]
        with self.assertRaisesRegex(
            service.SigningError, "entry name is invalid"
        ):
            self.load([{key: value for key, value in entry.items()
                        if key != "repository"}])

    def test_checked_in_policy_has_unique_repositories(self):
        root = Path(__file__).resolve().parents[1]
        policy = service.load_policy(root / "policy" / "signing-policy.json")
        names = [entry["repository"] for entry in policy["repositories"]]
        self.assertEqual(len(names), len({name.casefold() for name in names}))
        ids = [entry["repository_id"] for entry in policy["repositories"]]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
