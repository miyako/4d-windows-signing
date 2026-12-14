import json
import stat
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import directory_qualify as qualify


SUBJECT = "CN=Example, O=Example, L=Shibuya, S=Tokyo-to, C=JP"
SUBJECT_OSSLSIGNCODE = "CN=Example,O=Example,L=Shibuya,ST=Tokyo-to,C=JP"
ROOT_SHA = "a" * 64
COMMIT = "b" * 40
POLICY_SHA = "c" * 40


def policy():
    return {
        "expected_subject": SUBJECT,
        "profile_eku": "1.2.3.4",
        "signer_roots": {ROOT_SHA},
        "timestamp_roots": {ROOT_SHA},
        "entries": {
            "owner/repo": {
                "repository": "owner/repo",
                "repository_id": "123",
                "owner_id": "456",
                "caller_workflow_ref": (
                    "owner/repo/.github/workflows/build.yml@refs/heads/main"
                ),
                "additional_caller_workflow_refs": [],
                "files": ["plugin.exe"],
            }
        },
    }


def evidence():
    return {
        "schema_version": 1,
        "source": {
            "repository": "owner/repo",
            "repository_id": "123",
            "owner_id": "456",
            "workflow_ref": "owner/repo/.github/workflows/build.yml@refs/heads/main",
            "service_workflow_ref": (
                "miyako/4d-windows-signing/.github/workflows/sign-windows.yml@"
                + "d" * 40
            ),
            "ref": "refs/heads/main",
            "event": "workflow_dispatch",
            "commit": COMMIT,
            "run_id": "12345",
            "run_attempt": "1",
            "artifact_id": "67890",
            "artifact_sha256": "1" * 64,
            "policy_ref": "miyako/4d-windows-signing@refs/heads/main",
            "policy_sha": POLICY_SHA,
        },
        "files": [
            {
                "path": "plugin.exe",
                "original_sha256": "e" * 64,
                "signed_sha256": "f" * 64,
                "signature": {
                    "valid": True,
                    "timestamped": True,
                    "subject": SUBJECT,
                    "profile_eku": "1.2.3.4",
                    "signer_root_sha256": ROOT_SHA,
                    "timestamp_root_sha256": ROOT_SHA,
                },
            }
        ],
    }


def pe_bytes():
    data = bytearray(256)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x84:0x86] = (0x8664).to_bytes(2, "little")
    data[0x80 + 24 : 0x80 + 26] = (0x20B).to_bytes(2, "little")
    return bytes(data)


def macho_bytes():
    return b"\xcf\xfa\xed\xfe" + b"\0" * 64


def codesign_details(flags="0x10000(runtime)"):
    lines = [
        "Executable=/tmp/plugin",
        f"CodeDirectory v=20500 size=100 flags={flags} hashes=1+1 location=embedded",
        "Authority=Developer ID Application: Example (ABCDE12345)",
        "Authority=Developer ID Certification Authority",
        "Authority=Apple Root CA",
        "Timestamp=Dec 12, 2026 at 12:26:52",
        "TeamIdentifier=ABCDE12345",
    ]
    return "\n".join(lines) + "\n"


class NormalizationTest(unittest.TestCase):
    def test_osslsigncode_subject_matches_policy(self):
        self.assertEqual(qualify.normalize_dn(SUBJECT_OSSLSIGNCODE), qualify.normalize_dn(SUBJECT))

    def test_malformed_dn_is_rejected(self):
        with self.assertRaises(qualify.QualifyError):
            qualify.normalize_dn("CN=Example,broken")

    def test_project_presence_detection(self):
        self.assertTrue(
            qualify.project_present("repo: github('repo'),\n", "miyako/repo")
        )
        self.assertTrue(
            qualify.project_present(
                "repo: 'https://github.com/other/repo',\n", "other/repo"
            )
        )
        self.assertFalse(
            qualify.project_present("repo: github('repo2'),\n", "miyako/repo")
        )


class EvidenceTest(unittest.TestCase):
    def test_valid_evidence(self):
        result = qualify.verify_windows_evidence(
            json.dumps(evidence()).encode(),
            "plugin.exe",
            "f" * 64,
            policy(),
            policy()["entries"]["owner/repo"],
        )
        self.assertTrue(result["verified"])
        self.assertEqual(result["policy_sha"], POLICY_SHA)

    def test_signed_hash_mismatch_is_rejected(self):
        data = evidence()
        data["files"][0]["signed_sha256"] = "0" * 64
        with self.assertRaisesRegex(qualify.QualifyError, "signed SHA-256"):
            qualify.verify_windows_evidence(
                json.dumps(data).encode(),
                "plugin.exe",
                "f" * 64,
                policy(),
                policy()["entries"]["owner/repo"],
            )

    def test_unapproved_caller_workflow_is_rejected(self):
        data = evidence()
        data["source"]["workflow_ref"] = "owner/repo/.github/workflows/other.yml@refs/heads/main"
        with self.assertRaisesRegex(qualify.QualifyError, "caller workflow"):
            qualify.verify_windows_evidence(
                json.dumps(data).encode(),
                "plugin.exe",
                "f" * 64,
                policy(),
                policy()["entries"]["owner/repo"],
            )

    def test_unsigned_evidence_is_rejected(self):
        data = evidence()
        data["files"][0]["signature"]["valid"] = False
        with self.assertRaisesRegex(qualify.QualifyError, "valid flag"):
            qualify.verify_windows_evidence(
                json.dumps(data).encode(),
                "plugin.exe",
                "f" * 64,
                policy(),
                policy()["entries"]["owner/repo"],
            )


class WindowsVerificationTest(unittest.TestCase):
    def output(self, drop=None):
        lines = [
            "Succeeded",
            "Number of verified signatures: 1",
            f"Subject: {SUBJECT_OSSLSIGNCODE}",
            "Timestamp Server Signature verification: ok",
            "Signature verification: ok",
            "Signature verification time: Dec 12 03:25:08 2026 GMT",
            "Signing certificate chain verified using:",
            "Subject: CN=Microsoft Identity Verification Root Certificate Authority 2020",
        ]
        return "\n".join(line for line in lines if line != drop)

    def test_parses_signer_and_timestamp(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "plugin.exe"
            executable.write_bytes(pe_bytes())
            root = Path(directory) / "root.pem"
            root.write_text("pem")
            with patch.object(
                qualify,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, self.output(), ""),
            ):
                result = qualify.verify_windows(
                    executable, root, SUBJECT, policy(), None, policy()["entries"]["owner/repo"]
                )
        self.assertEqual(result["subject"], SUBJECT_OSSLSIGNCODE)
        self.assertEqual(result["timestamp"], "Dec 12 03:25:08 2026 GMT")

    def test_missing_timestamp_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "plugin.exe"
            executable.write_bytes(pe_bytes())
            root = Path(directory) / "root.pem"
            root.write_text("pem")
            with patch.object(
                qualify,
                "run_command",
                return_value=subprocess.CompletedProcess(
                    [], 0, self.output(drop="Timestamp Server Signature verification: ok"), ""
                ),
            ):
                with self.assertRaisesRegex(qualify.QualifyError, "Timestamp Server"):
                    qualify.verify_windows(
                        executable, root, SUBJECT, policy(), None, policy()["entries"]["owner/repo"]
                    )

    def test_wrong_signer_subject_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "plugin.exe"
            executable.write_bytes(pe_bytes())
            root = Path(directory) / "root.pem"
            root.write_text("pem")
            output = self.output().replace("CN=Example", "CN=Other", 1)
            with patch.object(
                qualify,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ):
                with self.assertRaisesRegex(qualify.QualifyError, "signer subject"):
                    qualify.verify_windows(
                        executable, root, SUBJECT, policy(), None, policy()["entries"]["owner/repo"]
                    )


class MacOSVerificationTest(unittest.TestCase):
    def test_valid_developer_id_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            member = Path(directory) / "plugin"
            member.write_bytes(macho_bytes())

            def run(command, timeout=120):
                if command[0] == "codesign" and command[1] == "--verify":
                    return subprocess.CompletedProcess(command, 0, "valid", "")
                return subprocess.CompletedProcess(command, 0, "", codesign_details())

            with patch.object(qualify, "run_command", side_effect=run), patch.object(
                qualify.shutil, "which", return_value=None
            ):
                result = qualify.verify_macos(
                    member,
                    {
                        "authority": "Developer ID Application: Example (ABCDE12345)",
                        "team_id": "ABCDE12345",
                    },
                )
        self.assertEqual(result["team_id"], "ABCDE12345")
        self.assertIn("(runtime)", result["flags"])

    def test_missing_hardened_runtime_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            member = Path(directory) / "plugin"
            member.write_bytes(macho_bytes())

            def run(command, timeout=120):
                if command[0] == "codesign" and command[1] == "--verify":
                    return subprocess.CompletedProcess(command, 0, "valid", "")
                return subprocess.CompletedProcess(command, 0, "", codesign_details("0x2"))

            with patch.object(qualify, "run_command", side_effect=run), patch.object(
                qualify.shutil, "which", return_value=None
            ):
                with self.assertRaisesRegex(qualify.QualifyError, "hardened runtime"):
                    qualify.verify_macos(
                        member,
                        {
                            "authority": "Developer ID Application: Example (ABCDE12345)",
                            "team_id": "ABCDE12345",
                        },
                    )

    def test_wrong_team_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            member = Path(directory) / "plugin"
            member.write_bytes(macho_bytes())

            def run(command, timeout=120):
                if command[0] == "codesign" and command[1] == "--verify":
                    return subprocess.CompletedProcess(command, 0, "valid", "")
                return subprocess.CompletedProcess(command, 0, "", codesign_details())

            with patch.object(qualify, "run_command", side_effect=run), patch.object(
                qualify.shutil, "which", return_value=None
            ):
                with self.assertRaisesRegex(qualify.QualifyError, "team ID"):
                    qualify.verify_macos(
                        member,
                        {
                            "authority": "Developer ID Application: Example (ABCDE12345)",
                            "team_id": "ZZZZZZZZZZ",
                        },
                    )


class ZipMemberTest(unittest.TestCase):
    limits = {
        "asset_bytes": 1000,
        "expanded_bytes": 1000,
        "file_count": 10,
        "member_bytes": 100,
    }

    def test_extracts_exact_member(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "a.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("plugin.exe", b"hello")
            self.assertEqual(
                qualify.read_zip_member(archive, "plugin.exe", self.limits), b"hello"
            )

    def test_duplicate_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "a.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("plugin.exe", b"one")
                bundle.writestr("plugin.exe", b"two")
            with self.assertRaisesRegex(qualify.QualifyError, "duplicate"):
                qualify.read_zip_member(archive, "plugin.exe", self.limits)

    def test_symlink_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "a.zip"
            info = zipfile.ZipInfo("plugin.exe")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(info, "target")
            with self.assertRaisesRegex(qualify.QualifyError, "symbolic link"):
                qualify.read_zip_member(archive, "plugin.exe", self.limits)

    def test_oversized_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "a.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("plugin.exe", b"x" * 101)
            with self.assertRaisesRegex(qualify.QualifyError, "size limit"):
                qualify.read_zip_member(archive, "plugin.exe", self.limits)


class CandidateConfigTest(unittest.TestCase):
    def config(self):
        return {
            "schema_version": 2,
            "directory": {
                "repository": "miyako/miyako.github.io",
                "branch": "master",
                "file": "src/data/projects.ts",
            },
            "windows": {"root_ca_url": "https://example.com/root.crt"},
            "candidates": [
                {
                    "repository": "owner/repo",
                    "project": {
                        "name": "Example",
                        "description": "Example project.",
                        "category": "Component",
                        "tags": ["example", "test"],
                        "language": "Rust",
                    },
                    "release_assets": {
                        "windows": {"asset": "win.zip", "member": "plugin.exe"},
                        "macos": {"asset": "mac.zip", "member": "plugin"},
                        "package": {
                            "asset": "repo.zip",
                            "windows_member": "p/plugin.exe",
                            "macos_member": "p/plugin",
                        },
                    },
                    "macos_identity": {
                        "authority": "Developer ID Application: Example (ABCDE12345)",
                        "team_id": "ABCDE12345",
                    },
                }
            ],
        }

    def load(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidates.json"
            path.write_text(json.dumps(data))
            with patch.object(qualify, "CANDIDATES_FILE", path):
                return qualify.load_candidates(policy())

    def test_valid_candidate(self):
        result = self.load(self.config())
        candidate = result["candidates"][0]
        self.assertEqual(candidate["repository"], "owner/repo")
        self.assertEqual(candidate["project"]["name"], "Example")
        self.assertEqual(candidate["limits"], qualify.DEFAULT_LIMITS)
        self.assertEqual(
            result["directory"]["repository"], "miyako/miyako.github.io"
        )

    def test_unapproved_repository_is_rejected(self):
        data = self.config()
        data["candidates"][0]["repository"] = "owner/other"
        with self.assertRaisesRegex(qualify.QualifyError, "not authorized"):
            self.load(data)

    def test_webapp_category_is_rejected(self):
        data = self.config()
        data["candidates"][0]["project"]["category"] = "Webapp"
        with self.assertRaisesRegex(qualify.QualifyError, "Plugin or Component"):
            self.load(data)

    def test_project_description_is_required(self):
        data = self.config()
        del data["candidates"][0]["project"]["description"]
        with self.assertRaisesRegex(qualify.QualifyError, "project.description"):
            self.load(data)

    def test_multiline_project_text_is_rejected(self):
        data = self.config()
        data["candidates"][0]["project"]["description"] = "two\nlines"
        with self.assertRaisesRegex(qualify.QualifyError, "single line"):
            self.load(data)

    def test_unknown_candidate_field_is_rejected(self):
        data = self.config()
        data["candidates"][0]["title"] = "Old"
        with self.assertRaisesRegex(qualify.QualifyError, "unknown fields"):
            self.load(data)

    def test_package_is_optional(self):
        data = self.config()
        del data["candidates"][0]["release_assets"]["package"]
        result = self.load(data)
        self.assertIsNone(result["candidates"][0]["release_assets"]["package"])

    def test_glob_asset_name_is_rejected(self):
        data = self.config()
        data["candidates"][0]["release_assets"]["windows"]["asset"] = "*.zip"
        with self.assertRaisesRegex(qualify.QualifyError, "exact release asset"):
            self.load(data)

    def test_unsafe_member_path_is_rejected(self):
        data = self.config()
        data["candidates"][0]["release_assets"]["package"]["windows_member"] = "../x.exe"
        with self.assertRaisesRegex(qualify.QualifyError, "inside the archive"):
            self.load(data)


class ProjectsUpdateTest(unittest.TestCase):
    HEADER = "export const projects: Project[] = [\n"
    FOOTER = "];\n\nexport const projectCountByCategory = Object.fromEntries([]);\n"

    def candidates(self):
        return [
            {
                "repository": "miyako/shadow",
                "project": {
                    "name": "Shadow",
                    "description": "Generate shadows with a Rust CLI.",
                    "category": "Component",
                    "tags": ["image", "cli"],
                    "language": "Rust",
                },
            },
            {
                "repository": "other/new",
                "project": {
                    "name": "New",
                    "description": "A new plugin.",
                    "category": "Plugin",
                    "tags": ["new"],
                },
            },
        ]

    def update(self, body, qualified, candidates=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "projects.ts"
            path.write_text(self.HEADER + body + self.FOOTER, encoding="utf-8")
            return qualify.update_projects(
                path, candidates or self.candidates(), qualified
            )

    def test_appends_projects_preserving_existing_entries(self):
        body = "  {\n    name: 'Existing',\n    repo: github('existing'),\n  },\n"
        updated = self.update(body, {"miyako/shadow", "other/new"})
        self.assertEqual(
            [item["action"] for item in updated["changes"]], ["added", "added"]
        )
        text = updated["text"]
        self.assertIn("name: 'Existing'", text)
        self.assertIn("repo: github('shadow')", text)
        self.assertIn("repo: 'https://github.com/other/new'", text)
        self.assertTrue(text.endswith(self.FOOTER))
        self.assertLess(text.index("Existing"), text.index("Shadow"))

    def test_inserts_after_same_category(self):
        body = (
            "  {\n    name: 'Old plugin',\n    repo: github('old-plugin'),\n"
            "    category: 'Plugin',\n  },\n"
            "  {\n    name: 'Old component',\n    repo: github('old-component'),\n"
            "    category: 'Component',\n  },\n"
            "  {\n    name: 'Web',\n    repo: 'https://example.com',\n"
            "    category: 'Webapp',\n  },\n"
        )
        updated = self.update(body, {"miyako/shadow"})
        text = updated["text"]
        self.assertLess(text.index("Old component"), text.index("Shadow"))
        self.assertLess(text.index("Shadow"), text.index("Web"))

    def test_existing_project_is_unchanged(self):
        body = "  {\n    name: 'Shadow',\n    repo: github('shadow'),\n  },\n"
        updated = self.update(body, {"miyako/shadow"})
        self.assertEqual(updated["changes"][0]["action"], "unchanged")
        self.assertEqual(updated["text"], self.HEADER + body + self.FOOTER)

    def test_existing_full_url_is_unchanged(self):
        body = "  {\n    repo: 'https://github.com/other/new',\n  },\n"
        updated = self.update(body, {"other/new"})
        self.assertEqual(updated["changes"][0]["action"], "unchanged")

    def test_empty_array_receives_indented_entry(self):
        updated = self.update("", {"miyako/shadow"})
        self.assertIn("[\n  {\n    name: 'Shadow',", updated["text"])

    def test_strings_are_escaped(self):
        candidates = self.candidates()[:1]
        candidates[0]["project"]["description"] = "It's a \\ test"
        updated = self.update("", {"miyako/shadow"}, candidates)
        self.assertIn("description: 'It\\'s a \\\\ test',", updated["text"])

    def test_long_description_wraps(self):
        candidates = self.candidates()[:1]
        candidates[0]["project"]["description"] = "x" * 120
        updated = self.update("", {"miyako/shadow"}, candidates)
        self.assertIn("    description:\n      '", updated["text"])

    def test_missing_projects_array_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "projects.ts"
            path.write_text("export const other = [];\n", encoding="utf-8")
            with self.assertRaisesRegex(qualify.QualifyError, "expected projects array"):
                qualify.update_projects(path, self.candidates(), {"miyako/shadow"})


class DirectoryConfigTest(unittest.TestCase):
    def test_load_directory_config_allows_empty_candidates(self):
        data = {
            "schema_version": 2,
            "directory": {
                "repository": "miyako/miyako.github.io",
                "branch": "master",
                "file": "src/data/projects.ts",
            },
            "windows": {"root_ca_url": "https://example.com/root.crt"},
            "macos_identity": {
                "authority": "Developer ID Application: Example (ABCDE12345)",
                "team_id": "ABCDE12345",
            },
            "candidates": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidates.json"
            path.write_text(json.dumps(data))
            with patch.object(qualify, "CANDIDATES_FILE", path):
                result = qualify.load_directory_config()
        self.assertEqual(result["directory"]["repository"], "miyako/miyako.github.io")
        self.assertEqual(result["macos_identity"]["team_id"], "ABCDE12345")


class RepositoryInputTest(unittest.TestCase):
    def test_project_name_defaults_to_miyako(self):
        self.assertEqual(qualify.normalize_repository_input("shadow"), "miyako/shadow")

    def test_owner_repository_is_preserved(self):
        self.assertEqual(
            qualify.normalize_repository_input("other/repo"), "other/repo"
        )

    def test_url_is_rejected(self):
        with self.assertRaisesRegex(qualify.QualifyError, "not a URL"):
            qualify.normalize_repository_input("https://github.com/miyako/shadow")


class PolicyMemberSelectionTest(unittest.TestCase):
    def inspection(self):
        return {
            "windows": [
                "pkg.4dbase/Resources/bin/Windows/app.exe",
                "pkg.4dbase/Resources/bin/WindowsARM/app.exe",
                "pkg.4dbase/Resources/bin/Windows/helper.dll",
            ],
            "macos": ["pkg.4dbase/Resources/bin/macOS/app"],
            "evidence": [
                "pkg.4dbase/Resources/bin/Windows/app.exe.signing-evidence.json"
            ],
            "warnings": [],
            "error": None,
        }

    def test_policy_paths_select_matching_pe_members(self):
        selected = qualify.select_windows_members(
            self.inspection(),
            {"files": ["Windows/app.exe", "WindowsARM/app.exe", "helper.dll"]},
        )
        self.assertEqual(
            [item["member"] for item in selected],
            [
                "pkg.4dbase/Resources/bin/Windows/app.exe",
                "pkg.4dbase/Resources/bin/WindowsARM/app.exe",
                "pkg.4dbase/Resources/bin/Windows/helper.dll",
            ],
        )
        self.assertEqual(
            selected[0]["evidence_member"],
            "pkg.4dbase/Resources/bin/Windows/app.exe.signing-evidence.json",
        )

    def test_basename_matching_is_ambiguous(self):
        with self.assertRaisesRegex(qualify.QualifyError, "matches 2 PE members"):
            qualify.select_windows_members(
                self.inspection(), {"files": ["app.exe"]}
            )

    def test_missing_policy_member_is_rejected(self):
        with self.assertRaisesRegex(qualify.QualifyError, "matches 0 PE members"):
            qualify.select_windows_members(
                self.inspection(), {"files": ["Windows/missing.exe"]}
            )


class MacOSMemberSelectionTest(unittest.TestCase):
    def test_only_bin_macos_macho_members_are_selected(self):
        inspection = {
            "windows": [],
            "macos": [
                "pkg.4dbase/Libraries/lib4d-arm64.dylib",
                "pkg.4dbase/Resources/bin/macOS/app",
                "pkg.4dbase/Resources/bin/macOS/helper",
            ],
            "evidence": [],
            "warnings": [],
            "error": None,
        }
        self.assertEqual(
            qualify.select_macos_members(inspection),
            [
                "pkg.4dbase/Resources/bin/macOS/app",
                "pkg.4dbase/Resources/bin/macOS/helper",
            ],
        )

    def test_missing_macos_binary_is_rejected(self):
        inspection = {
            "windows": [],
            "macos": ["pkg.4dbase/Libraries/lib4d-arm64.dylib"],
            "evidence": [],
            "warnings": [],
            "error": None,
        }
        with self.assertRaisesRegex(qualify.QualifyError, "bin/macOS"):
            qualify.select_macos_members(inspection)


class ReportUpdateCandidatesTest(unittest.TestCase):
    def test_report_project_is_used_without_candidate_config(self):
        result = {
            "repository": "miyako/new",
            "qualified": True,
            "project": {
                "name": "New",
                "description": "A new component.",
                "category": "Component",
                "tags": ["component"],
            },
        }
        candidates = qualify.report_update_candidates([result], {"candidates": []})
        self.assertEqual(candidates[0]["repository"], "miyako/new")
        self.assertEqual(candidates[0]["project"]["category"], "Component")

    def test_unconfigured_legacy_result_is_rejected(self):
        result = {"repository": "miyako/new", "qualified": True}
        with self.assertRaisesRegex(qualify.QualifyError, "unconfigured"):
            qualify.report_update_candidates([result], {"candidates": []})


class CheckRepositoryEarlyExitTest(unittest.TestCase):
    def test_already_listed_repo_exits_before_release_checks(self):
        info = {
            "name": "shadow",
            "description": "Generate shadow effect for image",
            "topics": ["4d-component"],
            "language": "Rust",
            "private": False,
            "archived": False,
            "disabled": False,
        }
        config = {
            "directory": {
                "repository": "miyako/miyako.github.io",
                "branch": "master",
                "file": "src/data/projects.ts",
            },
            "windows": {"root_ca_url": "https://example.com/root.crt"},
            "macos_identity": qualify.DEFAULT_MACOS_IDENTITY,
        }
        with tempfile.TemporaryDirectory() as directory, patch.object(
            qualify, "gh_json", return_value=info
        ), patch.object(
            qualify,
            "directory_projects_text",
            return_value="  {\n    repo: github('shadow'),\n  },\n",
        ), patch.object(
            qualify, "fetch_release", side_effect=AssertionError("release fetched")
        ):
            result = qualify.check_repository(
                "shadow", True, False, config, None, Path(directory)
            )
        self.assertTrue(result["qualified"])
        self.assertTrue(result["directory"]["already_listed"])
        self.assertTrue(result["windows"]["skipped"])
        self.assertEqual(result["project"]["category"], "Component")


class CodesignParsingTest(unittest.TestCase):
    def test_parses_authorities_team_flags_and_timestamp(self):
        parsed = qualify.parse_codesign_details(codesign_details())
        self.assertEqual(
            parsed["authorities"][0],
            "Developer ID Application: Example (ABCDE12345)",
        )
        self.assertEqual(parsed["team_id"], "ABCDE12345")
        self.assertEqual(parsed["flags"], "0x10000(runtime)")
        self.assertEqual(parsed["timestamp"], "Dec 12, 2026 at 12:26:52")


class DiscoveryZipTest(unittest.TestCase):
    def test_inspect_zip_classifies_binary_members(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "release.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("plugin.exe", pe_bytes())
                bundle.writestr("plugin", macho_bytes())
                bundle.writestr("plugin.exe.signing-evidence.json", "{}")
            inspection = qualify.inspect_zip(archive, qualify.DEFAULT_LIMITS)
        self.assertEqual(inspection["windows"], ["plugin.exe"])
        self.assertEqual(inspection["macos"], ["plugin"])
        self.assertEqual(
            inspection["evidence"], ["plugin.exe.signing-evidence.json"]
        )
        self.assertIsNone(inspection["error"])


class DiscoverySelectionTest(unittest.TestCase):
    def inspections(self):
        return {
            "windows.zip": {
                "windows": ["cli.exe"],
                "macos": [],
                "evidence": ["cli.exe.signing-evidence.json"],
                "warnings": [],
                "error": None,
            },
            "macos.zip": {
                "windows": [],
                "macos": ["cli"],
                "evidence": [],
                "warnings": [],
                "error": None,
            },
            "package.zip": {
                "windows": ["package/bin/cli.exe"],
                "macos": ["package/bin/cli"],
                "evidence": [],
                "warnings": [],
                "error": None,
            },
        }

    def test_selects_unique_members_and_package(self):
        selection = qualify.select_discovery(self.inspections())
        self.assertEqual(selection["windows"], ("windows.zip", "cli.exe"))
        self.assertEqual(selection["macos"], ("macos.zip", "cli"))
        self.assertEqual(
            selection["evidence_member"], "cli.exe.signing-evidence.json"
        )
        self.assertEqual(
            selection["package"],
            ("package.zip", "package/bin/cli.exe", "package/bin/cli"),
        )
        self.assertEqual(selection["warnings"], [])

    def test_multiple_windows_members_are_not_guessed(self):
        inspections = self.inspections()
        inspections["windows.zip"]["windows"].append("helper.dll")
        selection = qualify.select_discovery(inspections)
        self.assertIsNone(selection["windows"])
        self.assertTrue(
            any("multiple Windows" in warning for warning in selection["warnings"])
        )

    def test_multiple_mixed_archives_are_not_a_package(self):
        inspections = self.inspections()
        inspections["other.zip"] = {
            "windows": ["other.exe"],
            "macos": ["other"],
            "evidence": [],
            "warnings": [],
            "error": None,
        }
        selection = qualify.select_discovery(inspections)
        self.assertIsNone(selection["package"])
        self.assertTrue(
            any("multiple ZIPs" in warning for warning in selection["warnings"])
        )


class DiscoveryProjectTest(unittest.TestCase):
    def test_topics_supply_category_and_tags(self):
        info = {
            "name": "4d-plugin-example",
            "description": "Example plugin.",
            "language": "Rust",
            "topics": ["4d-plugin", "image", "graphics"],
        }
        project, warnings = qualify.default_project("miyako/4d-plugin-example", info)
        self.assertEqual(project["name"], "4D Plugin Example")
        self.assertEqual(project["category"], "Plugin")
        self.assertEqual(project["tags"], ["image", "graphics"])
        self.assertEqual(project["language"], "Rust")
        self.assertIn("review the generated name, description and tags", warnings)

    def test_missing_metadata_gets_reviewable_defaults(self):
        info = {"name": "shadow", "description": "", "topics": []}
        project, warnings = qualify.default_project("miyako/shadow", info)
        self.assertEqual(project["category"], "Component")
        self.assertEqual(project["tags"], ["shadow"])
        self.assertTrue(project["description"].startswith("TODO: describe Shadow"))
        self.assertTrue(any("category defaulted" in warning for warning in warnings))
        self.assertTrue(any("tags derived" in warning for warning in warnings))


if __name__ == "__main__":
    unittest.main()
