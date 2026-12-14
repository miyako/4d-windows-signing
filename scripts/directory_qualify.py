#!/usr/bin/env python3
"""Qualify a release for the 4D project directory by verifying platform signatures.

The check subcommand verifies one repository's latest ``{repo}.zip`` release
asset. Windows Authenticode is verified offline with osslsigncode against the
pinned Microsoft root from policy/signing-policy.json, including the timestamp
that makes the short-lived signer leaf valid. macOS Developer ID signatures are
verified with codesign when requested. Signing is never inferred from release
notes or evidence files; evidence files are only cross-checked after the
independent verification succeeds. Qualified projects are inserted into the
target site's TypeScript project list without touching existing entries. The
discover subcommand inspects a release and prints a draft candidate entry; it
does not verify or enroll anything.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CANDIDATES_FILE = ROOT / "policy/directory-candidates.json"
POLICY_FILE = ROOT / "policy/signing-policy.json"
USER_AGENT = "4d-windows-signing-directory/1"

REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
NOTE_SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
PROJECT_CATEGORIES = {"Plugin", "Component"}
SITE_START = "export const projects: Project[] = ["
SITE_END = "];\n\nexport const projectCountByCategory"
SERVICE_WORKFLOW = re.compile(
    r"^miyako/4d-windows-signing/\.github/workflows/sign-windows\.yml@[0-9a-f]{40}$"
)
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}
DEFAULT_LIMITS = {
    "asset_bytes": 268435456,
    "expanded_bytes": 536870912,
    "file_count": 2048,
    "member_bytes": 134217728,
}
DEFAULT_MACOS_IDENTITY = {
    "authority": "Developer ID Application: keisuke miyako (Y69CWUC25B)",
    "team_id": "Y69CWUC25B",
}


class QualifyError(Exception):
    """A release or configuration problem that prevents directory qualification."""


def fail(message: str) -> None:
    raise QualifyError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, limit: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                fail(f"{path.name} exceeds the {limit}-byte download limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def normalize_dn(value: str) -> str:
    parts = []
    for part in value.split(","):
        key, separator, item = part.partition("=")
        if not separator:
            fail(f"Malformed distinguished name component: {part.strip()}")
        key = key.strip().upper()
        if key == "ST":
            key = "S"
        parts.append(f"{key}={item.strip()}")
    return ",".join(parts)


def safe_member(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or "\x00" in value
    ):
        fail(f"{label} must be a POSIX archive member path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        fail(f"{label} must stay inside the archive: {value}")
    return value


def safe_asset(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "/" in value
        or "\\" in value
        or "\x00" in value
        or any(character in value for character in "*?[]")
    ):
        fail(f"{label} must be an exact release asset name")
    return value


def require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        fail(f"{label} must be a non-empty string")
    return value.strip()


def load_policy() -> dict[str, Any]:
    try:
        policy = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Could not read {POLICY_FILE}: {error}")
    if (
        not isinstance(policy, dict)
        or policy.get("schema_version") != 1
        or policy.get("enabled") is not True
        or not isinstance(policy.get("azure"), dict)
        or not isinstance(policy.get("repositories"), list)
    ):
        fail("Central signing policy is invalid or disabled")
    azure = policy["azure"]
    expected_subject = require_text(azure.get("expected_subject"), "azure.expected_subject")
    profile_eku = require_text(azure.get("profile_eku"), "azure.profile_eku")
    signer_roots = azure.get("signer_root_sha256")
    timestamp_roots = azure.get("timestamp_root_sha256")
    if (
        not isinstance(signer_roots, list)
        or len(signer_roots) != 1
        or not all(isinstance(value, str) and HEX64.fullmatch(value) for value in signer_roots)
        or not isinstance(timestamp_roots, list)
        or len(timestamp_roots) != 1
        or not all(isinstance(value, str) and HEX64.fullmatch(value) for value in timestamp_roots)
        or signer_roots[0].lower() != timestamp_roots[0].lower()
    ):
        fail("Central signing policy must pin exactly one shared signer and timestamp root")
    entries: dict[str, dict[str, Any]] = {}
    for entry in policy["repositories"]:
        if not isinstance(entry, dict):
            fail("Central signing policy has a malformed repository entry")
        name = require_text(entry.get("repository"), "repositories[].repository")
        if name in entries:
            fail(f"Central signing policy lists {name} more than once")
        require_text(entry.get("repository_id"), f"{name}.repository_id")
        require_text(entry.get("owner_id"), f"{name}.owner_id")
        require_text(entry.get("caller_workflow_ref"), f"{name}.caller_workflow_ref")
        additional = entry.get("additional_caller_workflow_refs", [])
        if not isinstance(additional, list) or not all(
            isinstance(value, str) and value for value in additional
        ):
            fail(f"{name}.additional_caller_workflow_refs is malformed")
        entries[name] = entry
    return {
        "expected_subject": expected_subject,
        "profile_eku": profile_eku,
        "signer_roots": set(root.lower() for root in signer_roots),
        "timestamp_roots": set(root.lower() for root in timestamp_roots),
        "entries": entries,
    }


def single_line(value: Any, label: str) -> str:
    text = require_text(value, label)
    if any(character in text for character in "\r\n\x00"):
        fail(f"{label} must be a single line")
    return text


def normalize_project(candidate: dict[str, Any], label: str) -> dict[str, Any]:
    project = candidate.get("project")
    if not isinstance(project, dict):
        fail(f"{label}.project must be an object")
    allowed = {"name", "description", "category", "tags", "language", "note", "featured"}
    unknown = sorted(set(project) - allowed)
    if unknown:
        fail(f"{label}.project has unknown fields: {', '.join(unknown)}")
    name = single_line(project.get("name"), f"{label}.project.name")
    description = single_line(
        project.get("description"), f"{label}.project.description"
    )
    category = single_line(project.get("category"), f"{label}.project.category")
    if category not in PROJECT_CATEGORIES:
        fail(f"{label}.project.category must be Plugin or Component")
    tags = project.get("tags")
    if not isinstance(tags, list) or not tags:
        fail(f"{label}.project.tags must be a non-empty list")
    normalized_tags: list[str] = []
    for index, tag in enumerate(tags):
        tag = single_line(tag, f"{label}.project.tags[{index}]")
        if tag in normalized_tags:
            fail(f"{label}.project.tags lists {tag!r} more than once")
        normalized_tags.append(tag)
    language = project.get("language")
    if language is not None:
        language = single_line(language, f"{label}.project.language")
    note = project.get("note")
    if note is not None:
        note = single_line(note, f"{label}.project.note")
        if not NOTE_SLUG.fullmatch(note):
            fail(f"{label}.project.note must be a lowercase note slug")
    featured = project.get("featured")
    if featured is not None and not isinstance(featured, bool):
        fail(f"{label}.project.featured must be a boolean")
    normalized = {
        "name": name,
        "description": description,
        "category": category,
        "tags": normalized_tags,
    }
    if language is not None:
        normalized["language"] = language
    if note is not None:
        normalized["note"] = note
    if featured is True:
        normalized["featured"] = True
    return normalized


def load_candidates(policy: dict[str, Any]) -> dict[str, Any]:
    try:
        config = json.loads(CANDIDATES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Could not read {CANDIDATES_FILE}: {error}")
    if not isinstance(config, dict) or config.get("schema_version") != 2:
        fail("Directory candidate configuration has an unsupported schema")
    directory = config.get("directory")
    if not isinstance(directory, dict):
        fail("Directory candidate configuration has no directory target")
    directory_repository = require_text(
        directory.get("repository"), "directory.repository"
    )
    if not REPOSITORY.fullmatch(directory_repository):
        fail("directory.repository must be owner/name")
    branch = single_line(directory.get("branch"), "directory.branch")
    file_name = single_line(directory.get("file"), "directory.file")
    file_path = PurePosixPath(file_name)
    if (
        file_path.is_absolute()
        or ".." in file_path.parts
        or "." in file_path.parts
        or not file_name.endswith(".ts")
    ):
        fail("directory.file must be a relative TypeScript file")
    windows = config.get("windows")
    if not isinstance(windows, dict) or not isinstance(windows.get("root_ca_url"), str):
        fail("Directory candidate configuration is missing windows.root_ca_url")
    if not windows["root_ca_url"].startswith("https://"):
        fail("windows.root_ca_url must use HTTPS")

    candidates = config.get("candidates")
    if not isinstance(candidates, list):
        fail("Directory candidate configuration has no candidates")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for index, candidate in enumerate(candidates):
        label = f"candidates[{index}]"
        if not isinstance(candidate, dict):
            fail(f"{label} must be an object")
        unknown = sorted(
            set(candidate)
            - {"repository", "project", "release_assets", "macos_identity", "limits"}
        )
        if unknown:
            fail(f"{label} has unknown fields: {', '.join(unknown)}")
        repository = require_text(candidate.get("repository"), f"{label}.repository")
        if not REPOSITORY.fullmatch(repository):
            fail(f"{label}.repository must be owner/name")
        if repository in seen:
            fail(f"{label}.repository is duplicated")
        seen.add(repository)
        if repository not in policy["entries"]:
            fail(f"{repository} is not authorized by the central signing policy")
        project = normalize_project(candidate, label)

        assets = candidate.get("release_assets")
        if not isinstance(assets, dict):
            fail(f"{label}.release_assets must be an object")
        windows_asset = assets.get("windows")
        macos_asset = assets.get("macos")
        package_asset = assets.get("package")
        for name, value in (("windows", windows_asset), ("macos", macos_asset)):
            if not isinstance(value, dict):
                fail(f"{label}.release_assets.{name} must be an object")
            safe_asset(value.get("asset"), f"{label}.release_assets.{name}.asset")
        if package_asset is not None:
            if not isinstance(package_asset, dict):
                fail(f"{label}.release_assets.package must be an object")
            safe_asset(package_asset.get("asset"), f"{label}.release_assets.package.asset")
        safe_member(
            windows_asset.get("member"),
            f"{label}.release_assets.windows.member",
        )
        policy_files = policy["entries"][repository].get("files")
        if not isinstance(policy_files, list) or not all(
            isinstance(value, str) and value for value in policy_files
        ):
            fail(f"{repository} has no authorized file list in the central policy")
        member = windows_asset["member"]
        policy_basenames = {PurePosixPath(value).name for value in policy_files}
        if member not in policy_files and PurePosixPath(member).name not in policy_basenames:
            fail(
                f"{label}.release_assets.windows.member is not an authorized "
                f"central-signing artifact: {member}"
            )
        safe_member(
            macos_asset.get("member"),
            f"{label}.release_assets.macos.member",
        )
        if package_asset is not None:
            safe_member(
                package_asset.get("windows_member"),
                f"{label}.release_assets.package.windows_member",
            )
            safe_member(
                package_asset.get("macos_member"),
                f"{label}.release_assets.package.macos_member",
            )
        if windows_asset.get("evidence_member") is not None:
            safe_member(
                windows_asset["evidence_member"],
                f"{label}.release_assets.windows.evidence_member",
            )

        identity = candidate.get("macos_identity")
        if not isinstance(identity, dict):
            fail(f"{label}.macos_identity must be an object")
        authority = require_text(identity.get("authority"), f"{label}.macos_identity.authority")
        team_id = require_text(identity.get("team_id"), f"{label}.macos_identity.team_id")
        if not authority.startswith("Developer ID Application: "):
            fail(f"{label}.macos_identity.authority must name a Developer ID Application")
        if not authority.endswith(f"({team_id})"):
            fail(f"{label}.macos_identity.authority must end with the team ID")

        limits = dict(DEFAULT_LIMITS)
        if candidate.get("limits") is not None:
            if not isinstance(candidate["limits"], dict):
                fail(f"{label}.limits must be an object")
            for key, value in candidate["limits"].items():
                if key not in DEFAULT_LIMITS:
                    fail(f"{label}.limits has an unknown field: {key}")
                if not isinstance(value, int) or value <= 0:
                    fail(f"{label}.limits.{key} must be a positive integer")
                limits[key] = value
        if limits["member_bytes"] > limits["expanded_bytes"]:
            fail(f"{label}.limits.member_bytes must not exceed expanded_bytes")

        normalized.append(
            {
                "repository": repository,
                "project": project,
                "release_assets": {
                    "windows": windows_asset,
                    "macos": macos_asset,
                    "package": package_asset,
                },
                "macos_identity": {"authority": authority, "team_id": team_id},
                "limits": limits,
            }
        )
    return {
        "directory": {
            "repository": directory_repository,
            "branch": branch,
            "file": file_name,
        },
        "windows": windows,
        "candidates": normalized,
    }


def load_directory_config() -> dict[str, Any]:
    try:
        config = json.loads(CANDIDATES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Could not read {CANDIDATES_FILE}: {error}")
    if not isinstance(config, dict) or config.get("schema_version") != 2:
        fail("Directory candidate configuration has an unsupported schema")
    directory = config.get("directory")
    if not isinstance(directory, dict):
        fail("Directory candidate configuration has no directory target")
    directory_repository = require_text(
        directory.get("repository"), "directory.repository"
    )
    if not REPOSITORY.fullmatch(directory_repository):
        fail("directory.repository must be owner/name")
    branch = single_line(directory.get("branch"), "directory.branch")
    file_name = single_line(directory.get("file"), "directory.file")
    file_path = PurePosixPath(file_name)
    if (
        file_path.is_absolute()
        or ".." in file_path.parts
        or "." in file_path.parts
        or not file_name.endswith(".ts")
    ):
        fail("directory.file must be a relative TypeScript file")
    windows = config.get("windows")
    if not isinstance(windows, dict) or not isinstance(windows.get("root_ca_url"), str):
        fail("Directory candidate configuration is missing windows.root_ca_url")
    if not windows["root_ca_url"].startswith("https://"):
        fail("windows.root_ca_url must use HTTPS")
    identity = config.get("macos_identity", DEFAULT_MACOS_IDENTITY)
    if not isinstance(identity, dict):
        fail("macos_identity must be an object")
    authority = require_text(identity.get("authority"), "macos_identity.authority")
    team_id = require_text(identity.get("team_id"), "macos_identity.team_id")
    if not authority.startswith("Developer ID Application: "):
        fail("macos_identity.authority must name a Developer ID Application")
    if not authority.endswith(f"({team_id})"):
        fail("macos_identity.authority must end with the team ID")
    return {
        "directory": {
            "repository": directory_repository,
            "branch": branch,
            "file": file_name,
        },
        "windows": windows,
        "macos_identity": {"authority": authority, "team_id": team_id},
    }


def run_command(command: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        fail(f"Required command is not installed: {command[0]}")
    except subprocess.TimeoutExpired:
        fail(f"Command timed out after {timeout}s: {' '.join(command)}")


def gh_json(endpoint: str) -> Any:
    result = run_command(["gh", "api", endpoint], timeout=60)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        fail(f"GitHub API {endpoint} failed: {detail}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        fail(f"GitHub API {endpoint} returned invalid JSON: {error}")


def gh_raw(endpoint: str) -> str:
    result = run_command(
        ["gh", "api", "-H", "Accept: application/vnd.github.raw", endpoint],
        timeout=60,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        fail(f"GitHub API {endpoint} failed: {detail}")
    return result.stdout


def normalize_repository_input(value: Any) -> str:
    repository = require_text(value, "repository")
    if "://" in repository or repository.startswith("git@"):
        fail("repository must be a name or owner/name, not a URL")
    if "/" not in repository:
        repository = f"miyako/{repository}"
    if not REPOSITORY.fullmatch(repository):
        fail("repository must be a project name or owner/name")
    return repository


def directory_projects_text(config: dict[str, Any]) -> str:
    directory = config["directory"]
    return gh_raw(
        f"repos/{directory['repository']}/contents/{directory['file']}"
        f"?ref={directory['branch']}"
    )


def repository_readiness(
    repository: str, info: dict[str, Any]
) -> dict[str, Any]:
    if info.get("private") is True:
        fail(f"{repository} is private")
    if info.get("archived") is True:
        fail(f"{repository} is archived")
    if info.get("disabled") is True:
        fail(f"{repository} is disabled")
    return {"ready": True, "url": f"https://github.com/{repository}"}


def site_readiness(candidate: dict[str, Any]) -> dict[str, Any]:
    repository = candidate["repository"]
    info = gh_json(f"repos/{repository}")
    if not isinstance(info, dict):
        fail(f"{repository} metadata is malformed")
    return repository_readiness(repository, info)


def fetch_release(repository: str) -> dict[str, Any]:
    data = gh_json(f"repos/{repository}/releases/latest")
    if not isinstance(data, dict):
        fail(f"{repository} latest release metadata is malformed")
    tag = require_text(data.get("tag_name"), f"{repository} latest release tag")
    assets = data.get("assets")
    if not isinstance(assets, list) or not assets:
        fail(f"{repository} latest release has no assets")
    by_name: dict[str, dict[str, Any]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            fail(f"{repository} latest release has a malformed asset")
        name = require_text(asset.get("name"), f"{repository} asset name")
        if name in by_name:
            fail(f"{repository} latest release has duplicate asset {name}")
        if asset.get("state") != "uploaded":
            fail(f"{repository} asset {name} is not uploaded")
        size = asset.get("size")
        if not isinstance(size, int) or size < 0:
            fail(f"{repository} asset {name} has a malformed size")
        by_name[name] = asset
    return {
        "tag": tag,
        "published_at": data.get("published_at"),
        "html_url": data.get("html_url"),
        "assets": by_name,
    }


def download_asset(
    repository: str,
    tag: str,
    asset_name: str,
    workdir: Path,
    limit: int,
) -> tuple[Path, str, int]:
    destination = workdir / asset_name
    destination.parent.mkdir(parents=True, exist_ok=True)
    result = run_command(
        [
            "gh",
            "release",
            "download",
            tag,
            "--repo",
            repository,
            "--pattern",
            asset_name,
            "--dir",
            str(destination.parent),
            "--clobber",
        ],
        timeout=600,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        fail(f"Could not download {repository} {asset_name}: {detail}")
    if not destination.is_file():
        fail(f"Download of {repository} {asset_name} produced no file")
    digest, size = sha256_file(destination, limit)
    return destination, digest, size


def read_zip_member(
    archive: Path,
    member: str,
    limits: dict[str, int],
) -> bytes:
    try:
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                fail(f"{archive.name} contains duplicate member names")
            if len(infos) > limits["file_count"]:
                fail(f"{archive.name} contains too many members")
            if sum(info.file_size for info in infos) > limits["expanded_bytes"]:
                fail(f"{archive.name} expands past the configured limit")
            matches = [info for info in infos if info.filename == member]
            if len(matches) != 1:
                fail(f"{archive.name} must contain exactly one {member}")
            info = matches[0]
            if info.is_dir():
                fail(f"{archive.name} member {member} is a directory")
            if info.flag_bits & 0x1:
                fail(f"{archive.name} member {member} is encrypted")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                fail(f"{archive.name} member {member} is a symbolic link")
            if info.file_size > limits["member_bytes"]:
                fail(f"{archive.name} member {member} exceeds the configured size limit")
            with bundle.open(info) as stream:
                data = stream.read(limits["member_bytes"] + 1)
            if len(data) > limits["member_bytes"]:
                fail(f"{archive.name} member {member} exceeds the configured size limit")
            return data
    except zipfile.BadZipFile as error:
        fail(f"{archive.name} is not a readable ZIP archive: {error}")


def inspect_zip(archive: Path, limits: dict[str, int]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "windows": [],
        "macos": [],
        "evidence": [],
        "warnings": [],
        "error": None,
    }
    try:
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                result["error"] = f"{archive.name} contains duplicate member names"
                return result
            if len(infos) > limits["file_count"]:
                result["error"] = f"{archive.name} contains too many members"
                return result
            if sum(info.file_size for info in infos) > limits["expanded_bytes"]:
                result["error"] = f"{archive.name} expands past the configured limit"
                return result
            for info in infos:
                name = info.filename
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    result["warnings"].append(f"{name} is encrypted; skipped")
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    result["warnings"].append(f"{name} is a symbolic link; skipped")
                    continue
                if info.file_size > limits["member_bytes"]:
                    result["warnings"].append(
                        f"{name} exceeds the member size limit; not classified"
                    )
                    continue
                with bundle.open(info) as stream:
                    head = stream.read(min(info.file_size, 65536))
                if is_pe(head):
                    result["windows"].append(name)
                elif is_macho(head):
                    result["macos"].append(name)
                if name.endswith(".signing-evidence.json"):
                    result["evidence"].append(name)
    except zipfile.BadZipFile as error:
        result["error"] = f"{archive.name} is not a readable ZIP archive: {error}"
    return result


def is_pe(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    if offset + 26 > len(data) or data[offset : offset + 4] != b"PE\0\0":
        return False
    machine = int.from_bytes(data[offset + 4 : offset + 6], "little")
    optional_magic = int.from_bytes(data[offset + 24 : offset + 26], "little")
    return machine in {0x14C, 0x8664, 0xAA64} and optional_magic in {0x10B, 0x20B}


def is_macho(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] in MACHO_MAGICS


def policy_member_matches(member: str, policy_path: str) -> bool:
    if "/" in policy_path:
        return member == policy_path or member.endswith(f"/{policy_path}")
    return PurePosixPath(member).name == policy_path


def evidence_member_for(member: str, evidence_members: list[str]) -> str | None:
    expected_suffix = ".signing-evidence.json"
    basename = PurePosixPath(member).name
    directory = str(PurePosixPath(member).parent)
    matches = []
    for candidate in evidence_members:
        candidate_path = PurePosixPath(candidate)
        if candidate == f"{member}{expected_suffix}":
            matches.append(candidate)
            continue
        if (
            candidate_path.name == f"{basename}{expected_suffix}"
            and str(candidate_path.parent) == directory
        ):
            matches.append(candidate)
    if len(matches) > 1:
        fail(f"multiple signing-evidence members match {member}: {', '.join(matches)}")
    return matches[0] if matches else None


def select_windows_members(
    inspection: dict[str, Any], policy_entry: dict[str, Any]
) -> list[dict[str, str | None]]:
    files = policy_entry.get("files")
    if not isinstance(files, list) or not files:
        fail("central signing policy has no authorized files for this repository")
    selected = []
    for policy_path in files:
        if not isinstance(policy_path, str):
            fail("central signing policy has a malformed file entry")
        safe_member(policy_path, "central signing policy file")
        matches = [
            member
            for member in inspection["windows"]
            if policy_member_matches(member, policy_path)
        ]
        if len(matches) != 1:
            detail = ", ".join(matches) if matches else "none"
            fail(
                f"policy file {policy_path} matches {len(matches)} PE members "
                f"({detail}) in the repository ZIP"
            )
        member = matches[0]
        selected.append(
            {
                "policy_path": policy_path,
                "member": member,
                "evidence_member": evidence_member_for(
                    member, inspection["evidence"]
                ),
            }
        )
    return selected


def select_macos_members(inspection: dict[str, Any]) -> list[str]:
    members = [
        member
        for member in inspection["macos"]
        if "/bin/macOS/" in f"/{member}/"
    ]
    if not members:
        fail("no macOS Mach-O member found under bin/macOS in the repository ZIP")
    return members


def select_discovery(inspections: dict[str, dict[str, Any]]) -> dict[str, Any]:
    warnings: list[str] = []
    mixed = [
        asset
        for asset, inspection in inspections.items()
        if inspection.get("windows") and inspection.get("macos")
    ]
    mixed_assets = set(mixed)

    def options(kind: str, exclude_mixed: bool = False) -> list[tuple[str, str]]:
        return [
            (asset, member)
            for asset, inspection in inspections.items()
            for member in inspection.get(kind, [])
            if not (exclude_mixed and asset in mixed_assets)
        ]

    windows = options("windows", exclude_mixed=True) or options("windows")
    macos = options("macos", exclude_mixed=True) or options("macos")
    selection: dict[str, Any] = {
        "windows": None,
        "macos": None,
        "package": None,
        "evidence_member": None,
        "warnings": warnings,
    }
    if len(windows) == 1:
        selection["windows"] = windows[0]
    elif windows:
        warnings.append(
            "multiple Windows PE members found; select one manually: "
            + ", ".join(f"{asset}:{member}" for asset, member in windows)
        )
    else:
        warnings.append("no Windows PE member found in the release ZIPs")
    if len(macos) == 1:
        selection["macos"] = macos[0]
    elif macos:
        warnings.append(
            "multiple macOS Mach-O members found; select one manually: "
            + ", ".join(f"{asset}:{member}" for asset, member in macos)
        )
    else:
        warnings.append("no macOS Mach-O member found in the release ZIPs")
    if selection["windows"]:
        asset = selection["windows"][0]
        evidence = inspections[asset].get("evidence", [])
        if len(evidence) == 1:
            selection["evidence_member"] = evidence[0]
        elif evidence:
            warnings.append(
                f"multiple signing-evidence members found in {asset}; select one manually"
            )
    if len(mixed) == 1:
        asset = mixed[0]
        windows_members = inspections[asset]["windows"]
        macos_members = inspections[asset]["macos"]
        if len(windows_members) == 1 and len(macos_members) == 1:
            selection["package"] = (asset, windows_members[0], macos_members[0])
        else:
            warnings.append(
                f"{asset} contains both platforms but multiple binary members; "
                "configure the package members manually"
            )
    elif mixed:
        warnings.append(
            "multiple ZIPs contain both PE and Mach-O members; configure the package manually"
        )
    return selection


def default_project(
    repository: str, info: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    repo_name = info.get("name")
    if not isinstance(repo_name, str) or not repo_name:
        repo_name = repository.split("/", 1)[1]
    words = [part for part in re.split(r"[-_\s]+", repo_name) if part]
    name = " ".join(words).title() or repo_name
    topics = info.get("topics")
    topics = (
        [topic for topic in topics if isinstance(topic, str)]
        if isinstance(topics, list)
        else []
    )
    lowered = {topic.lower() for topic in topics}
    if "4d-plugin" in lowered:
        category = "Plugin"
    elif "4d-component" in lowered:
        category = "Component"
    else:
        category = "Component"
        warnings.append("category defaulted to Component; review it")
    tags: list[str] = []
    for topic in topics:
        tag = re.sub(r"[^a-z0-9-]+", "-", topic.lower()).strip("-")
        if not tag or tag in {"4d", "4d-plugin", "4d-component", "plugin", "component"}:
            continue
        if tag not in tags:
            tags.append(tag)
    if tags:
        tags = tags[:5]
    else:
        slug = repo_name.lower()
        for prefix in ("4d-plugin-", "4d-component-", "4d-", "plugin-", "component-"):
            if slug.startswith(prefix):
                slug = slug[len(prefix) :]
                break
        derived = []
        for part in re.split(r"[-_\s]+", slug):
            tag = re.sub(r"[^a-z0-9-]+", "-", part).strip("-")
            if tag and tag not in {"4d", "plugin", "component"} and tag not in derived:
                derived.append(tag)
        tags = derived[:3] or [category.lower()]
        if tags == [category.lower()]:
            warnings.append("tags defaulted from the category; add descriptive tags")
        else:
            warnings.append("tags derived from the repository name; review them")
    description = info.get("description")
    if isinstance(description, str) and description.strip():
        description = re.sub(r"\s+", " ", description).strip()
    else:
        description = f"TODO: describe {name}."
        warnings.append("repository description is empty; replace the placeholder")
    project = {
        "name": name,
        "description": description,
        "category": category,
        "tags": tags,
    }
    language = info.get("language")
    if isinstance(language, str) and language.strip():
        project["language"] = language.strip()
    warnings.append("review the generated name, description and tags")
    return project, warnings


def prepare_root_ca(url: str, expected_sha: str, workdir: Path) -> Path:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read(1024 * 1024 + 1)
    except (urllib.error.URLError, OSError) as error:
        fail(f"Could not download the Microsoft root CA: {error}")
    if len(data) > 1024 * 1024:
        fail("Microsoft root CA download is unexpectedly large")
    if sha256(data) != expected_sha:
        fail("Microsoft root CA does not match the pinned policy hash")
    der = workdir / "microsoft-root.der"
    pem = workdir / "microsoft-root.pem"
    der.write_bytes(data)
    result = run_command(
        ["openssl", "x509", "-inform", "DER", "-in", str(der), "-out", str(pem)]
    )
    if result.returncode or not pem.is_file():
        detail = result.stderr.strip() or "no output"
        fail(f"Could not convert the Microsoft root CA to PEM: {detail}")
    return pem


def first_subject(output: str) -> str | None:
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Subject:"):
            return stripped[len("Subject:") :].strip()
    return None


def verify_windows(
    executable: Path,
    root_pem: Path,
    expected_subject: str,
    policy: dict[str, Any],
    evidence: bytes | None,
    policy_entry: dict[str, Any],
) -> dict[str, Any]:
    data = executable.read_bytes()
    if not is_pe(data):
        fail(f"{executable.name} is not a PE executable")
    result = run_command(
        [
            "osslsigncode",
            "verify",
            "-CAfile",
            str(root_pem),
            "-TSA-CAfile",
            str(root_pem),
            "-ignore-crl",
            str(executable),
        ],
        timeout=120,
    )
    output = f"{result.stdout}\n{result.stderr}"
    errors = []
    if result.returncode:
        errors.append(f"osslsigncode exited {result.returncode}")
    for required in (
        "Succeeded",
        "Number of verified signatures: 1",
        "Timestamp Server Signature verification: ok",
        "Signature verification: ok",
        "Microsoft Identity Verification Root Certificate Authority 2020",
    ):
        if required not in output:
            errors.append(f"osslsigncode did not report: {required}")
    subject = first_subject(output)
    if subject is None:
        errors.append("osslsigncode did not report a signer subject")
    elif normalize_dn(subject) != normalize_dn(expected_subject):
        errors.append(
            f"Windows signer subject is {subject!r}, expected {expected_subject!r}"
        )
    timestamp = None
    match = re.search(r"Signature verification time:\s*(.+)", output)
    if match:
        timestamp = match.group(1).strip()
    if errors:
        fail("; ".join(errors))

    evidence_checks = {}
    if evidence is not None:
        evidence_checks = verify_windows_evidence(
            evidence,
            executable.name,
            sha256(data),
            policy,
            policy_entry,
        )
    return {
        "sha256": sha256(data),
        "subject": subject,
        "timestamp": timestamp,
        "evidence": evidence_checks,
    }


def verify_windows_evidence(
    data: bytes,
    member: str,
    binary_sha256: str,
    policy: dict[str, Any],
    policy_entry: dict[str, Any],
) -> dict[str, Any]:
    try:
        evidence = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"{member} signing evidence is unreadable: {error}")
    if not isinstance(evidence, dict) or evidence.get("schema_version") != 1:
        fail(f"{member} signing evidence has an unsupported schema")
    source = evidence.get("source")
    files = evidence.get("files")
    if not isinstance(source, dict) or not isinstance(files, list) or len(files) != 1:
        fail(f"{member} signing evidence is malformed")
    item = files[0]
    signature = item.get("signature") if isinstance(item, dict) else None
    if not isinstance(signature, dict):
        fail(f"{member} signing evidence has no signature record")
    allowed_workflows = {
        policy_entry.get("caller_workflow_ref"),
        *(policy_entry.get("additional_caller_workflow_refs") or []),
    }
    checks = (
        (source.get("repository") == policy_entry.get("repository"), "repository"),
        (
            str(source.get("repository_id")) == str(policy_entry.get("repository_id")),
            "repository ID",
        ),
        (str(source.get("owner_id")) == str(policy_entry.get("owner_id")), "owner ID"),
        (source.get("workflow_ref") in allowed_workflows, "caller workflow"),
        (
            isinstance(source.get("service_workflow_ref"), str)
            and SERVICE_WORKFLOW.fullmatch(source["service_workflow_ref"]) is not None,
            "service workflow",
        ),
        (source.get("ref") == "refs/heads/main", "main ref"),
        (source.get("event") == "workflow_dispatch", "dispatch event"),
        (HEX40.fullmatch(str(source.get("commit", ""))) is not None, "commit"),
        (str(source.get("run_id", "")).isdigit(), "run ID"),
        (str(source.get("run_attempt", "")).isdigit(), "run attempt"),
        (str(source.get("artifact_id", "")).isdigit(), "artifact ID"),
        (
            HEX64.fullmatch(str(source.get("artifact_sha256", ""))) is not None,
            "artifact SHA-256",
        ),
        (
            source.get("policy_ref") == "miyako/4d-windows-signing@refs/heads/main",
            "policy ref",
        ),
        (HEX40.fullmatch(str(source.get("policy_sha", ""))) is not None, "policy SHA"),
        (item.get("path") == member, "member path"),
        (
            HEX64.fullmatch(str(item.get("original_sha256", ""))) is not None,
            "original SHA-256",
        ),
        (item.get("signed_sha256") == binary_sha256, "signed SHA-256"),
        (item.get("original_sha256") != item.get("signed_sha256"), "changed bytes"),
        (signature.get("valid") is True, "valid flag"),
        (signature.get("timestamped") is True, "timestamped flag"),
        (
            isinstance(signature.get("subject"), str)
            and normalize_dn(signature["subject"])
            == normalize_dn(policy["expected_subject"]),
            "subject",
        ),
        (signature.get("profile_eku") == policy["profile_eku"], "profile EKU"),
        (
            str(signature.get("signer_root_sha256", "")).lower() in policy["signer_roots"],
            "signer root",
        ),
        (
            str(signature.get("timestamp_root_sha256", "")).lower()
            in policy["timestamp_roots"],
            "timestamp root",
        ),
    )
    failed = [label for passed, label in checks if not passed]
    if failed:
        fail(f"{member} signing evidence disagrees on: {', '.join(failed)}")
    return {
        "verified": True,
        "policy_sha": source["policy_sha"],
        "service_workflow_ref": source["service_workflow_ref"],
    }


def parse_codesign_details(output: str) -> dict[str, Any]:
    authorities = [
        line.split("=", 1)[1].strip()
        for line in output.splitlines()
        if line.startswith("Authority=")
    ]
    values = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    flags_match = re.search(r"\bflags=(\S+)", output)
    return {
        "authorities": authorities,
        "team_id": values.get("TeamIdentifier"),
        "flags": flags_match.group(1) if flags_match else "",
        "timestamp": values.get("Timestamp"),
    }


def discover_macos_identity(member: Path) -> dict[str, Any]:
    if not shutil.which("codesign"):
        return {
            "available": False,
            "verified": False,
            "authority": None,
            "team_id": None,
            "warnings": ["codesign is not available; macOS identity not detected"],
        }
    details = run_command(["codesign", "-dvvv", str(member)])
    parsed = parse_codesign_details(f"{details.stdout}\n{details.stderr}")
    verify = run_command(["codesign", "--verify", "--strict", str(member)])
    warnings = []
    if not parsed["authorities"]:
        warnings.append("codesign reported no certificate authorities")
    if not parsed["team_id"]:
        warnings.append("codesign reported no TeamIdentifier")
    if verify.returncode:
        detail = (verify.stdout + verify.stderr).strip()
        warnings.append(f"codesign verification failed: {detail}")
    return {
        "available": True,
        "verified": verify.returncode == 0,
        "authority": parsed["authorities"][0] if parsed["authorities"] else None,
        "team_id": parsed["team_id"],
        "flags": parsed["flags"],
        "timestamp": parsed["timestamp"],
        "authorities": parsed["authorities"],
        "warnings": warnings,
    }


def verify_macos(member: Path, identity: dict[str, str]) -> dict[str, Any]:
    data = member.read_bytes()
    if not is_macho(data):
        fail(f"{member.name} is not a Mach-O binary")
    result = run_command(
        ["codesign", "--verify", "--strict", "--verbose=4", str(member)]
    )
    if result.returncode:
        detail = (result.stdout + result.stderr).strip()
        fail(f"codesign verification failed: {detail}")

    details = run_command(["codesign", "-dvvv", str(member)])
    parsed = parse_codesign_details(f"{details.stdout}\n{details.stderr}")
    authorities = parsed["authorities"]
    flags = parsed["flags"]
    timestamp = parsed["timestamp"]

    errors = []
    if not authorities:
        errors.append("codesign reported no certificate authorities")
    else:
        if authorities[0] != identity["authority"]:
            errors.append(
                f"macOS signing authority is {authorities[0]!r}, "
                f"expected {identity['authority']!r}"
            )
        if "Developer ID Certification Authority" not in authorities:
            errors.append("macOS signature does not chain to Developer ID")
        if "Apple Root CA" not in authorities:
            errors.append("macOS signature does not chain to Apple Root CA")
    if parsed["team_id"] != identity["team_id"]:
        errors.append(
            f"macOS team ID is {parsed['team_id']!r}, "
            f"expected {identity['team_id']!r}"
        )
    if "(runtime)" not in flags:
        errors.append("macOS signature is missing the hardened runtime flag")
    if not timestamp or timestamp.lower() == "none":
        errors.append("macOS signature has no secure timestamp")
    if errors:
        fail("; ".join(errors))
    return {
        "sha256": sha256(data),
        "authority": authorities[0],
        "team_id": parsed["team_id"],
        "flags": flags,
        "timestamp": timestamp,
        "notarization": probe_notarization(member),
    }


def probe_notarization(member: Path) -> dict[str, str]:
    result = {}
    if shutil.which("stapler"):
        stapler = run_command(["xcrun", "stapler", "validate", str(member)], timeout=60)
        detail = (stapler.stdout + stapler.stderr).strip().splitlines()
        result["stapler"] = "valid" if stapler.returncode == 0 else (detail[-1] if detail else "failed")
    if shutil.which("spctl"):
        spctl = run_command(["spctl", "-a", "-t", "exec", "-vv", str(member)], timeout=60)
        detail = (spctl.stdout + spctl.stderr).strip().splitlines()
        result["spctl"] = "accepted" if spctl.returncode == 0 else (detail[0] if detail else "failed")
    result["note"] = (
        "A standalone Mach-O is not stapled; its notarization ticket is served "
        "online at launch, so notarization is not independently proven here."
    )
    return result


def verify_candidate(
    candidate: dict[str, Any],
    config: dict[str, Any],
    policy: dict[str, Any],
    workdir: Path,
) -> dict[str, Any]:
    repository = candidate["repository"]
    result: dict[str, Any] = {
        "repository": repository,
        "name": candidate["project"]["name"],
        "release": None,
        "windows": {"ok": False, "errors": []},
        "macos": {"ok": False, "errors": []},
        "package": {"ok": False, "errors": []},
        "directory": {"ready": False, "errors": []},
        "qualified": False,
        "errors": [],
    }
    try:
        release = fetch_release(repository)
    except QualifyError as error:
        result["errors"].append(str(error))
        return result
    result["release"] = {
        "tag": release["tag"],
        "published_at": release["published_at"],
        "html_url": release["html_url"],
    }

    required_assets = {
        "windows": candidate["release_assets"]["windows"]["asset"],
        "macos": candidate["release_assets"]["macos"]["asset"],
    }
    package_spec = candidate["release_assets"].get("package")
    if package_spec is not None:
        required_assets["package"] = package_spec["asset"]
    limits = candidate["limits"]
    for role, name in required_assets.items():
        if name not in release["assets"]:
            result[role]["errors"].append(f"latest release has no {name}")
        elif release["assets"][name]["size"] > limits["asset_bytes"]:
            result[role]["errors"].append(
                f"{name} exceeds the {limits['asset_bytes']}-byte download limit"
            )
    if any(result[role]["errors"] for role in required_assets):
        result["errors"].extend(
            error
            for role in required_assets
            for error in result[role]["errors"]
        )
        return result

    cache: dict[str, tuple[Path, str, int]] = {}

    def asset(name: str) -> tuple[Path, str, int]:
        if name not in cache:
            cache[name] = download_asset(
                repository, release["tag"], name, workdir / name, limits["asset_bytes"]
            )
        return cache[name]

    root_sha = sorted(policy["signer_roots"])[0]
    try:
        windows_archive, windows_archive_sha, windows_archive_size = asset(
            required_assets["windows"]
        )
        windows_spec = candidate["release_assets"]["windows"]
        windows_bytes = read_zip_member(windows_archive, windows_spec["member"], limits)
        windows_path = workdir / "windows" / windows_spec["member"]
        windows_path.parent.mkdir(parents=True, exist_ok=True)
        windows_path.write_bytes(windows_bytes)
        evidence = None
        if windows_spec.get("evidence_member"):
            evidence = read_zip_member(
                windows_archive, windows_spec["evidence_member"], limits
            )
        root_pem = prepare_root_ca(
            config["windows"]["root_ca_url"], root_sha, workdir
        )
        windows = verify_windows(
            windows_path,
            root_pem,
            policy["expected_subject"],
            policy,
            evidence,
            policy["entries"][repository],
        )
        windows.update(
            {
                "ok": True,
                "errors": [],
                "asset": required_assets["windows"],
                "asset_sha256": windows_archive_sha,
                "asset_size": windows_archive_size,
                "member": windows_spec["member"],
            }
        )
        result["windows"] = windows
    except QualifyError as error:
        result["windows"]["errors"].append(str(error))

    try:
        macos_archive, macos_archive_sha, macos_archive_size = asset(
            required_assets["macos"]
        )
        macos_spec = candidate["release_assets"]["macos"]
        macos_bytes = read_zip_member(macos_archive, macos_spec["member"], limits)
        macos_path = workdir / "macos" / macos_spec["member"]
        macos_path.parent.mkdir(parents=True, exist_ok=True)
        macos_path.write_bytes(macos_bytes)
        macos = verify_macos(macos_path, candidate["macos_identity"])
        macos.update(
            {
                "ok": True,
                "errors": [],
                "asset": required_assets["macos"],
                "asset_sha256": macos_archive_sha,
                "asset_size": macos_archive_size,
                "member": macos_spec["member"],
            }
        )
        result["macos"] = macos
    except QualifyError as error:
        result["macos"]["errors"].append(str(error))

    if package_spec is None:
        result["package"] = {"ok": True, "skipped": True, "errors": []}
    elif result["windows"]["ok"] and result["macos"]["ok"]:
        try:
            package_archive, package_sha, package_size = asset(
                required_assets["package"]
            )
            package_windows = read_zip_member(
                package_archive, package_spec["windows_member"], limits
            )
            package_macos = read_zip_member(
                package_archive, package_spec["macos_member"], limits
            )
            if sha256(package_windows) != result["windows"]["sha256"]:
                fail("package Windows binary differs from the verified Windows asset")
            if sha256(package_macos) != result["macos"]["sha256"]:
                fail("package macOS binary differs from the verified macOS asset")
            result["package"] = {
                "ok": True,
                "errors": [],
                "asset": required_assets["package"],
                "asset_sha256": package_sha,
                "asset_size": package_size,
                "windows_sha256": sha256(package_windows),
                "macos_sha256": sha256(package_macos),
            }
        except QualifyError as error:
            result["package"]["errors"].append(str(error))
    else:
        result["package"]["errors"].append("skipped because a platform signature failed")

    try:
        readiness = site_readiness(candidate)
        result["directory"] = {**readiness, "errors": []}
    except QualifyError as error:
        result["directory"]["errors"].append(str(error))

    result["qualified"] = (
        result["windows"].get("ok") is True
        and result["macos"].get("ok") is True
        and result["package"].get("ok") is True
        and result["directory"].get("ready") is True
    )
    for role in ("windows", "macos", "package", "directory"):
        result["errors"].extend(result[role]["errors"])
    return result


def check_repository(
    repository_input: str,
    check_windows: bool,
    check_macos: bool,
    config: dict[str, Any],
    policy: dict[str, Any] | None,
    workdir: Path,
) -> dict[str, Any]:
    repository = normalize_repository_input(repository_input)
    result: dict[str, Any] = {
        "repository": repository,
        "name": None,
        "project": None,
        "release": None,
        "checks": {"windows": check_windows, "macos": check_macos},
        "windows": {
            "ok": not check_windows,
            "skipped": not check_windows,
            "errors": [],
        },
        "macos": {
            "ok": not check_macos,
            "skipped": not check_macos,
            "errors": [],
        },
        "package": {"ok": True, "skipped": True, "errors": []},
        "directory": {"ready": False, "already_listed": False, "errors": []},
        "warnings": [],
        "qualified": False,
        "errors": [],
    }
    try:
        info = gh_json(f"repos/{repository}")
        if not isinstance(info, dict):
            fail(f"{repository} metadata is malformed")
        project, project_warnings = default_project(repository, info)
        result["project"] = normalize_project(
            {"project": project}, f"{repository}.project"
        )
        result["name"] = result["project"]["name"]
        result["warnings"].extend(project_warnings)
    except QualifyError as error:
        result["errors"].append(str(error))
        return result

    try:
        result["directory"].update(repository_readiness(repository, info))
    except QualifyError as error:
        result["directory"]["errors"].append(str(error))

    try:
        projects_text = directory_projects_text(config)
    except QualifyError as error:
        result["directory"]["errors"].append(str(error))
        result["directory"]["ready"] = False
    else:
        if project_present(projects_text, repository):
            result["windows"] = {"ok": True, "skipped": True, "errors": []}
            result["macos"] = {"ok": True, "skipped": True, "errors": []}
            result["package"] = {
                "ok": True,
                "skipped": True,
                "errors": [],
                "reason": "repository is already listed",
            }
            result["directory"].update(
                {"ready": True, "already_listed": True, "errors": []}
            )
            result["qualified"] = True
            return result

    if check_windows:
        if policy is None or repository not in policy["entries"]:
            result["windows"]["errors"].append(
                f"{repository} is not authorized by the central signing policy"
            )
            if not check_macos:
                for role in ("windows", "macos", "package", "directory"):
                    result["errors"].extend(result[role]["errors"])
                return result

    try:
        release = fetch_release(repository)
    except QualifyError as error:
        result["errors"].append(str(error))
        for role in ("windows", "macos", "package", "directory"):
            result["errors"].extend(result[role]["errors"])
        return result
    result["release"] = {
        "tag": release["tag"],
        "published_at": release["published_at"],
        "html_url": release["html_url"],
    }

    repo_name = repository.split("/", 1)[1]
    asset_name = f"{repo_name}.zip"
    asset = release["assets"].get(asset_name)
    if asset is None:
        result["package"].update({"ok": False, "skipped": False})
        result["package"]["errors"].append(f"latest release has no {asset_name}")
        for role in ("windows", "macos", "package", "directory"):
            result["errors"].extend(result[role]["errors"])
        return result
    if asset["size"] > DEFAULT_LIMITS["asset_bytes"]:
        result["package"].update({"ok": False, "skipped": False})
        result["package"]["errors"].append(
            f"{asset_name} exceeds the {DEFAULT_LIMITS['asset_bytes']}-byte download limit"
        )
        for role in ("windows", "macos", "package", "directory"):
            result["errors"].extend(result[role]["errors"])
        return result

    try:
        archive, archive_sha, archive_size = download_asset(
            repository,
            release["tag"],
            asset_name,
            workdir,
            DEFAULT_LIMITS["asset_bytes"],
        )
        inspection = inspect_zip(archive, DEFAULT_LIMITS)
        if inspection["error"]:
            fail(inspection["error"])
        result["warnings"].extend(inspection["warnings"])
    except QualifyError as error:
        result["package"].update({"ok": False, "skipped": False})
        result["package"]["errors"].append(str(error))
        for role in ("windows", "macos", "package", "directory"):
            result["errors"].extend(result[role]["errors"])
        return result

    if check_windows and not result["windows"]["errors"]:
        try:
            if policy is None or repository not in policy["entries"]:
                fail(f"{repository} is not authorized by the central signing policy")
            policy_entry = policy["entries"][repository]
            members = select_windows_members(inspection, policy_entry)
            root_pem = prepare_root_ca(
                config["windows"]["root_ca_url"],
                sorted(policy["signer_roots"])[0],
                workdir,
            )
            verified_members = []
            member_errors = []
            for spec in members:
                member = spec["member"]
                try:
                    data = read_zip_member(archive, member, DEFAULT_LIMITS)
                    member_path = workdir / "windows" / member
                    member_path.parent.mkdir(parents=True, exist_ok=True)
                    member_path.write_bytes(data)
                    evidence = None
                    if spec.get("evidence_member"):
                        evidence = read_zip_member(
                            archive, spec["evidence_member"], DEFAULT_LIMITS
                        )
                    verified = verify_windows(
                        member_path,
                        root_pem,
                        policy["expected_subject"],
                        policy,
                        evidence,
                        policy_entry,
                    )
                    verified.update(
                        {
                            "member": member,
                            "policy_path": spec["policy_path"],
                            "evidence_member": spec.get("evidence_member"),
                        }
                    )
                    verified_members.append(verified)
                except QualifyError as error:
                    member_errors.append(f"{member}: {error}")
            if member_errors:
                result["windows"]["errors"].extend(member_errors)
            else:
                result["windows"].update(
                    {
                        "ok": True,
                        "skipped": False,
                        "errors": [],
                        "asset": asset_name,
                        "asset_sha256": archive_sha,
                        "asset_size": archive_size,
                        "members": verified_members,
                    }
                )
        except QualifyError as error:
            result["windows"]["errors"].append(str(error))

    if check_macos:
        try:
            members = select_macos_members(inspection)
            verified_members = []
            member_errors = []
            for member in members:
                try:
                    data = read_zip_member(archive, member, DEFAULT_LIMITS)
                    member_path = workdir / "macos" / member
                    member_path.parent.mkdir(parents=True, exist_ok=True)
                    member_path.write_bytes(data)
                    verified = verify_macos(member_path, config["macos_identity"])
                    verified["member"] = member
                    verified_members.append(verified)
                except QualifyError as error:
                    member_errors.append(f"{member}: {error}")
            if member_errors:
                result["macos"]["errors"].extend(member_errors)
            else:
                result["macos"].update(
                    {
                        "ok": True,
                        "skipped": False,
                        "errors": [],
                        "asset": asset_name,
                        "asset_sha256": archive_sha,
                        "asset_size": archive_size,
                        "members": verified_members,
                    }
                )
        except QualifyError as error:
            result["macos"]["errors"].append(str(error))

    result["package"] = {
        "ok": True,
        "skipped": True,
        "errors": [],
        "asset": asset_name,
        "asset_sha256": archive_sha,
        "asset_size": archive_size,
        "reason": "repository ZIP is the installable package",
    }
    result["qualified"] = (
        result["windows"].get("ok") is True
        and result["macos"].get("ok") is True
        and result["directory"].get("ready") is True
    )
    for role in ("windows", "macos", "package", "directory"):
        result["errors"].extend(result[role]["errors"])
    return result


def ts_string(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\r", "")
        .replace("\n", "\\n")
    )
    return f"'{escaped}'"


def render_project(candidate: dict[str, Any]) -> str:
    project = candidate["project"]
    owner, name = candidate["repository"].split("/", 1)
    if owner == "miyako":
        repo = f"github({ts_string(name)})"
    else:
        repo = ts_string(f"https://github.com/{candidate['repository']}")
    lines = [
        "  {",
        f"    name: {ts_string(project['name'])},",
        f"    repo: {repo},",
    ]
    description = f"    description: {ts_string(project['description'])},"
    if len(description) > 100:
        lines.append("    description:")
        lines.append(f"      {ts_string(project['description'])},")
    else:
        lines.append(description)
    lines.extend(
        [
            f"    category: {ts_string(project['category'])},",
            f"    tags: [{', '.join(ts_string(tag) for tag in project['tags'])}],",
        ]
    )
    if project.get("language") is not None:
        lines.append(f"    language: {ts_string(project['language'])},")
    if project.get("note") is not None:
        lines.append(f"    note: {ts_string(project['note'])},")
    if project.get("featured") is True:
        lines.append("    featured: true,")
    lines.append("  },")
    return "\n".join(lines) + "\n"


def project_present(text: str, repository: str) -> bool:
    if f"https://github.com/{repository}" in text:
        return True
    owner, name = repository.split("/", 1)
    if owner == "miyako":
        for quote in ("'", '"'):
            if f"github({quote}{name}{quote})" in text:
                return True
    return False


def project_insertion_point(
    text: str, start: int, end: int, category: str
) -> int | None:
    pattern = re.compile(r"(?m)^  \{\n.*?^  \},\n", re.DOTALL)
    point = None
    for match in pattern.finditer(text[start:end]):
        if f"    category: '{category}'," in match.group(0):
            point = start + match.end()
    return point


def update_projects(
    projects_path: Path,
    candidates: list[dict[str, Any]],
    qualified: set[str],
) -> dict[str, Any]:
    try:
        text = projects_path.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"Could not read {projects_path}: {error}")
    if text.count(SITE_START) != 1 or text.count(SITE_END) != 1:
        fail(f"{projects_path} does not contain the expected projects array")
    start = text.index(SITE_START) + len(SITE_START)
    end = text.index(SITE_END)
    if end < start:
        fail(f"{projects_path} has a malformed projects array")
    changes = []
    for candidate in candidates:
        if candidate["repository"] not in qualified:
            continue
        start = text.index(SITE_START) + len(SITE_START)
        end = text.index(SITE_END)
        body = text[start:end]
        if project_present(body, candidate["repository"]):
            changes.append(
                {"repository": candidate["repository"], "action": "unchanged"}
            )
            continue
        rendered = render_project(candidate)
        point = project_insertion_point(
            text, start, end, candidate["project"]["category"]
        )
        if point is None:
            before = text[:end].rstrip()
            if body.strip() and not before.endswith(","):
                fail(f"{projects_path} project entries must end with a comma")
            prefix = "" if text[:end].endswith("\n") else "\n"
            text = text[:end] + prefix + rendered + text[end:]
        else:
            text = text[:point] + rendered + text[point:]
        changes.append({"repository": candidate["repository"], "action": "added"})
    return {"text": text, "changes": changes}


def write_projects(projects_path: Path, text: str) -> None:
    temporary = projects_path.with_name(projects_path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, projects_path)


def write_report(report: dict[str, Any], output: str | None) -> None:
    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def report_summary(report: dict[str, Any]) -> str:
    lines = []
    for candidate in report["candidates"]:
        result = candidate
        if result["directory"].get("already_listed"):
            status = "ALREADY LISTED"
        else:
            status = "qualified" if result["qualified"] else "NOT QUALIFIED"

        def state(role: str) -> str:
            value = result[role]
            if value.get("skipped"):
                return "skip"
            return "ok" if value.get("ok") else "fail"

        lines.append(
            f"{result['repository']} {result['release']['tag'] if result['release'] else '(no release)'}: "
            f"windows={state('windows')} "
            f"macos={state('macos')} "
            f"package={state('package')} "
            f"directory={'ready' if result['directory'].get('ready') else 'fail'} "
            f"-> {status}"
        )
        for error in result["errors"]:
            lines.append(f"  error: {error}")
    return "\n".join(lines)


def discover_candidate(
    repository: str,
    info: dict[str, Any],
    release: dict[str, Any],
    workdir: Path,
    limits: dict[str, int],
) -> dict[str, Any]:
    warnings: list[str] = []
    result: dict[str, Any] = {
        "schema_version": 1,
        "repository": repository,
        "release": {
            "tag": release["tag"],
            "published_at": release["published_at"],
            "html_url": release["html_url"],
        },
        "candidate": None,
        "assets": [],
        "macos_identity": None,
        "warnings": warnings,
        "complete": False,
    }
    if info.get("private") is True:
        warnings.append(f"{repository} is private")
    if info.get("archived") is True:
        warnings.append(f"{repository} is archived")
    if info.get("disabled") is True:
        warnings.append(f"{repository} is disabled")

    zip_assets: list[str] = []
    for name, asset in release["assets"].items():
        lowered = name.lower()
        if lowered.endswith((".msix", ".msixbundle")):
            warnings.append(
                f"{name}: MSIX assets cannot satisfy the PE + Mach-O directory gate"
            )
            continue
        if not lowered.endswith(".zip"):
            continue
        if name in {".", ".."}:
            warnings.append(f"{name}: unsafe asset name; skipped")
            continue
        try:
            safe_asset(name, f"{repository} asset")
        except QualifyError as error:
            warnings.append(str(error))
            continue
        if asset["size"] > limits["asset_bytes"]:
            warnings.append(f"{name}: exceeds the asset size limit; skipped")
            continue
        zip_assets.append(name)
    if not zip_assets:
        warnings.append("release has no usable ZIP assets")
    total = sum(release["assets"][name]["size"] for name in zip_assets)
    if total > limits["expanded_bytes"]:
        fail(
            f"{repository} ZIP assets total {total} bytes, above the "
            f"{limits['expanded_bytes']}-byte discovery limit"
        )

    inspections: dict[str, dict[str, Any]] = {}
    downloads: dict[str, Path] = {}
    for name in sorted(zip_assets):
        path, digest, size = download_asset(
            repository, release["tag"], name, workdir, limits["asset_bytes"]
        )
        downloads[name] = path
        inspection = inspect_zip(path, limits)
        inspections[name] = inspection
        entry = {
            "asset": name,
            "size": size,
            "sha256": digest,
            "windows_members": inspection["windows"],
            "macos_members": inspection["macos"],
            "evidence_members": inspection["evidence"],
            "warnings": inspection["warnings"],
        }
        if inspection["error"]:
            entry["error"] = inspection["error"]
            warnings.append(inspection["error"])
        result["assets"].append(entry)

    selection = select_discovery(inspections)
    warnings.extend(selection["warnings"])

    project, project_warnings = default_project(repository, info)
    warnings.extend(project_warnings)
    try:
        project = normalize_project({"project": project}, f"{repository}.project")
    except QualifyError as error:
        warnings.append(str(error))

    candidate: dict[str, Any] = {
        "repository": repository,
        "project": project,
        "release_assets": {},
        "limits": dict(limits),
    }
    identity = None
    if selection["macos"]:
        asset, member = selection["macos"]
        try:
            safe_member(member, f"{asset} member")
            data = read_zip_member(downloads[asset], member, limits)
            target = workdir / "identity" / re.sub(
                r"[^A-Za-z0-9_.-]", "_", f"{asset}--{Path(member).name}"
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            identity = discover_macos_identity(target)
            warnings.extend(identity.get("warnings", []))
            if identity.get("authority") and identity.get("team_id"):
                candidate["macos_identity"] = {
                    "authority": identity["authority"],
                    "team_id": identity["team_id"],
                }
        except QualifyError as error:
            warnings.append(str(error))
    if selection["windows"]:
        asset, member = selection["windows"]
        try:
            safe_member(member, f"{asset} member")
            windows = {"asset": asset, "member": member}
            if selection["evidence_member"]:
                safe_member(selection["evidence_member"], f"{asset} evidence member")
                windows["evidence_member"] = selection["evidence_member"]
            candidate["release_assets"]["windows"] = windows
        except QualifyError as error:
            warnings.append(str(error))
    if selection["macos"]:
        asset, member = selection["macos"]
        try:
            safe_member(member, f"{asset} member")
            candidate["release_assets"]["macos"] = {"asset": asset, "member": member}
        except QualifyError as error:
            warnings.append(str(error))
    if selection["package"]:
        asset, windows_member, macos_member = selection["package"]
        try:
            safe_asset(asset, f"{repository} package asset")
            safe_member(windows_member, f"{asset} package member")
            safe_member(macos_member, f"{asset} package member")
            candidate["release_assets"]["package"] = {
                "asset": asset,
                "windows_member": windows_member,
                "macos_member": macos_member,
            }
        except QualifyError as error:
            warnings.append(str(error))

    try:
        policy = load_policy()
    except QualifyError as error:
        warnings.append(f"could not check signing authorization: {error}")
    else:
        if repository not in policy["entries"]:
            warnings.append(
                f"{repository} is not authorized in policy/signing-policy.json; "
                "verification will fail until it is enrolled"
            )

    result["candidate"] = candidate
    result["macos_identity"] = identity
    result["complete"] = bool(
        candidate["release_assets"].get("windows")
        and candidate["release_assets"].get("macos")
        and candidate.get("macos_identity")
        and identity
        and identity.get("verified")
        and info.get("private") is not True
        and info.get("archived") is not True
        and info.get("disabled") is not True
    )
    if not result["complete"]:
        warnings.append(
            "draft is incomplete; review the warnings before adding it to "
            "policy/directory-candidates.json"
        )
    return result


def discover_summary(result: dict[str, Any]) -> str:
    candidate = result.get("candidate") or {}
    assets = candidate.get("release_assets") or {}
    identity = result.get("macos_identity") or {}
    return (
        f"{result['repository']} {result['release']['tag']}: "
        f"windows={'ok' if assets.get('windows') else 'missing'} "
        f"macos={'ok' if assets.get('macos') else 'missing'} "
        f"identity={'ok' if identity.get('verified') else 'missing'} "
        f"complete={'yes' if result.get('complete') else 'no'}"
    )


def command_discover(args: argparse.Namespace) -> int:
    if not REPOSITORY.fullmatch(args.repository):
        fail("discover --repository must be an owner/name repository")
    info = gh_json(f"repos/{args.repository}")
    if not isinstance(info, dict):
        fail(f"{args.repository} metadata is malformed")
    release = fetch_release(args.repository)
    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        temporary = None
    else:
        temporary = tempfile.TemporaryDirectory(prefix="directory-discover-")
        workdir = Path(temporary.name)
    try:
        result = discover_candidate(
            args.repository, info, release, workdir, dict(DEFAULT_LIMITS)
        )
        write_report(result, args.output)
        sys.stderr.write(discover_summary(result) + "\n")
        for warning in result["warnings"]:
            sys.stderr.write(f"WARNING: {warning}\n")
        return 0
    finally:
        if temporary is not None:
            temporary.cleanup()


def command_verify(args: argparse.Namespace) -> int:
    policy = load_policy()
    config = load_candidates(policy)
    selected = config["candidates"]
    if args.repository:
        selected = [
            candidate
            for candidate in selected
            if candidate["repository"] == args.repository
        ]
        if not selected:
            fail(f"{args.repository} is not a configured directory candidate")
    report = {
        "schema_version": 2,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "directory": config["directory"],
        "candidates": [],
    }
    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        temporary = None
    else:
        temporary = tempfile.TemporaryDirectory(prefix="directory-qualify-")
        workdir = Path(temporary.name)
    try:
        for candidate in selected:
            report["candidates"].append(
                verify_candidate(candidate, config, policy, workdir / candidate["repository"].replace("/", "-"))
            )
    finally:
        if temporary is not None:
            temporary.cleanup()
    write_report(report, args.output)
    sys.stderr.write(report_summary(report) + "\n")
    return 0 if all(item["qualified"] for item in report["candidates"]) else 1


def command_check(args: argparse.Namespace) -> int:
    if not args.check_windows and not args.check_macos:
        fail("check requires at least one of --windows or --macos")
    config = load_directory_config()
    policy = load_policy() if args.check_windows else None
    report = {
        "schema_version": 2,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "directory": config["directory"],
        "checks": {"windows": args.check_windows, "macos": args.check_macos},
        "candidates": [],
    }
    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        temporary = None
    else:
        temporary = tempfile.TemporaryDirectory(prefix="directory-check-")
        workdir = Path(temporary.name)
    try:
        report["candidates"].append(
            check_repository(
                args.repository,
                args.check_windows,
                args.check_macos,
                config,
                policy,
                workdir,
            )
        )
    finally:
        if temporary is not None:
            temporary.cleanup()
    write_report(report, args.output)
    sys.stderr.write(report_summary(report) + "\n")
    return 0 if all(item["qualified"] for item in report["candidates"]) else 1


def report_update_candidates(
    results: list[dict[str, Any]], config: dict[str, Any]
) -> list[dict[str, Any]]:
    candidates = []
    configured = {
        candidate["repository"]: candidate for candidate in config["candidates"]
    }
    for index, result in enumerate(results):
        if result.get("qualified") is not True:
            continue
        repository = result["repository"]
        project = result.get("project")
        if isinstance(project, dict):
            candidates.append(
                {
                    "repository": repository,
                    "project": normalize_project(
                        result, f"report.candidates[{index}]"
                    ),
                }
            )
            continue
        candidate = configured.get(repository)
        if candidate is None:
            fail(f"Report qualifies unconfigured repository without project metadata: {repository}")
        candidates.append(candidate)
    return candidates


def command_update(args: argparse.Namespace) -> int:
    try:
        if args.report == "-":
            report = json.load(sys.stdin)
        else:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Could not read the qualification report: {error}")
    if not isinstance(report, dict) or report.get("schema_version") != 2:
        fail("Qualification report has an unsupported schema")
    results = report.get("candidates")
    if not isinstance(results, list):
        fail("Qualification report has no candidates")
    qualified = set()
    repository_results = {}
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("repository"), str):
            fail("Qualification report has a malformed candidate")
        repository_results[result["repository"]] = result
        if result.get("qualified") is True:
            qualified.add(result["repository"])

    policy = load_policy()
    config = load_candidates(policy)
    update_candidates = report_update_candidates(results, config)
    projects_path = Path(args.directory) / config["directory"]["file"]
    updated = update_projects(projects_path, update_candidates, qualified)
    added = [item for item in updated["changes"] if item["action"] == "added"]
    summary = {
        "directory": str(projects_path),
        "changed": bool(added),
        "changes": updated["changes"],
        "unqualified": sorted(
            repository
            for repository, result in repository_results.items()
            if result.get("qualified") is not True
        ),
    }
    sys.stderr.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    if args.check:
        return 2 if added else 0
    if added:
        write_projects(projects_path, updated["text"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify release signatures and draft directory candidates."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check", help="check one repository for directory readiness"
    )
    check.add_argument(
        "--repository",
        required=True,
        help="project name (shadow) or owner/name",
    )
    check.add_argument(
        "--windows",
        dest="check_windows",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="verify Windows Authenticode signatures (default: enabled)",
    )
    check.add_argument(
        "--macos",
        dest="check_macos",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="verify macOS Developer ID signatures (default: disabled)",
    )
    check.add_argument(
        "--output",
        help="write the JSON report here instead of stdout",
    )
    check.add_argument(
        "--workdir",
        help="keep downloads and converted certificates in this directory",
    )
    check.set_defaults(handler=command_check)

    verify = subparsers.add_parser(
        "verify", help="verify latest-release signatures for configured candidates"
    )
    verify.add_argument(
        "--repository",
        help="verify only this configured candidate (owner/name)",
    )
    verify.add_argument(
        "--output",
        help="write the JSON report here instead of stdout",
    )
    verify.add_argument(
        "--workdir",
        help="keep downloads and converted certificates in this directory",
    )
    verify.set_defaults(handler=command_verify)

    discover = subparsers.add_parser(
        "discover", help="inspect a release and draft a candidate entry"
    )
    discover.add_argument(
        "--repository", required=True, help="inspect this repository (owner/name)"
    )
    discover.add_argument(
        "--output", help="write the JSON draft here instead of stdout"
    )
    discover.add_argument("--workdir", help="keep downloads in this directory")
    discover.set_defaults(handler=command_discover)

    update = subparsers.add_parser(
        "update", help="insert qualified candidates into the site's project list"
    )
    update.add_argument("--report", required=True, help="verification report path or - for stdin")
    update.add_argument(
        "--directory",
        required=True,
        help="checkout of the directory site repository",
    )
    update.add_argument(
        "--check",
        action="store_true",
        help="exit 2 when the project list would change, without writing",
    )
    update.set_defaults(handler=command_update)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except QualifyError as error:
        sys.stderr.write(f"ERROR: {error}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
