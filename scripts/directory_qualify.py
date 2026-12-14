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
DIRECTORY_FILE = ROOT / "policy/directory.json"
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


def resolve_limits(raw: Any) -> dict[str, int]:
    """Merge optional ``limits`` overrides from the directory configuration."""
    limits = dict(DEFAULT_LIMITS)
    if raw is None:
        return limits
    if not isinstance(raw, dict):
        fail("limits must be an object")
    for key, value in raw.items():
        if key not in DEFAULT_LIMITS:
            fail(f"limits.{key} is not a known limit")
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            fail(f"limits.{key} must be a positive integer")
        limits[key] = value
    return limits


def load_directory_config() -> dict[str, Any]:
    try:
        config = json.loads(DIRECTORY_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Could not read {DIRECTORY_FILE}: {error}")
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
        "limits": resolve_limits(config.get("limits")),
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


def select_package_asset(
    repo_name: str,
    category: str,
    assets: dict[str, dict[str, Any]],
    policy_files: list[str] | None,
) -> str:
    """Return the release asset treated as the installable package.

    Components must publish ``{repoName}.zip``. Plugins name their package
    after the plugin (for example ``BASE64-2.0.6.zip``), so a single ZIP
    asset is accepted as the package; when several ZIPs are present the
    policy's ``.4DX`` basenames pick the installable one, and anything still
    ambiguous is rejected.
    """
    default_name = f"{repo_name}.zip"
    if default_name in assets:
        return default_name
    if category != "Plugin":
        fail(f"latest release has no {default_name}")
    zip_names = sorted(name for name in assets if name.lower().endswith(".zip"))
    if not zip_names:
        others = ", ".join(sorted(assets)) or "none"
        fail(
            f"latest release has no {default_name} and no other .zip asset "
            f"(assets: {others})"
        )
    if len(zip_names) == 1:
        return zip_names[0]
    if policy_files:
        basenames = {
            name[: -len(".4dx")]
            for name in (str(item) for item in policy_files)
            if name.lower().endswith(".4dx")
        }
        matches = [
            name
            for name in zip_names
            if any(
                name == f"{basename}.zip" or name.startswith(f"{basename}-")
                for basename in basenames
            )
        ]
        if len(matches) == 1:
            return matches[0]
    fail(
        "latest release has multiple .zip assets and no unique installable "
        f"package ({', '.join(zip_names)})"
    )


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
    elif repo_name.lower().startswith("4d-plugin-"):
        # Most plugin repositories carry no topics; their name says what they are.
        category = "Plugin"
    else:
        category = "Component"
        warnings.append("category defaulted to Component; review it")
    if category == "Plugin":
        # The directory lists plugins under their repository name.
        name = repo_name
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


def oneline_dn_components(value: str) -> list[tuple[str, bytes]] | None:
    """Split an OpenSSL one-line DN ("/C=JP/O=...") into (key, raw bytes).

    osslsigncode 2.8 prints subjects with X509_NAME_oneline: each component
    is the ASN.1 string's raw bytes, with bytes outside printable ASCII
    written as \\xHH. Those bytes are UTF-8 for a UTF8String but UTF-16BE for
    a BMPString, which is what 4D's certificate uses for its Japanese names.
    """
    if not value.startswith("/"):
        return None
    components = []
    for part in re.split(r"/(?=[A-Za-z][A-Za-z0-9.]*=)", value[1:]):
        key, separator, item = part.partition("=")
        if not separator:
            return None
        raw = re.sub(
            rb"\\x([0-9A-Fa-f]{2})",
            lambda match: bytes([int(match.group(1), 16)]),
            item.encode("latin-1", "strict") if item.isascii() else item.encode("utf-8"),
        )
        components.append((key.strip().upper(), raw))
    return components


def subjects_match(observed: str, expected: str) -> bool:
    """Compare an osslsigncode signer subject with the policy subject.

    Newer osslsigncode prints a comma-separated UTF-8 DN, compared after
    normalize_dn. osslsigncode 2.8 prints a one-line DN of raw string bytes;
    each component must then equal the expected value encoded as UTF-8 or as
    UTF-16BE, byte for byte (no guessing at the encoding).
    """
    components = oneline_dn_components(observed)
    if components is None:
        return normalize_dn(observed) == normalize_dn(expected)
    wanted = []
    for part in normalize_dn(expected).split(","):
        key, _, item = part.partition("=")
        wanted.append((key, item))
    normalized = [("S" if key == "ST" else key, raw) for key, raw in components]
    if sorted(key for key, _ in normalized) != sorted(key for key, _ in wanted):
        return False
    for key, item in wanted:
        raws = [raw for k, raw in normalized if k == key]
        encodings = {item.encode("utf-8"), item.encode("utf-16-be")}
        if len(raws) != 1 or raws[0] not in encodings:
            return False
    return True


def first_subject(output: str) -> str | None:
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Subject:"):
            return stripped[len("Subject:") :].strip()
    return None


CRL_OPTIONS: list[str] | None = None


def crl_options() -> list[str]:
    """Return the osslsigncode options for CRL handling.

    osslsigncode 2.9 and later accept "-ignore-crl", which skips revocation
    checks so verification stays offline. osslsigncode 2.8 (still shipped by
    ubuntu-24.04) has no such option: "-ignore-crl" is rejected as unknown,
    and "-ignore-cdp" only stops the CRL download, after which verification
    fails for want of a CRL. On 2.8 no option is passed, so osslsigncode
    downloads the CRLs named in the certificates and checks revocation
    online. The version comes from "osslsigncode --version"; an unreadable
    version is treated like 2.8, which works on every release.
    """
    global CRL_OPTIONS
    if CRL_OPTIONS is None:
        probe = run_command(["osslsigncode", "--version"], timeout=60)
        match = re.search(r"osslsigncode\s+(\d+)\.(\d+)", f"{probe.stdout}\n{probe.stderr}")
        version = (int(match.group(1)), int(match.group(2))) if match else (0, 0)
        CRL_OPTIONS = ["-ignore-crl"] if version >= (2, 9) else []
    return CRL_OPTIONS


def command_detail(result: subprocess.CompletedProcess[str], lines: int = 3) -> str:
    """Summarise the most useful trailing output of a failed command."""
    merged = [
        line.strip()
        for line in f"{result.stdout}\n{result.stderr}".splitlines()
        if line.strip()
    ]
    return "; ".join(merged[-lines:])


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
            *crl_options(),
            str(executable),
        ],
        timeout=120,
    )
    output = f"{result.stdout}\n{result.stderr}"
    errors = []
    if result.returncode:
        errors.append(f"osslsigncode exited {result.returncode}")
        detail = command_detail(result)
        if detail:
            errors.append(f"osslsigncode said: {detail}")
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
    elif not subjects_match(subject, expected_subject):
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


def check_repository(
    repository_input: str,
    check_windows: bool,
    check_macos: bool,
    config: dict[str, Any],
    policy: dict[str, Any] | None,
    workdir: Path,
) -> dict[str, Any]:
    repository = normalize_repository_input(repository_input)
    limits = config.get("limits") if isinstance(config.get("limits"), dict) else DEFAULT_LIMITS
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
    category = (
        result["project"]["category"] if isinstance(result["project"], dict) else "Component"
    )
    policy_files = None
    if policy is not None and repository in policy["entries"]:
        files = policy["entries"][repository].get("files")
        if isinstance(files, list):
            policy_files = files
    try:
        asset_name = select_package_asset(
            repo_name, category, release["assets"], policy_files
        )
    except QualifyError as error:
        result["package"].update({"ok": False, "skipped": False})
        result["package"]["errors"].append(str(error))
        for role in ("windows", "macos", "package", "directory"):
            result["errors"].extend(result[role]["errors"])
        return result
    asset = release["assets"][asset_name]
    if asset["size"] > limits["asset_bytes"]:
        result["package"].update({"ok": False, "skipped": False})
        result["package"]["errors"].append(
            f"{asset_name} exceeds the {limits['asset_bytes']}-byte download limit"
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
            limits["asset_bytes"],
        )
        inspection = inspect_zip(archive, limits)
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
                    data = read_zip_member(archive, member, limits)
                    member_path = workdir / "windows" / member
                    member_path.parent.mkdir(parents=True, exist_ok=True)
                    member_path.write_bytes(data)
                    evidence = None
                    if spec.get("evidence_member"):
                        evidence = read_zip_member(
                            archive, spec["evidence_member"], limits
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
                    data = read_zip_member(archive, member, limits)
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
        candidate["repository"]: candidate
        for candidate in config.get("candidates") or []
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

    config = load_directory_config()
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
        description="Check release signatures and update the directory project list."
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
