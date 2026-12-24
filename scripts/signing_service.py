#!/usr/bin/env python3
"""Fail-closed intake and evidence helpers for the shared Windows signing workflow."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import io
import json
import os
import re
import shutil
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any
from xml.etree import ElementTree


SERVICE_REPOSITORY = "miyako/4d-windows-signing"
SERVICE_WORKFLOW = (
    "miyako/4d-windows-signing/.github/workflows/sign-windows.yml@"
)
CENTRAL_POLICY_REF = "refs/heads/main"
DEFAULT_AUDIENCE = "api://AzureADTokenExchange"
DECIMAL = re.compile(r"^[1-9][0-9]*$")
GUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
OID = re.compile(r"^[0-2](?:\.(?:0|[1-9][0-9]*))+$")
DEFAULT_ARTIFACT_NAME = "windows-unsigned-{run_id}-{attempt}"
# One caller may publish several unsigned artifacts in one run (for example
# an x64 and an ARM64 CLI), so an entry may declare extra upload names. Only
# the canonical windows-unsigned prefix, lowercase slug segments and the two
# run placeholders are expressible; substitution therefore cannot smuggle
# paths, patterns or braces.
ARTIFACT_NAME = re.compile(
    r"windows-unsigned(?:-[a-z0-9]+)*-\{run_id\}-\{attempt\}")
ARTIFACT_SUFFIX = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,14}[a-z0-9])?")


class SigningError(Exception):
    """An input or authorization failure that must stop signing."""


def fail(message: str) -> None:
    raise SigningError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_digest(value: str) -> str:
    match = re.fullmatch(r"(?:sha256:)?([0-9a-fA-F]{64})", value.strip())
    if not match:
        fail("Artifact digest must be a SHA-256 digest")
    return match.group(1).lower()


def safe_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        fail("Policy file paths must be non-empty POSIX relative paths")
    path = PurePosixPath(value)
    reserved_windows_names = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }
    if (
        path.is_absolute()
        or not path.parts
        or any(part in ("", ".", "..") for part in path.parts)
        or any(
            any(char in part for char in ':<>\"|?*')
            or part.endswith((" ", "."))
            or part.split(".", 1)[0].upper() in reserved_windows_names
            for part in path.parts
        )
        or "\n" in value
        or "\r" in value
        or "," in value
    ):
        fail(f"Unsafe policy path: {value!r}")
    return path.as_posix()


def artifact_names(
    entry: dict[str, Any], artifact_suffix: str = ""
) -> list[str]:
    """Return the upload-name templates this repository entry may claim."""
    file_sets = artifact_suffix_file_sets(entry)
    if file_sets is not None:
        if artifact_suffix not in file_sets:
            fail("Artifact suffix is not explicitly allowlisted")
        return [
            f"windows-unsigned-{artifact_suffix}-{{run_id}}-{{attempt}}"
        ]
    templates = entry.get("artifact_names", [DEFAULT_ARTIFACT_NAME])
    if (not isinstance(templates, list) or not templates
            or not all(isinstance(template, str) for template in templates)
            or len(set(templates)) != len(templates)):
        fail("Signing policy artifact_names must be a non-empty unique list")
    for template in templates:
        if not ARTIFACT_NAME.fullmatch(template):
            fail("Signing policy artifact_names entry is invalid")
    return templates


def artifact_suffix_file_sets(
    entry: dict[str, Any],
) -> dict[str, list[str]] | None:
    """Validate an optional fixed mapping from artifact suffixes to exact files."""
    file_sets = entry.get("artifact_suffix_file_sets")
    if file_sets is None:
        return None
    if not isinstance(file_sets, dict) or not file_sets:
        fail("Allowlist artifact_suffix_file_sets must be a non-empty object")
    if "artifact_names" in entry or "caller_file_sets" in entry:
        fail(
            "artifact_suffix_file_sets cannot be combined with artifact_names "
            "or caller_file_sets"
        )
    seen_paths: set[str] = set()
    for suffix, files in file_sets.items():
        if not isinstance(suffix, str) or not ARTIFACT_SUFFIX.fullmatch(suffix):
            fail("Allowlist artifact_suffix_file_sets key is invalid")
        validate_files(files)
        for path in files:
            folded = path.casefold()
            if folded in seen_paths:
                fail("Allowlist artifact suffix file sets contain overlapping paths")
            seen_paths.add(folded)
    return file_sets


def validate_artifact_suffix(value: Any) -> str:
    if not isinstance(value, str) or (value and not ARTIFACT_SUFFIX.fullmatch(value)):
        fail("Artifact suffix must be a lowercase slug of 1-16 characters")
    return value


def signing_files(
    entry: dict[str, Any], workflow_ref: str, artifact_suffix: str
) -> list[str]:
    file_sets = artifact_suffix_file_sets(entry)
    if file_sets is not None:
        if artifact_suffix not in file_sets:
            fail("Artifact suffix is not explicitly allowlisted")
        return file_sets[artifact_suffix]
    return entry.get("caller_file_sets", {}).get(workflow_ref, entry["files"])


def load_policy(path: Path) -> dict[str, Any]:
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"Cannot read signing policy: {exc}")
    if (
        not isinstance(policy, dict)
        or policy.get("schema_version") != 1
        or policy.get("service_repository") != SERVICE_REPOSITORY
        or policy.get("service_repository_id") != "1492237873"
        or policy.get("service_owner_id") != "1725068"
        or not isinstance(policy.get("repositories"), list)
    ):
        fail("Signing policy identity or schema is invalid")
    azure = policy.get("azure")
    if (
        not isinstance(azure, dict)
        or azure.get("endpoint") != "https://jpe.codesigning.azure.net/"
        or azure.get("account") != "fourD-japan"
        or azure.get("profile") != "fourD-public"
    ):
        fail("Signing account and profile are fixed by service policy")
    limits = policy.get("limits", {})
    if not isinstance(limits, dict):
        fail("Signing policy limits are invalid")
    for key in ("archive_bytes", "expanded_bytes", "file_count", "file_bytes"):
        if not isinstance(limits.get(key), int) or limits[key] < 1:
            fail(f"Signing policy limit {key!r} is invalid")
    # A duplicated entry silently broadens or contradicts the allowlist and
    # only surfaces later in directory qualification, so fail closed here.
    seen_names: set[str] = set()
    seen_ids: set[str] = set()
    for entry in policy["repositories"]:
        if not isinstance(entry, dict):
            fail("Signing policy repository entries must be objects")
        name = entry.get("repository")
        if not isinstance(name, str) or not name:
            fail("Signing policy repository entry name is invalid")
        if name.casefold() in seen_names:
            fail(f"Signing policy lists {name} more than once")
        seen_names.add(name.casefold())
        repository_id = entry.get("repository_id")
        if not isinstance(repository_id, str) or not repository_id:
            fail(f"{name}: signing policy repository_id is invalid")
        if repository_id in seen_ids:
            fail(f"Signing policy lists repository ID {repository_id} more than once")
        seen_ids.add(repository_id)
        validate_files(entry.get("files"))
        file_sets = artifact_suffix_file_sets(entry)
        if file_sets is not None:
            union = {path for files in file_sets.values() for path in files}
            if union != set(entry["files"]):
                fail("Allowlist files must equal the union of artifact suffix file sets")
        else:
            artifact_names(entry)
    return policy


def validate_azure_ids(azure: dict[str, Any]) -> None:
    for key in ("tenant_id", "client_id", "subscription_id"):
        value = azure.get(key)
        if not isinstance(value, str) or not GUID.fullmatch(value):
            fail(f"Central policy Azure identifier {key!r} is invalid")


def validate_certificate_policy(azure: dict[str, Any]) -> None:
    if not isinstance(azure.get("expected_subject"), str) or not azure["expected_subject"]:
        fail("Publisher certificate subject has not been verified")
    if not isinstance(azure.get("profile_eku"), str) or not OID.fullmatch(
        azure["profile_eku"]
    ):
        fail("Publisher profile EKU policy is invalid")
    for key in ("signer_root_sha256", "timestamp_root_sha256"):
        values = azure.get(key)
        if not isinstance(values, list) or not values or any(
            not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value)
            for value in values
        ):
            fail(f"Publisher certificate verification policy {key!r} is invalid")


def entry_subjects(entry: dict[str, Any]) -> list[str]:
    candidates: list[Any] = []
    if entry.get("oidc_subject") is not None:
        candidates.append(entry["oidc_subject"])
    extra = entry.get("oidc_subjects", [])
    if isinstance(extra, list):
        candidates.extend(extra)
    subjects = [item for item in candidates if isinstance(item, str) and item]
    if not subjects or len(subjects) != len(set(subjects)):
        fail("Allowlist entry must contain unique non-empty OIDC subjects")
    return subjects


LIMIT_KEYS = ("archive_bytes", "expanded_bytes", "file_count", "file_bytes")


def entry_limits(policy: dict[str, Any], entry: dict[str, Any]) -> dict[str, int]:
    """Merge an optional per-entry limits override over the global policy limits.

    Large native-library runtimes (for example Oracle's oraociei.dll) exceed
    the conservative global per-file cap, so an entry may consciously raise
    its own limits; every other repository keeps the global defaults.
    """
    global_limits = policy.get("limits")
    if global_limits is not None and not isinstance(global_limits, dict):
        fail("Signing policy limits are invalid")
    limits = {
        key: global_limits[key]
        for key in LIMIT_KEYS
        if isinstance(global_limits, dict) and key in global_limits
    }
    override = entry.get("limits")
    if override is None:
        return limits
    if not isinstance(override, dict):
        fail("Allowlist entry limits override is invalid")
    for key, value in override.items():
        if key not in limits:
            fail(f"Allowlist entry limit {key!r} is not a known limit")
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            fail(f"Allowlist entry limit {key!r} must be a positive integer")
        limits[key] = value
    return limits


def validate_files(files: Any) -> None:
    if (
        not isinstance(files, list)
        or not files
        or any(not isinstance(item, str) for item in files)
        or len(files) != len(set(files))
        or len(files) != len({item.casefold() for item in files})
        or any(safe_relative_path(item) != item for item in files)
    ):
        fail("Allowlist must contain unique, exact safe file paths")


def policy_repository(policy: dict[str, Any], repository: str) -> dict[str, Any]:
    if not re.fullmatch(r"miyako/[A-Za-z0-9._-]+", repository):
        fail("Only repositories owned by the configured publisher account are supported")
    matches = [
        item for item in policy["repositories"]
        if isinstance(item, dict) and item.get("repository") == repository
    ]
    if len(matches) != 1:
        fail("Caller repository is not explicitly allowlisted")
    entry = matches[0]
    required = (
        "repository_id",
        "owner_id",
        "caller_workflow_ref",
        "ref",
        "event",
        "files",
    )
    missing = [key for key in required if not entry.get(key)]
    if missing:
        # Name the keys: a caller can then tell an incomplete entry from a stale
        # caller pin, which surfaces here as a missing subject key.
        fail("Allowlist entry is incomplete: missing " + ", ".join(missing))
    entry_subjects(entry)
    validate_files(entry["files"])
    file_sets = artifact_suffix_file_sets(entry)
    if file_sets is not None:
        union = {path for files in file_sets.values() for path in files}
        if union != set(entry["files"]):
            fail("Allowlist files must equal the union of artifact suffix file sets")
    entry_limits(policy, entry)
    additional_refs = entry.get("additional_caller_workflow_refs", [])
    if not isinstance(additional_refs, list) or any(
        not isinstance(ref, str) or not ref for ref in additional_refs
    ):
        fail("Additional caller workflow refs must be a list of exact refs")
    caller_file_sets = entry.get("caller_file_sets", {})
    if not isinstance(caller_file_sets, dict) or any(
        not isinstance(ref, str) or not ref for ref in caller_file_sets
    ):
        fail("Caller file sets must map exact workflow refs to file lists")
    for files in caller_file_sets.values():
        validate_files(files)
    workflow_refs = [entry["caller_workflow_ref"], *additional_refs, *caller_file_sets]
    if any(not isinstance(ref, str) for ref in workflow_refs) or len(
        workflow_refs
    ) != len(set(workflow_refs)):
        fail("Caller workflow refs must be unique strings")
    workflow_prefix = f"{repository}/.github/workflows/"
    for workflow_ref in workflow_refs:
        if not workflow_ref.startswith(workflow_prefix):
            fail("Caller workflow ref must identify a workflow in the approved repository")
        workflow_path, separator, workflow_version = workflow_ref.partition("@")
        filename = workflow_path[len(workflow_prefix):]
        if (
            not separator
            or "@" in workflow_version
            or not re.fullmatch(r"[A-Za-z0-9._-]+\.ya?ml", filename)
            or workflow_version != entry["ref"]
        ):
            fail("Caller workflow ref must be pinned to its approved ref")
    if not DECIMAL.fullmatch(str(entry["repository_id"])) or not DECIMAL.fullmatch(
        str(entry["owner_id"])
    ):
        fail("Allowlist repository and owner IDs must be positive decimal integers")
    if str(entry["owner_id"]) != "1725068":
        fail("Allowlisted repository owner ID does not match the publisher owner")
    if entry["ref"] != "refs/heads/main" or entry["event"] != "workflow_dispatch":
        fail("Only manual signing from the approved main branch is supported")
    return entry


def validate_identity(
    policy: dict[str, Any], claims: dict[str, Any], context: dict[str, str]
) -> dict[str, Any]:
    if not policy.get("enabled"):
        fail("Central signing is disabled; no repositories are enrolled")
    if policy.get("federation_mode") != "flexible-fic-preview":
        fail("Signing is disabled until the approved federation mode is configured")

    repository = context["repository"]
    entry = policy_repository(policy, repository)
    expected = {
        "iss": "https://token.actions.githubusercontent.com",
        "repository": repository,
        "repository_id": entry["repository_id"],
        "repository_owner_id": entry["owner_id"],
        "workflow_ref": context["workflow_ref"],
        "ref": entry["ref"],
        "event_name": entry["event"],
        "run_id": context["run_id"],
        "run_attempt": context["run_attempt"],
        "aud": DEFAULT_AUDIENCE,
    }
    for claim, value in expected.items():
        actual = claims.get(claim)
        if isinstance(actual, list) and claim == "aud":
            valid = value in actual
        else:
            valid = str(actual) == value
        if not valid:
            fail(f"OIDC claim {claim!r} does not match the reviewed allowlist")

    if str(claims.get("sub")) not in entry_subjects(entry):
        fail("OIDC claim 'sub' does not match the reviewed allowlist")

    if context["repository_id"] != entry["repository_id"]:
        fail("Caller repository ID does not match its allowlist entry")
    if context["repository_owner_id"] != entry["owner_id"]:
        fail("Caller owner ID does not match its allowlist entry")
    workflow_refs = [
        entry["caller_workflow_ref"],
        *entry.get("additional_caller_workflow_refs", []),
        *entry.get("caller_file_sets", {}),
    ]
    if context["workflow_ref"] not in workflow_refs:
        fail("Caller workflow ref does not match its allowlist entry")
    if context["ref"] != entry["ref"] or context["event_name"] != entry["event"]:
        fail("Caller ref or event does not match its allowlist entry")

    job_workflow_ref = claims.get("job_workflow_ref", "")
    if not isinstance(job_workflow_ref, str) or not job_workflow_ref.startswith(
        SERVICE_WORKFLOW
    ):
        fail("OIDC token did not originate from the central reusable workflow")
    workflow_sha = job_workflow_ref[len(SERVICE_WORKFLOW):]
    if not re.fullmatch(r"[0-9a-f]{40}", workflow_sha):
        fail("The central reusable workflow must be called by full commit SHA")
    if (
        claims.get("job_workflow_sha") != workflow_sha
        or context.get("service_workflow_sha") != workflow_sha
    ):
        fail("Central workflow reference and executing commit do not match")
    if not re.fullmatch(r"[0-9a-f]{40}", context.get("policy_sha", "")):
        fail("Central policy revision must be pinned by full commit SHA")
    return entry


def decode_jwt_claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        fail("GitHub OIDC endpoint returned an invalid token")
    payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError) as exc:
        fail(f"Cannot decode GitHub OIDC claims: {exc}")
    if not isinstance(claims, dict):
        fail("GitHub OIDC claims are malformed")
    return claims


class StripCrossHostAuthorization(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        old_parts = urllib.parse.urlsplit(request.full_url)
        new_parts = urllib.parse.urlsplit(newurl)
        old_host = old_parts.netloc.lower()
        new_host = new_parts.netloc.lower()
        if new_parts.scheme.lower() != "https":
            raise urllib.error.HTTPError(
                newurl, code, "Refusing a non-HTTPS redirect", headers, fp
            )
        copied_headers = dict(request.headers)
        if (
            old_parts.scheme.lower() != new_parts.scheme.lower()
            or old_host != new_host
            or old_parts.port != new_parts.port
        ):
            copied_headers = {
                key: value
                for key, value in copied_headers.items()
                if key.lower() not in ("authorization", "proxy-authorization")
            }
        return urllib.request.Request(
            newurl,
            headers=copied_headers,
            origin_req_host=request.origin_req_host,
            unverifiable=True,
            method=request.get_method(),
        )


def api_json(api_url: str, token: str, path: str) -> dict[str, Any]:
    url = api_url.rstrip("/") + path
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            value = json.load(response)
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        fail(f"GitHub API request failed: {exc}")
    if not isinstance(value, dict):
        fail("GitHub API returned an invalid response")
    return value


def download_archive(
    api_url: str, token: str, repository: str, artifact_id: str, maximum: int
) -> bytes:
    if not DECIMAL.fullmatch(artifact_id):
        fail("Artifact ID must be a positive decimal integer")
    url = (
        api_url.rstrip("/")
        + f"/repos/{repository}/actions/artifacts/{artifact_id}/zip"
    )
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    opener = urllib.request.build_opener(StripCrossHostAuthorization)
    try:
        with opener.open(request, timeout=60) as response:
            if response.headers.get("Content-Length"):
                if int(response.headers["Content-Length"]) > maximum:
                    fail("Artifact archive exceeds the configured size limit")
            data = response.read(maximum + 1)
    except (OSError, urllib.error.URLError, ValueError) as exc:
        fail(f"Cannot download artifact archive: {exc}")
    if len(data) > maximum or not zipfile.is_zipfile(io.BytesIO(data)):
        fail("Artifact archive is too large or is not a ZIP file")
    return data


def is_pe(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    return pe_offset + 4 <= len(data) and data[pe_offset:pe_offset + 4] == b"PE\0\0"


# MSIX packages are signed as a whole: Windows requires the signer subject to
# equal the manifest Identity Publisher, so the intake checks that up front.
MSIX_PACKAGE_SUFFIX = ".msix"
MSIX_BUNDLE_SUFFIX = ".msixbundle"
MSIX_PACKAGE_MANIFEST = "AppxManifest.xml"
MSIX_BUNDLE_MANIFEST = "AppxMetadata/AppxBundleManifest.xml"
MSIX_PACKAGE_ROOT = (
    "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Package"
)
MSIX_BUNDLE_ROOT = "{http://schemas.microsoft.com/appx/2013/bundle}Bundle"
MSIX_MANIFEST_BYTES = 1048576


def is_msix_name(name: str) -> bool:
    return name.casefold().endswith((MSIX_PACKAGE_SUFFIX, MSIX_BUNDLE_SUFFIX))


def msix_publisher(container: zipfile.ZipFile, manifest: str, root_tag: str) -> str:
    try:
        info = container.getinfo(manifest)
    except KeyError:
        fail(f"MSIX package lacks {manifest}")
    if info.file_size > MSIX_MANIFEST_BYTES:
        fail(f"MSIX {manifest} exceeds the manifest size limit")
    text = container.read(info)
    if len(text) != info.file_size:
        fail(f"MSIX {manifest} is truncated")
    if b"<!DOCTYPE" in text.upper() or b"<!ENTITY" in text.upper():
        fail(f"MSIX {manifest} must not declare a DTD or entities")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        fail(f"MSIX {manifest} is not well-formed XML: {exc}")
    if root.tag != root_tag:
        fail(f"MSIX {manifest} has an unexpected root element")
    namespace = root_tag[:root_tag.index("}") + 1]
    identities = root.findall(namespace + "Identity")
    if len(identities) != 1:
        fail(f"MSIX {manifest} must contain exactly one Identity")
    publisher = identities[0].get("Publisher")
    if not isinstance(publisher, str) or not publisher:
        fail(f"MSIX {manifest} Identity has no Publisher")
    return publisher


def check_unsigned_msix_container(container: zipfile.ZipFile) -> set[str]:
    names = set()
    for info in container.infolist():
        name = info.filename
        if name.casefold() in {item.casefold() for item in names}:
            fail("MSIX package has duplicate entries")
        names.add(name)
    if "AppxSignature.p7x" in names:
        fail("MSIX package is already signed")
    for required in ("AppxBlockMap.xml", "[Content_Types].xml"):
        if required not in names:
            fail(f"MSIX package lacks {required}")
    return names


def validate_unsigned_msix(data: bytes, name: str, expected_publisher: str) -> None:
    """Admit only an unsigned MSIX package or bundle whose publisher is the signer."""
    if not expected_publisher:
        fail("MSIX signing requires the verified publisher subject")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as container:
            names = check_unsigned_msix_container(container)
            if name.casefold().endswith(MSIX_BUNDLE_SUFFIX):
                publisher = msix_publisher(container, MSIX_BUNDLE_MANIFEST, MSIX_BUNDLE_ROOT)
                inner = [
                    item for item in names
                    if "/" not in item and item.casefold().endswith(MSIX_PACKAGE_SUFFIX)
                ]
                if not inner:
                    fail("MSIX bundle contains no packages")
                for item in inner:
                    if container.getinfo(item).file_size > len(data):
                        fail(f"MSIX bundle member {item} is larger than its bundle")
                    payload = container.read(item)
                    with zipfile.ZipFile(io.BytesIO(payload)) as package:
                        check_unsigned_msix_container(package)
                        if msix_publisher(
                            package, MSIX_PACKAGE_MANIFEST, MSIX_PACKAGE_ROOT
                        ) != expected_publisher:
                            fail(f"MSIX bundle member {item} has a different publisher")
            else:
                publisher = msix_publisher(container, MSIX_PACKAGE_MANIFEST, MSIX_PACKAGE_ROOT)
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
        fail(f"Artifact file is not a valid MSIX package: {name}: {exc}")
    if publisher != expected_publisher:
        fail(f"MSIX publisher does not equal the signing certificate subject: {name}")


def extract_exact_files(
    archive: bytes,
    expected_files: list[str],
    destination: Path,
    limits: dict[str, int],
    msix_publisher_subject: str = "",
) -> dict[str, str]:
    expected = set(expected_files)
    expected_folded = {name.casefold() for name in expected_files}
    if len(expected_folded) != len(expected_files):
        fail("Policy file paths collide on a case-insensitive filesystem")
    total = 0
    hashes: dict[str, str] = {}
    found: set[str] = set()
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            members = bundle.infolist()
            if len(members) > limits["file_count"] * 2:
                fail("Artifact archive contains too many entries")
            for member in members:
                if member.is_dir():
                    continue
                name = member.filename
                if (
                    name in found
                    or name.casefold() in {item.casefold() for item in found}
                    or name != safe_relative_path(name)
                ):
                    fail("Artifact has duplicate or unsafe paths")
                found.add(name)
                if name not in expected:
                    fail(f"Artifact contains a file not approved by policy: {name}")
                mode = (member.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    fail("Symbolic links are not permitted in signing artifacts")
                if member.file_size > limits["file_bytes"]:
                    fail("An artifact file exceeds the configured size limit")
                total += member.file_size
                if total > limits["expanded_bytes"]:
                    fail("Expanded artifact exceeds the configured size limit")
                data = bundle.read(member)
                if len(data) != member.file_size:
                    fail(f"Artifact file is truncated: {name}")
                if is_msix_name(name):
                    validate_unsigned_msix(data, name, msix_publisher_subject)
                elif not is_pe(data):
                    fail(f"Artifact file is not a valid PE executable: {name}")
                target = destination.joinpath(*PurePosixPath(name).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                hashes[name] = sha256(data)
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        fail(f"Cannot safely inspect artifact archive: {exc}")
    if found != expected:
        missing = sorted(expected - found)
        fail(f"Artifact is missing policy-approved file(s): {', '.join(missing)}")
    return hashes


def github_context() -> dict[str, str]:
    keys = (
        "GITHUB_REPOSITORY",
        "GITHUB_REPOSITORY_ID",
        "GITHUB_REPOSITORY_OWNER_ID",
        "GITHUB_WORKFLOW_REF",
        "GITHUB_REF",
        "GITHUB_EVENT_NAME",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_SHA",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITHUB_TOKEN",
        "GITHUB_API_URL",
        "INPUT_UNSIGNED_ARTIFACT_ID",
        "INPUT_UNSIGNED_ARTIFACT_DIGEST",
    )
    missing = [key for key in keys if not os.environ.get(key)]
    if missing:
        fail("Required GitHub Actions environment is missing: " + ", ".join(missing))
    return {
        "repository": os.environ["GITHUB_REPOSITORY"],
        "repository_id": os.environ["GITHUB_REPOSITORY_ID"],
        "repository_owner_id": os.environ["GITHUB_REPOSITORY_OWNER_ID"],
        "workflow_ref": os.environ["GITHUB_WORKFLOW_REF"],
        "ref": os.environ["GITHUB_REF"],
        "event_name": os.environ["GITHUB_EVENT_NAME"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "sha": os.environ["GITHUB_SHA"],
        "service_workflow_sha": os.environ.get("CENTRAL_WORKFLOW_SHA", ""),
        "policy_sha": os.environ.get("CENTRAL_POLICY_SHA", ""),
        "artifact_suffix": os.environ.get("INPUT_ARTIFACT_SUFFIX", ""),
    }


def request_oidc_token() -> str:
    separator = "&" if "?" in os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] else "?"
    url = (
        os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        + separator
        + urllib.parse.urlencode({"audience": DEFAULT_AUDIENCE})
    )
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": "Bearer "
            + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            token = json.load(response)["value"]
    except (OSError, urllib.error.URLError, KeyError, json.JSONDecodeError) as exc:
        fail(f"Cannot request GitHub OIDC token: {exc}")
    if not isinstance(token, str):
        fail("GitHub OIDC endpoint returned an invalid token")
    return token


def prepare(policy_path: Path, work: Path) -> None:
    policy = load_policy(policy_path)
    context = github_context()
    if not policy.get("enabled") or policy.get("federation_mode") != "flexible-fic-preview":
        fail("Central signing is disabled pending explicit pilot and federation approval")
    entry = policy_repository(policy, context["repository"])
    artifact_suffix = validate_artifact_suffix(context.get("artifact_suffix", ""))
    files = signing_files(entry, context["workflow_ref"], artifact_suffix)
    expected_names = {
        template.format(run_id=context["run_id"], attempt=context["run_attempt"])
        for template in artifact_names(entry, artifact_suffix)
    }
    azure = policy["azure"]
    validate_azure_ids(azure)
    validate_certificate_policy(azure)
    token = request_oidc_token()
    claims = decode_jwt_claims(token)
    entry = validate_identity(policy, claims, context)
    if context["repository_id"] != claims.get("repository_id"):
        fail("GitHub repository ID and OIDC claims disagree")

    repository = context["repository"]
    run_id = context["run_id"]
    attempt = context["run_attempt"]
    run = api_json(
        os.environ["GITHUB_API_URL"],
        os.environ["GITHUB_TOKEN"],
        f"/repos/{repository}/actions/runs/{run_id}",
    )
    if (
        str(run.get("id")) != run_id
        or str(run.get("run_attempt")) != attempt
        or run.get("head_sha") != context["sha"]
        or str((run.get("repository") or {}).get("id")) != context["repository_id"]
    ):
        fail("GitHub run metadata does not match this workflow attempt")

    artifact_id = os.environ["INPUT_UNSIGNED_ARTIFACT_ID"]
    if not DECIMAL.fullmatch(artifact_id):
        fail("Artifact ID must be a positive decimal integer")
    artifact = api_json(
        os.environ["GITHUB_API_URL"],
        os.environ["GITHUB_TOKEN"],
        f"/repos/{repository}/actions/artifacts/{artifact_id}",
    )
    digest_input = normalize_digest(os.environ["INPUT_UNSIGNED_ARTIFACT_DIGEST"])
    digest_api = normalize_digest(str(artifact.get("digest", "")))
    artifact_run = artifact.get("workflow_run") or {}
    if (
        str(artifact.get("id")) != artifact_id
        or artifact.get("expired")
        or artifact.get("name") not in expected_names
        or digest_api != digest_input
        or str(artifact_run.get("id")) != run_id
        or artifact_run.get("head_sha") != context["sha"]
    ):
        fail("Artifact is not the expected digest-bound artifact from this run")

    limits = entry_limits(policy, entry)
    archive = download_archive(
        os.environ["GITHUB_API_URL"],
        os.environ["GITHUB_TOKEN"],
        repository,
        artifact_id,
        limits["archive_bytes"],
    )
    if sha256(archive) != digest_input:
        fail("Downloaded artifact archive digest does not match upload output")

    if work.exists():
        shutil.rmtree(work)
    signing_dir = work / "signing"
    original_dir = work / "output" / "original"
    original_hashes = extract_exact_files(
        archive,
        files,
        signing_dir,
        limits,
        azure["expected_subject"],
    )
    for relative in files:
        source = signing_dir.joinpath(*PurePosixPath(relative).parts)
        target = original_dir.joinpath(*PurePosixPath(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)

    (work / "policy.json").write_text(
        json.dumps(policy, indent=2) + "\n", encoding="utf-8"
    )
    evidence = {
        "schema_version": 1,
        "source": {
            "repository": repository,
            "repository_id": context["repository_id"],
            "owner_id": context["repository_owner_id"],
            "workflow_ref": context["workflow_ref"],
            "service_workflow_ref": claims["job_workflow_ref"],
            "ref": context["ref"],
            "event": context["event_name"],
            "commit": context["sha"],
            "run_id": run_id,
            "run_attempt": attempt,
            "artifact_id": artifact_id,
            "artifact_sha256": digest_input,
            "policy_ref": f"{SERVICE_REPOSITORY}@{CENTRAL_POLICY_REF}",
            "policy_sha": context["policy_sha"],
        },
        "files": [
            {"path": name, "original_sha256": original_hashes[name]}
            for name in files
        ],
    }
    (work / "evidence.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
    )
    (work / "policy-files.txt").write_text(
        "\n".join(str(signing_dir.joinpath(*PurePosixPath(path).parts)) for path in files)
        + "\n",
        encoding="utf-8",
    )
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"tenant_id={azure['tenant_id']}\n")
            output.write(f"client_id={azure['client_id']}\n")
            output.write(f"subscription_id={azure['subscription_id']}\n")
            output.write("files<<SIGNING_FILES_EOF\n")
            output.write((work / "policy-files.txt").read_text(encoding="utf-8"))
            output.write("SIGNING_FILES_EOF\n")


def finalize(work: Path) -> None:
    policy = load_policy(work / "policy.json")
    evidence_path = work / "evidence.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    verified = json.loads(
        (work / "signature-verification.json").read_text(encoding="utf-8")
    )
    by_path = {item["path"]: item for item in verified}
    if len(by_path) != len(evidence["files"]):
        fail("Signature verification results do not cover the exact approved file set")
    for item in evidence["files"]:
        relative = safe_relative_path(item["path"])
        signed = work / "signing" / Path(*PurePosixPath(relative).parts)
        original = work / "output" / "original" / Path(*PurePosixPath(relative).parts)
        if not signed.is_file() or not original.is_file():
            fail("Original or signed file is missing")
        if sha256(original.read_bytes()) != item["original_sha256"]:
            fail("Preserved original file hash changed")
        check = by_path.get(relative, {})
        if (
            check.get("valid") is not True
            or check.get("subject") != policy["azure"]["expected_subject"]
            or check.get("profile_eku") != policy["azure"]["profile_eku"]
            or check.get("signer_root_sha256", "").lower()
            not in {value.lower() for value in policy["azure"]["signer_root_sha256"]}
            or check.get("timestamp_root_sha256", "").lower()
            not in {value.lower() for value in policy["azure"]["timestamp_root_sha256"]}
            or check.get("timestamped") is not True
        ):
            fail(f"Signature or timestamp validation failed for {relative}")
        signed_hash = sha256(signed.read_bytes())
        if signed_hash == item["original_sha256"]:
            fail(f"Signing did not alter the expected file: {relative}")
        item["signed_sha256"] = signed_hash
        item["signature"] = check
        target = work / "output" / "signed" / Path(*PurePosixPath(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(signed, target)
    (work / "output" / "evidence.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--policy", type=Path, required=True)
    prepare_parser.add_argument("--work", type=Path, required=True)
    finalize_parser = subparsers.add_parser("finalize")
    finalize_parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.policy, args.work)
        else:
            finalize(args.work)
    except SigningError as exc:
        print(f"Signing refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
