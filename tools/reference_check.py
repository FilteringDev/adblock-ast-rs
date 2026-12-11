#!/usr/bin/env python3
"""Validate external reference checkouts and repository packaging hygiene."""

from __future__ import annotations

import argparse
from datetime import date
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence


DEFAULT_MANIFEST = Path("tools/reference-sources.toml")
DEFAULT_WORKFLOW = Path(".github/workflows/reference-conformance.yml")
DEFAULT_ORACLE_MANIFEST = Path("tools/regex-oracle-sources.toml")
DEFAULT_ORACLE_WORKFLOW = Path(".github/workflows/regex-oracle-conformance.yml")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
ISO_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
KEY_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ENVIRONMENT_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
REFERENCE_ENVIRONMENT_PATTERN = re.compile(r"ADBLOCK_AST_[A-Z0-9_]+_ROOT\Z")
REPOSITORY_PATTERN = re.compile(
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\Z"
)
ORACLE_BLOB_KINDS = frozenset({"license", "manifest", "code-entry"})
ORACLE_LICENSES = frozenset({"GPL-3.0", "GPL-3.0-or-later"})
ORACLE_ADAPTER_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
ORACLE_SOURCE_FIELDS = frozenset(
    {
        "key",
        "provider",
        "repository",
        "checkout",
        "environment",
        "adapter",
        "commit",
        "snapshot",
        "license",
        "admitted_use",
        "authority",
        "blobs",
        "submodules",
    }
)
ORACLE_SUBMODULE_FIELDS = frozenset(
    {"path", "provider", "repository", "checkout", "commit"}
)
ORACLE_BLOB_FIELDS = frozenset({"kind", "path", "sha"})
ORACLE_SOURCE_OPTIONAL_FIELDS = frozenset(
    {"submodules", "runtime", "runtime_version", "additional_runtimes"}
)
ORACLE_RUNTIME_FIELDS = frozenset({"name", "version"})
RUNTIME_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
RUNTIME_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")
NODE_VERSION_PATTERN = re.compile(r"\d+\.\d+\.\d+\Z")
KNOWN_REFERENCE_NAMES = frozenset(
    {
        "agtree",
        "tsurlfilter",
        "uBlock",
        "uBlock.wiki",
        "KnowledgeBase",
        "Scriptlets",
        "reference-stage",
        ".references",
    }
)
ALLOWED_LICENSE_USE_PAIRS = frozenset(
    {
        ("MIT", "behavior-only"),
        ("MIT", "behavior-and-compatibility-data"),
        ("GPL-3.0", "behavior-only"),
        ("UNDECLARED-REFERENCE-ONLY", "behavior-only"),
    }
)
FORBIDDEN_PACKAGE_PARTS = KNOWN_REFERENCE_NAMES | {
    "tools",
    ".github",
    ".gitmodules",
    "regex-oracle-sources.toml",
}
VIRTUAL_GENERATED_PACKAGE_FILES = frozenset({"Cargo.toml.orig"})


class ReferenceCheckError(Exception):
    """Base class for expected reference-check failures."""


class ManifestError(ReferenceCheckError):
    """The reference manifest is invalid."""


class ReferenceVerificationError(ReferenceCheckError):
    """A configured reference checkout could not be verified."""


class OracleVerificationError(ReferenceCheckError):
    """A configured regex oracle checkout could not be verified."""


class RepositoryHygieneError(ReferenceCheckError):
    """The project repository contains forbidden reference content."""


class PackageContentError(ReferenceCheckError):
    """The Cargo package contains forbidden content."""


class WorkflowCheckError(ReferenceCheckError):
    """The reference workflow does not match the manifest."""


class PinFreshnessError(ReferenceCheckError):
    """Public reference HEADs could not be inspected."""


@dataclass(frozen=True)
class BlobSpec:
    """A tracked blob expected at a source commit."""

    path: str
    sha: str
    admitted_use: str


@dataclass(frozen=True)
class SourceSpec:
    """A validated manifest source."""

    key: str
    environment: str
    repository: str
    url: str
    commit: str
    snapshot: str
    license: str
    admitted_use: str
    authority: str
    history: bool
    blobs: tuple[BlobSpec, ...]


@dataclass(frozen=True)
class OracleBlobSpec:
    """A selected behavior-only blob from a regex oracle source."""

    kind: str
    path: str
    sha: str


@dataclass(frozen=True)
class OracleSubmoduleSpec:
    """A required Git submodule at an exact regex oracle revision."""

    path: str
    provider: str
    repository: str
    checkout: str
    commit: str

    @property
    def key(self) -> str:
        """Return the sanitized submodule path for diagnostic messages."""

        return self.path


@dataclass(frozen=True)
class OracleRuntimeSpec:
    """An exact optional runtime used by a regex oracle source."""

    name: str
    version: str


@dataclass(frozen=True)
class OracleSourceSpec:
    """A validated behavior-only regex oracle source."""

    key: str
    provider: str
    repository: str
    checkout: str
    environment: str
    adapter: str
    commit: str
    snapshot: str
    license: str
    admitted_use: str
    authority: str
    blobs: tuple[OracleBlobSpec, ...]
    submodules: tuple[OracleSubmoduleSpec, ...]
    runtime: str | None
    runtime_version: str | None
    additional_runtimes: tuple[OracleRuntimeSpec, ...]


@dataclass(frozen=True)
class PinFreshnessResult:
    """The pinned and current public HEAD for one source."""

    key: str
    pinned: str
    current: str


def _is_string(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _require_string(table: Mapping[str, object], name: str, context: str) -> str:
    value = table.get(name)
    if not _is_string(value):
        raise ManifestError(f"{context}: required field {name!r} is not a non-empty string")
    return value


def _source_context(index: int, key: object) -> str:
    if isinstance(key, str) and KEY_PATTERN.fullmatch(key):
        return f"source {key!r}"
    return f"source {index}"


def _parse_source(value: object, index: int) -> SourceSpec:
    if not isinstance(value, dict):
        raise ManifestError(f"source {index}: entry must be a table")

    context = _source_context(index, value.get("key"))
    key = _require_string(value, "key", context)
    if not KEY_PATTERN.fullmatch(key):
        raise ManifestError(f"{context}: invalid key")
    environment = _require_string(value, "environment", context)
    if (
        not ENVIRONMENT_PATTERN.fullmatch(environment)
        or not REFERENCE_ENVIRONMENT_PATTERN.fullmatch(environment)
    ):
        raise ManifestError(
            f"{context}: environment must match ADBLOCK_AST_[A-Z0-9_]+_ROOT"
        )
    repository = _require_string(value, "repository", context)
    url = _require_string(value, "url", context)
    commit = _require_string(value, "commit", context)
    if not SHA_PATTERN.fullmatch(commit):
        raise ManifestError(f"{context}: commit must be a 40-character lowercase SHA")
    snapshot = _require_string(value, "snapshot", context)
    if not ISO_DATE_PATTERN.fullmatch(snapshot):
        raise ManifestError(f"{context}: snapshot must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(snapshot)
    except ValueError as error:
        raise ManifestError(
            f"{context}: snapshot must be an ISO date (YYYY-MM-DD)"
        ) from error
    license_name = _require_string(value, "license", context)
    admitted_use = _require_string(value, "admitted_use", context)
    if (license_name, admitted_use) not in ALLOWED_LICENSE_USE_PAIRS:
        raise ManifestError(
            f"{context}: license/admitted_use pair is not allowed"
        )
    authority = _require_string(value, "authority", context)
    history = value.get("history")
    if not isinstance(history, bool):
        raise ManifestError(f"{context}: required field 'history' is not a boolean")

    blobs_value = value.get("blobs")
    if not isinstance(blobs_value, list):
        raise ManifestError(f"{context}: required field 'blobs' is not an array")
    blobs: list[BlobSpec] = []
    seen_blob_paths: set[str] = set()
    for blob_index, blob_value in enumerate(blobs_value, start=1):
        blob_context = f"{context}, blob {blob_index}"
        if not isinstance(blob_value, dict):
            raise ManifestError(f"{blob_context}: entry must be an inline table")
        path = _require_string(blob_value, "path", blob_context)
        if path in seen_blob_paths:
            raise ManifestError(f"{context}: duplicate blob path")
        seen_blob_paths.add(path)
        sha = _require_string(blob_value, "sha", blob_context)
        if not SHA_PATTERN.fullmatch(sha):
            raise ManifestError(
                f"{blob_context}: sha must be a 40-character lowercase SHA"
            )
        blob_admitted_use = blob_value.get("admitted_use", admitted_use)
        if not _is_string(blob_admitted_use):
            fail_context = f"{blob_context}: admitted_use must be a non-empty string"
            raise ManifestError(fail_context)
        if blob_admitted_use not in {"behavior-only", "compatibility-data"}:
            raise ManifestError(
                f"{blob_context}: blob admitted_use is not allowed"
            )
        if (
            blob_admitted_use == "compatibility-data"
            and (license_name, admitted_use)
            != ("MIT", "behavior-and-compatibility-data")
        ):
            raise ManifestError(
                f"{blob_context}: compatibility-data requires an admitted MIT source"
            )
        if admitted_use == "behavior-only" and blob_admitted_use != "behavior-only":
            raise ManifestError(
                f"{blob_context}: blob admitted_use exceeds the source admission"
            )
        blobs.append(
            BlobSpec(path=path, sha=sha, admitted_use=blob_admitted_use)
        )

    return SourceSpec(
        key=key,
        environment=environment,
        repository=repository,
        url=url,
        commit=commit,
        snapshot=snapshot,
        license=license_name,
        admitted_use=admitted_use,
        authority=authority,
        history=history,
        blobs=tuple(blobs),
    )


def load_manifest(path: Path) -> list[SourceSpec]:
    """Read and strictly validate a reference manifest."""

    try:
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
    except FileNotFoundError as error:
        raise ManifestError("reference manifest does not exist") from error
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        raise ManifestError("reference manifest could not be read") from error

    if type(manifest.get("schema_version")) is not int:
        raise ManifestError("manifest schema_version must be 1")
    if manifest["schema_version"] != 1:
        raise ManifestError("manifest schema_version must be 1")

    sources_value = manifest.get("source")
    if not isinstance(sources_value, list) or not sources_value:
        raise ManifestError("manifest must contain at least one [[source]] table")

    sources = [_parse_source(value, index) for index, value in enumerate(sources_value, 1)]
    keys = [source.key for source in sources]
    if len(set(keys)) != len(keys):
        raise ManifestError("manifest source keys must be unique")
    environments = [source.environment for source in sources]
    if len(set(environments)) != len(environments):
        raise ManifestError("manifest source environments must be unique")
    repositories = [source.repository for source in sources]
    if len(set(repositories)) != len(repositories):
        raise ManifestError("manifest source repositories must be unique")
    return sources


def _require_exact_fields(
    table: Mapping[str, object],
    required: frozenset[str],
    context: str,
    *,
    optional: frozenset[str] = frozenset(),
) -> None:
    fields = set(table)
    missing = sorted(required - fields)
    if missing:
        raise ManifestError(f"{context}: missing required field {missing[0]!r}")
    unknown = sorted(fields - required - optional)
    if unknown:
        raise ManifestError(f"{context}: unknown field {unknown[0]!r}")


def _oracle_checkout(
    value: Mapping[str, object],
    context: str,
) -> tuple[str, str, str]:
    provider = _require_string(value, "provider", context)
    if provider not in {"github", "gitlab"}:
        raise ManifestError(f"{context}: provider must be 'github' or 'gitlab'")
    repository = _require_string(value, "repository", context)
    if not REPOSITORY_PATTERN.fullmatch(repository):
        raise ManifestError(f"{context}: invalid repository")
    separator_count = repository.count("/")
    if provider == "github" and separator_count != 1:
        raise ManifestError(
            f"{context}: GitHub repository must contain exactly owner and name"
        )
    if provider == "gitlab" and separator_count < 1:
        raise ManifestError(f"{context}: invalid GitLab repository")
    checkout = _require_string(value, "checkout", context)
    expected = f"https://{provider}.com/{repository}"
    if checkout not in {expected, f"{expected}.git"}:
        raise ManifestError(
            f"{context}: checkout must be the exact public URL for the provider "
            "and repository"
        )
    _reject_oracle_terms(repository, f"{context}, repository")
    _reject_oracle_terms(checkout, f"{context}, checkout")
    return provider, repository, checkout


def _reject_oracle_terms(value: str, context: str) -> None:
    lowered = value.casefold()
    if any(
        term in lowered
        for term in ("corelib", "compatibility-data", "compatibility_data")
    ):
        raise ManifestError(
            f"{context}: CoreLib and compatibility-data admissions are forbidden"
        )


def _oracle_commit(value: Mapping[str, object], context: str) -> str:
    commit = _require_string(value, "commit", context)
    if not SHA_PATTERN.fullmatch(commit):
        raise ManifestError(f"{context}: commit must be a 40-character lowercase SHA")
    return commit


def _oracle_safe_path(value: str, context: str) -> str:
    if (
        "\\" in value
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
        or PurePosixPath(value).as_posix() != value
    ):
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        )
    try:
        parts = _safe_relative_parts(value)
    except ValueError as error:
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        ) from error
    if any(part in {"", ".", ".."} for part in parts):
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        )
    _reject_oracle_terms(value, context)
    return value


def _parse_oracle_blob(value: object, context: str) -> OracleBlobSpec:
    if not isinstance(value, dict):
        raise ManifestError(f"{context}: entry must be an inline table")
    _require_exact_fields(value, ORACLE_BLOB_FIELDS, context)
    kind = _require_string(value, "kind", context)
    if kind not in ORACLE_BLOB_KINDS:
        raise ManifestError(
            f"{context}: kind must be 'license', 'manifest', or 'code-entry'"
        )
    path = _oracle_safe_path(_require_string(value, "path", context), context)
    sha = _require_string(value, "sha", context)
    if not SHA_PATTERN.fullmatch(sha):
        raise ManifestError(f"{context}: sha must be a 40-character lowercase SHA")
    return OracleBlobSpec(kind=kind, path=path, sha=sha)


def _parse_oracle_submodule(
    value: object,
    source_key: str,
    index: int,
) -> OracleSubmoduleSpec:
    context = f"source {source_key!r}, submodule {index}"
    if not isinstance(value, dict):
        raise ManifestError(f"{context}: entry must be an inline table")
    _require_exact_fields(value, ORACLE_SUBMODULE_FIELDS, context)
    path = _oracle_safe_path(_require_string(value, "path", context), context)
    provider, repository, checkout = _oracle_checkout(value, context)
    commit = _oracle_commit(value, context)
    return OracleSubmoduleSpec(
        path=path,
        provider=provider,
        repository=repository,
        checkout=checkout,
        commit=commit,
    )


def _parse_oracle_source(value: object, index: int) -> OracleSourceSpec:
    context = _source_context(index, value.get("key") if isinstance(value, dict) else None)
    if not isinstance(value, dict):
        raise ManifestError(f"source {index}: entry must be a table")
    _require_exact_fields(
        value,
        ORACLE_SOURCE_FIELDS - ORACLE_SOURCE_OPTIONAL_FIELDS,
        context,
        optional=ORACLE_SOURCE_OPTIONAL_FIELDS,
    )

    key = _require_string(value, "key", context)
    if not KEY_PATTERN.fullmatch(key):
        raise ManifestError(f"{context}: invalid key")
    environment = _require_string(value, "environment", context)
    if (
        not ENVIRONMENT_PATTERN.fullmatch(environment)
        or not REFERENCE_ENVIRONMENT_PATTERN.fullmatch(environment)
    ):
        raise ManifestError(
            f"{context}: environment must match ADBLOCK_AST_[A-Z0-9_]+_ROOT"
        )
    adapter = _require_string(value, "adapter", context)
    if not ORACLE_ADAPTER_PATTERN.fullmatch(adapter):
        raise ManifestError(f"{context}: invalid adapter")
    provider, repository, checkout = _oracle_checkout(value, context)
    for field, field_value in (
        ("key", key),
        ("environment", environment),
        ("adapter", adapter),
        ("provider URL", f"{provider}:{repository}:{checkout}"),
    ):
        _reject_oracle_terms(field_value, f"{context}, {field}")
    commit = _oracle_commit(value, context)
    snapshot = _require_string(value, "snapshot", context)
    if not ISO_DATE_PATTERN.fullmatch(snapshot):
        raise ManifestError(f"{context}: snapshot must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(snapshot)
    except ValueError as error:
        raise ManifestError(
            f"{context}: snapshot must be an ISO date (YYYY-MM-DD)"
        ) from error
    license_name = _require_string(value, "license", context)
    if license_name not in ORACLE_LICENSES:
        raise ManifestError(
            f"{context}: regex oracle sources must declare a supported GPL-3.0 license"
        )
    admitted_use = _require_string(value, "admitted_use", context)
    if admitted_use != "behavior-only":
        raise ManifestError(
            f"{context}: GPL-3.0 oracle admission must be behavior-only"
        )
    authority = _require_string(value, "authority", context)
    _reject_oracle_terms(authority, f"{context}, authority")

    blobs_value = value.get("blobs")
    if not isinstance(blobs_value, list) or not blobs_value:
        raise ManifestError(f"{context}: required field 'blobs' is a non-empty array")
    blobs = tuple(
        _parse_oracle_blob(blob, f"{context}, blob {blob_index}")
        for blob_index, blob in enumerate(blobs_value, start=1)
    )
    blob_paths = [blob.path for blob in blobs]
    if len(set(blob_paths)) != len(blob_paths):
        raise ManifestError(f"{context}: duplicate blob path")
    kinds = {blob.kind for blob in blobs}
    if kinds != ORACLE_BLOB_KINDS:
        raise ManifestError(
            f"{context}: blobs must include license, manifest, and code-entry kinds"
        )

    submodules_value = value.get("submodules", [])
    if not isinstance(submodules_value, list):
        raise ManifestError(f"{context}: submodules must be an array")
    submodules = tuple(
        _parse_oracle_submodule(submodule, key, submodule_index)
        for submodule_index, submodule in enumerate(submodules_value, start=1)
    )
    submodule_paths = [submodule.path for submodule in submodules]
    if len(set(submodule_paths)) != len(submodule_paths):
        raise ManifestError(f"{context}: duplicate submodule path")

    runtime_value = value.get("runtime")
    runtime_version_value = value.get("runtime_version")
    if (runtime_value is None) != (runtime_version_value is None):
        raise ManifestError(
            f"{context}: runtime and runtime_version must be supplied together"
        )
    runtime: str | None = None
    runtime_version: str | None = None
    if runtime_value is not None:
        runtime = _require_string(value, "runtime", context)
        if not RUNTIME_PATTERN.fullmatch(runtime):
            raise ManifestError(f"{context}: invalid runtime")
        runtime_version = _require_string(value, "runtime_version", context)
        if (
            len(runtime_version.encode("utf-8")) > 128
            or not RUNTIME_VERSION_PATTERN.fullmatch(runtime_version)
            or (
                runtime == "node"
                and not NODE_VERSION_PATTERN.fullmatch(runtime_version)
            )
        ):
            raise ManifestError(f"{context}: invalid runtime_version")

    additional_runtimes_value = value.get("additional_runtimes", [])
    if not isinstance(additional_runtimes_value, list):
        raise ManifestError(f"{context}: additional_runtimes must be an array")
    additional_runtimes: list[OracleRuntimeSpec] = []
    for runtime_index, runtime_value in enumerate(
        additional_runtimes_value,
        start=1,
    ):
        runtime_context = f"{context}, runtime {runtime_index}"
        if not isinstance(runtime_value, dict):
            raise ManifestError(f"{runtime_context}: entry must be an inline table")
        _require_exact_fields(
            runtime_value,
            ORACLE_RUNTIME_FIELDS,
            runtime_context,
        )
        name = _require_string(runtime_value, "name", runtime_context)
        version = _require_string(runtime_value, "version", runtime_context)
        if (
            not RUNTIME_PATTERN.fullmatch(name)
            or len(version.encode("utf-8")) > 128
            or not RUNTIME_VERSION_PATTERN.fullmatch(version)
            or (name == "node" and not NODE_VERSION_PATTERN.fullmatch(version))
        ):
            raise ManifestError(f"{runtime_context}: invalid runtime pin")
        additional_runtimes.append(OracleRuntimeSpec(name=name, version=version))
    runtime_names = [
        runtime.name for runtime in additional_runtimes
    ]
    if len(set(runtime_names)) != len(runtime_names):
        raise ManifestError(f"{context}: duplicate additional runtime")
    if runtime is not None and runtime in runtime_names:
        raise ManifestError(f"{context}: duplicate runtime")

    return OracleSourceSpec(
        key=key,
        provider=provider,
        repository=repository,
        checkout=checkout,
        environment=environment,
        adapter=adapter,
        commit=commit,
        snapshot=snapshot,
        license=license_name,
        admitted_use=admitted_use,
        authority=authority,
        blobs=blobs,
        submodules=submodules,
        runtime=runtime,
        runtime_version=runtime_version,
        additional_runtimes=tuple(additional_runtimes),
    )


def load_oracle_manifest(path: Path) -> list[OracleSourceSpec]:
    """Read and strictly validate the behavior-only regex oracle manifest."""

    try:
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
    except FileNotFoundError as error:
        raise ManifestError("regex oracle manifest does not exist") from error
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        raise ManifestError("regex oracle manifest could not be read") from error

    _require_exact_fields(
        manifest,
        frozenset({"schema_version", "source"}),
        "oracle manifest",
    )
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise ManifestError("oracle manifest schema_version must be 1")
    sources_value = manifest["source"]
    if not isinstance(sources_value, list) or not sources_value:
        raise ManifestError("oracle manifest must contain at least one [[source]] table")

    sources = [
        _parse_oracle_source(value, index)
        for index, value in enumerate(sources_value, start=1)
    ]
    for field, label in (
        ("key", "keys"),
        ("environment", "environments"),
        ("repository", "repositories"),
        ("adapter", "adapters"),
    ):
        values = [getattr(source, field) for source in sources]
        if len(set(values)) != len(values):
            raise ManifestError(f"oracle manifest source {label} must be unique")

    submodule_paths = [
        (source.key, submodule.path)
        for source in sources
        for submodule in source.submodules
    ]
    if len(set(submodule_paths)) != len(submodule_paths):
        raise ManifestError("oracle manifest submodule paths must be unique per source")
    return sources


def _run(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    error_type: type[ReferenceCheckError] = ReferenceVerificationError,
    failure: str = "command failed",
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=False,
        )
    except (OSError, ValueError) as error:
        raise error_type(failure) from error


def _git(
    root: Path,
    arguments: Sequence[str],
    source: SourceSpec,
) -> str:
    result = _run(
        ["git", "-C", os.fspath(root), *arguments],
        failure=f"source {source.key} at {source.commit}: git could not be run",
    )
    if result.returncode != 0:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: git rejected the checkout"
        )
    return result.stdout.strip()


def _resolved_directory(
    value: str, source: SourceSpec, project_root: Path
) -> Path:
    try:
        reference_root = Path(value).resolve()
        resolved_project_root = project_root.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout path could not be resolved"
        ) from error

    if reference_root == resolved_project_root or resolved_project_root in reference_root.parents:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout is inside the project"
        )
    if not reference_root.exists():
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout does not exist"
        )
    if not reference_root.is_dir():
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout is not a directory"
        )
    return reference_root


def verify_source(
    source: SourceSpec,
    *,
    project_root: Path,
    environment: Mapping[str, str] | None = None,
) -> None:
    """Verify one clean reference checkout and all configured blobs."""

    env = os.environ if environment is None else environment
    root_value = env.get(source.environment)
    if not root_value:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: "
            f"required environment variable {source.environment} is not set"
        )

    reference_root = _resolved_directory(root_value, source, project_root)
    if (
        _git(
            root=reference_root,
            arguments=["rev-parse", "--is-inside-work-tree"],
            source=source,
        )
        != "true"
    ):
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout is not a Git worktree"
        )
    status = _git(
        root=reference_root,
        arguments=["status", "--porcelain=v1", "--untracked-files=all"],
        source=source,
    )
    if status:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout has a dirty worktree"
        )
    head = _git(root=reference_root, arguments=["rev-parse", "HEAD"], source=source)
    if head != source.commit:
        raise ReferenceVerificationError(
            f"source {source.key} at {source.commit}: checkout HEAD does not match"
        )
    if source.history:
        shallow = _git(
            root=reference_root,
            arguments=["rev-parse", "--is-shallow-repository"],
            source=source,
        )
        if shallow == "true":
            raise ReferenceVerificationError(
                f"source {source.key} at {source.commit}: "
                "history checkout is shallow"
            )
    for blob_index, blob in enumerate(source.blobs, start=1):
        actual_sha = _git(
            root=reference_root,
            arguments=["rev-parse", "--verify", f"{source.commit}:{blob.path}"],
            source=source,
        )
        object_type = _git(
            root=reference_root,
            arguments=["cat-file", "-t", actual_sha],
            source=source,
        )
        if object_type != "blob":
            raise ReferenceVerificationError(
                f"source {source.key} at {source.commit}: "
                f"blob {blob_index} is not a blob"
            )
        if actual_sha != blob.sha:
            raise ReferenceVerificationError(
                f"source {source.key} at {source.commit}: blob {blob_index} SHA does not match"
            )


def verify_references(
    manifest_path: Path,
    *,
    project_root: Path,
    environment: Mapping[str, str] | None = None,
) -> list[SourceSpec]:
    """Verify all sources from a manifest."""

    sources = load_manifest(manifest_path)
    for source in sources:
        verify_source(source, project_root=project_root, environment=environment)
    return sources


def _oracle_git(
    root: Path,
    arguments: Sequence[str],
    source: OracleSourceSpec | OracleSubmoduleSpec,
) -> str:
    result = _run(
        ["git", "-C", os.fspath(root), *arguments],
        error_type=OracleVerificationError,
        failure=f"source {source.key} at {source.commit}: git could not be run",
    )
    if result.returncode != 0:
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: git rejected the checkout"
        )
    return result.stdout.strip()


def _oracle_resolved_directory(
    value: str,
    source: OracleSourceSpec,
    project_root: Path,
) -> Path:
    try:
        oracle_root = Path(value).resolve()
        resolved_project_root = project_root.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: "
            "checkout path could not be resolved"
        ) from error
    if (
        oracle_root == resolved_project_root
        or resolved_project_root in oracle_root.parents
        or oracle_root in resolved_project_root.parents
    ):
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: checkout is inside the project"
        )
    if not oracle_root.exists():
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: checkout does not exist"
        )
    if not oracle_root.is_dir():
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: checkout is not a directory"
        )
    return oracle_root


def _verify_oracle_blobs(
    root: Path,
    source: OracleSourceSpec,
) -> None:
    for blob_index, blob in enumerate(source.blobs, start=1):
        actual_sha = _oracle_git(
            root,
            ["rev-parse", "--verify", f"{source.commit}:{blob.path}"],
            source,
        )
        object_type = _oracle_git(
            root,
            ["cat-file", "-t", actual_sha],
            source,
        )
        if object_type != "blob":
            raise OracleVerificationError(
                f"source {source.key} at {source.commit}: "
                f"blob {blob_index} is not a blob"
            )
        if actual_sha != blob.sha:
            raise OracleVerificationError(
                f"source {source.key} at {source.commit}: "
                f"blob {blob_index} SHA does not match"
            )


def _verify_oracle_submodule(
    root: Path,
    source: OracleSourceSpec,
    submodule: OracleSubmoduleSpec,
) -> None:
    tree_entry = _oracle_git(
        root,
        ["ls-tree", source.commit, "--", submodule.path],
        source,
    )
    tree_fields = tree_entry.split(maxsplit=3)
    if len(tree_fields) != 4 or tree_fields[1] != "commit":
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: gitlink is not a commit"
        )
    gitlink = tree_fields[2]
    if gitlink != submodule.commit:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: gitlink does not match"
        )
    configured_paths = _oracle_git(
        root,
        [
            "config",
            "-f",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ],
        source,
    ).splitlines()
    configured_sections = [
        line.split(maxsplit=1)[0].removesuffix(".path")
        for line in configured_paths
        if len(line.split(maxsplit=1)) == 2
        and line.split(maxsplit=1)[1] == submodule.path
    ]
    if len(configured_sections) != 1:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule path is not declared exactly once"
        )
    checkout = _oracle_git(
        root,
        [
            "config",
            "-f",
            ".gitmodules",
            "--get",
            f"{configured_sections[0]}.url",
        ],
        source,
    )
    if checkout != submodule.checkout:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule checkout URL does not match"
        )

    try:
        parts = _safe_relative_parts(submodule.path)
        submodule_root = root.joinpath(*parts).resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule path could not be resolved"
        ) from error
    if submodule_root == root or root not in submodule_root.parents:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule escapes the oracle checkout"
        )
    if not submodule_root.exists() or not submodule_root.is_dir():
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule checkout is unavailable"
        )
    if (
        _oracle_git(
            submodule_root,
            ["rev-parse", "--is-inside-work-tree"],
            submodule,
        )
        != "true"
    ):
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule is not a Git worktree"
        )
    head = _oracle_git(submodule_root, ["rev-parse", "HEAD"], submodule)
    if head != submodule.commit:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule HEAD does not match"
        )
    status = _oracle_git(
        submodule_root,
        ["status", "--porcelain=v1", "--untracked-files=all"],
        submodule,
    )
    if status:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule has a dirty worktree"
        )
    try:
        superproject = Path(
            _oracle_git(
                submodule_root,
                ["rev-parse", "--show-superproject-working-tree"],
                submodule,
            )
        ).resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "submodule relationship could not be resolved"
        ) from error
    if superproject != root.resolve():
        raise OracleVerificationError(
            f"source {submodule.key} at {submodule.commit}: "
            "checkout is not attached to the oracle source"
        )


def verify_oracle_source(
    source: OracleSourceSpec,
    *,
    project_root: Path,
    environment: Mapping[str, str] | None = None,
) -> None:
    """Verify one clean oracle checkout, its blobs, and required submodules."""

    env = os.environ if environment is None else environment
    root_value = env.get(source.environment)
    if not root_value:
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: "
            f"required environment variable {source.environment} is not set"
        )
    root = _oracle_resolved_directory(root_value, source, project_root)
    if (
        _oracle_git(
            root,
            ["rev-parse", "--is-inside-work-tree"],
            source,
        )
        != "true"
    ):
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: "
            "checkout is not a Git worktree"
        )
    status = _oracle_git(
        root,
        [
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ],
        source,
    )
    if status:
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: checkout has a dirty worktree"
        )
    head = _oracle_git(root, ["rev-parse", "HEAD"], source)
    if head != source.commit:
        raise OracleVerificationError(
            f"source {source.key} at {source.commit}: checkout HEAD does not match"
        )
    _verify_oracle_blobs(root, source)
    for submodule in source.submodules:
        _verify_oracle_submodule(root, source, submodule)


def verify_oracle_references(
    manifest_path: Path,
    *,
    project_root: Path,
    environment: Mapping[str, str] | None = None,
) -> list[OracleSourceSpec]:
    """Verify all behavior-only regex oracle checkouts from a manifest."""

    sources = load_oracle_manifest(manifest_path)
    for source in sources:
        verify_oracle_source(
            source,
            project_root=project_root,
            environment=environment,
        )
    return sources


def _tracked_paths(project_root: Path) -> list[str]:
    result = _run(
        ["git", "-C", os.fspath(project_root), "ls-files", "-z"],
        error_type=RepositoryHygieneError,
        failure="tracked files could not be inspected",
    )
    if result.returncode != 0:
        raise RepositoryHygieneError("tracked files could not be inspected")
    return [path for path in result.stdout.split("\0") if path]


def _display_relative_path(path: str) -> str:
    encoded: list[str] = []
    for character in path:
        codepoint = ord(character)
        if 32 <= codepoint < 127 and character != "\\":
            encoded.append(character)
        elif codepoint <= 0xFF:
            encoded.append(f"\\x{codepoint:02x}")
        elif codepoint <= 0xFFFF:
            encoded.append(f"\\u{codepoint:04x}")
        else:
            encoded.append(f"\\U{codepoint:08x}")
    return "".join(encoded)


def _safe_relative_parts(path: str) -> tuple[str, ...]:
    pure_path = PurePosixPath(path)
    if pure_path.is_absolute() or ".." in pure_path.parts or not pure_path.parts:
        raise ValueError("path is not repository-relative")
    return pure_path.parts


def forbidden_repository_path(path: str) -> bool:
    """Return whether a tracked path contains a forbidden reference root."""

    parts = _safe_relative_parts(path)
    return ".gitmodules" in parts or any(
        part in KNOWN_REFERENCE_NAMES for part in parts
    )


def git_blob_sha(contents: bytes) -> str:
    """Return the Git blob object ID for raw file or symlink contents."""

    header = f"blob {len(contents)}\0".encode("ascii")
    return hashlib.sha1(header + contents, usedforsecurity=False).hexdigest()


def _path_blob_sha(path: Path) -> str:
    if path.is_symlink():
        return git_blob_sha(os.fsencode(os.readlink(path)))
    return git_blob_sha(path.read_bytes())


def _manifest_blob_shas(
    sources: Iterable[SourceSpec | OracleSourceSpec],
) -> frozenset[str]:
    return frozenset(blob.sha for source in sources for blob in source.blobs)


def _hygiene_sources(
    project_root: Path,
) -> list[SourceSpec | OracleSourceSpec]:
    return [
        *load_manifest(project_root / DEFAULT_MANIFEST),
        *load_oracle_manifest(project_root / DEFAULT_ORACLE_MANIFEST),
    ]


def _reject_symlink_escape(path: Path, project_root: Path, relative: str) -> None:
    if not path.is_symlink():
        return
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError) as error:
        raise RepositoryHygieneError(
            f"symlink could not be resolved: {_display_relative_path(relative)}"
        ) from error
    if resolved != project_root and project_root not in resolved.parents:
        raise RepositoryHygieneError(
            f"symlink escapes project: {_display_relative_path(relative)}"
        )


def check_repository(project_root: Path) -> None:
    """Reject external reference content and nested Git metadata."""

    try:
        resolved_project_root = project_root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise RepositoryHygieneError("project root is unavailable") from error
    if not resolved_project_root.is_dir():
        raise RepositoryHygieneError("project root is not a directory")

    sources = _hygiene_sources(resolved_project_root)
    reference_blob_shas = _manifest_blob_shas(sources)
    for tracked_path in _tracked_paths(resolved_project_root):
        try:
            tracked_parts = _safe_relative_parts(tracked_path)
            forbidden = forbidden_repository_path(tracked_path)
        except ValueError as error:
            raise RepositoryHygieneError(
                "tracked-file list contains an invalid path"
            ) from error
        if forbidden:
            raise RepositoryHygieneError(
                f"forbidden tracked path: {_display_relative_path(tracked_path)}"
            )
        tracked_file = resolved_project_root.joinpath(*tracked_parts)
        _reject_symlink_escape(tracked_file, resolved_project_root, tracked_path)
        try:
            actual_sha = _path_blob_sha(tracked_file)
        except OSError as error:
            raise RepositoryHygieneError(
                f"tracked file could not be inspected: "
                f"{_display_relative_path(tracked_path)}"
            ) from error
        if actual_sha in reference_blob_shas:
            raise RepositoryHygieneError(
                f"tracked file matches reference blob: "
                f"{_display_relative_path(tracked_path)}"
            )

    def walk_error(_error: OSError) -> None:
        raise RepositoryHygieneError("project filesystem could not be inspected")

    for current_dir, directory_names, file_names in os.walk(
        resolved_project_root,
        topdown=True,
        onerror=walk_error,
        followlinks=False,
    ):
        current_path = Path(current_dir)
        relative_current = current_path.relative_to(resolved_project_root)

        for name in [*directory_names, *file_names]:
            relative = (relative_current / name).as_posix()
            _reject_symlink_escape(
                current_path / name,
                resolved_project_root,
                relative,
            )

        forbidden_directory = next(
            (name for name in directory_names if name in KNOWN_REFERENCE_NAMES),
            None,
        )
        if forbidden_directory is not None:
            path = relative_current / forbidden_directory
            raise RepositoryHygieneError(
                f"forbidden reference directory: "
                f"{_display_relative_path(path.as_posix())}"
            )

        if current_path == resolved_project_root and ".git" in directory_names:
            directory_names.remove(".git")

        nested_git_candidates = [*directory_names, *file_names]
        if current_path == resolved_project_root:
            nested_git_candidates = [
                name for name in nested_git_candidates if name != ".git"
            ]
        nested_git = next(
            (name for name in nested_git_candidates if name == ".git"),
            None,
        )
        if nested_git is not None:
            path = relative_current / nested_git
            raise RepositoryHygieneError(
                f"nested Git directory: {_display_relative_path(path.as_posix())}"
            )

        gitmodules = next(
            (name for name in [*directory_names, *file_names] if name == ".gitmodules"),
            None,
        )
        if gitmodules is not None:
            path = relative_current / gitmodules
            raise RepositoryHygieneError(
                f"forbidden .gitmodules path: {_display_relative_path(path.as_posix())}"
            )


_LIST_ITEM_PATTERN = re.compile(r"^(?P<indent> *)-\s+(?P<body>.*)$")
_FIELD_PATTERN = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_-]*)\s*:\s*(?P<value>.*)$")
_CHECKOUT_PATTERN = re.compile(
    r"actions/checkout@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_NODE_PATTERN = re.compile(
    r"actions/setup-node@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_GO_PATTERN = re.compile(
    r"actions/setup-go@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_SWIFT_PATTERN = re.compile(
    r"swift-actions/setup-swift@(?P<sha>[0-9a-f]{40})\Z"
)
_UPLOAD_ARTIFACT_PATTERN = re.compile(
    r"actions/upload-artifact@(?P<sha>[0-9a-f]{40})\Z"
)
ORACLE_PULL_REQUEST_PATHS = frozenset(
    {
        "tools/**",
        ".github/workflows/regex-oracle-conformance.yml",
        "README.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "docs/architecture.md",
    }
)
_STAGING_DESTINATION_PATTERN = re.compile(
    r"""destination\s*=\s*["']?\$RUNNER_TEMP/adblock-ast-references["']?"""
)
_STAGING_MOVE_PATTERN = re.compile(
    r"""^\s*mv\s+["']?reference-stage/.*["']?\s+["']?\$destination/"""
)
_SOURCE_LOOP_PATTERN = re.compile(r"^\s*for\s+source\s+in\s+(?P<keys>.+?)\s*;\s*do\s*$")


def _yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] in {"'", '"'}:
        quote = value[0]
        end = 1
        while end < len(value):
            if value[end] == quote and (
                end + 1 == len(value) or value[end + 1].isspace()
            ):
                tail = value[end + 1 :].strip()
                if not tail or tail.startswith("#"):
                    return value[1:end]
            end += 1
        raise ValueError("unterminated quoted scalar")
    return value.split(" #", 1)[0].rstrip()


def _action_steps(workflow: str) -> list[dict[str, str]]:
    lines = workflow.splitlines()
    steps: list[dict[str, str]] = []
    for steps_index, steps_line in enumerate(lines):
        steps_match = re.fullmatch(r"(?P<indent> *)steps:\s*(?:#.*)?", steps_line)
        if steps_match is None:
            continue
        scope_indent = len(steps_match.group("indent"))
        scope_end = len(lines)
        for later_index in range(steps_index + 1, len(lines)):
            line = lines[later_index]
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(line) - len(stripped) <= scope_indent:
                scope_end = later_index
                break

        list_starts = [
            (index, match)
            for index in range(steps_index + 1, scope_end)
            if (match := _LIST_ITEM_PATTERN.fullmatch(lines[index]))
        ]
        if not list_starts:
            continue
        list_indent = min(len(match.group("indent")) for _, match in list_starts)
        blocks = [
            (index, match)
            for index, match in list_starts
            if len(match.group("indent")) == list_indent
        ]
        for block_position, (start, match) in enumerate(blocks):
            end = blocks[block_position + 1][0] if block_position + 1 < len(blocks) else scope_end
            entries = [match.group("body"), *lines[start + 1 : end]]
            fields: dict[str, str] = {}
            for entry in entries:
                field = _FIELD_PATTERN.fullmatch(entry.lstrip())
                if field:
                    field_name = field.group("name")
                    if field_name in fields:
                        raise WorkflowCheckError(
                            f"workflow checkout block repeats field {field_name!r}"
                        )
                    try:
                        fields[field_name] = _yaml_scalar(field.group("value"))
                    except ValueError as error:
                        raise WorkflowCheckError(
                            "workflow contains an invalid quoted scalar"
                        ) from error
            if fields.get("uses") is not None:
                steps.append(fields)
    return steps


def _checkout_steps(workflow: str) -> list[dict[str, str]]:
    """Extract actions/checkout steps from a workflow."""

    return [
        fields
        for fields in _action_steps(workflow)
        if (
            fields.get("uses") == "actions/checkout"
            or fields.get("uses", "").startswith("actions/checkout@")
        )
    ]


def workflow_checkout_pairs(workflow: str) -> list[tuple[str, str]]:
    """Extract repository/ref pairs from actions/checkout steps."""

    pairs: list[tuple[str, str]] = []
    for fields in _checkout_steps(workflow):
        repository = fields.get("repository")
        reference = fields.get("ref")
        if repository is None:
            continue
        if reference is None:
            raise WorkflowCheckError(
                f"workflow checkout for {repository}: repository/ref pair is incomplete"
            )
        pairs.append((repository, reference))
    return pairs


def _check_workflow_staging(workflow: str, sources: Sequence[SourceSpec]) -> None:
    lines = workflow.splitlines()
    if not any(_STAGING_DESTINATION_PATTERN.search(line) for line in lines):
        raise WorkflowCheckError(
            "workflow is missing the RUNNER_TEMP reference staging destination"
        )
    if not any(_STAGING_MOVE_PATTERN.search(line) for line in lines):
        raise WorkflowCheckError(
            "workflow does not move reference-stage entries into RUNNER_TEMP"
        )

    moved_keys: set[str] = set()
    for line in lines:
        match = _SOURCE_LOOP_PATTERN.fullmatch(line)
        if match:
            moved_keys.update(match.group("keys").split())
    if not all(source.key in moved_keys for source in sources):
        raise WorkflowCheckError(
            "workflow staging loop does not move every manifest source"
        )
    if "$GITHUB_ENV" not in workflow:
        raise WorkflowCheckError(
            "workflow does not export reference environment variables"
        )
    for source in sources:
        if not any(
            f"{source.environment}=$destination/{source.key}" in line
            and "echo" in line
            for line in lines
        ):
            raise WorkflowCheckError(
                f"workflow does not export environment {source.environment}"
            )


def check_workflow(manifest_path: Path, workflow_path: Path) -> list[SourceSpec]:
    """Verify checkout repository/ref pairs exactly match the manifest."""

    sources = load_manifest(manifest_path)
    try:
        workflow = workflow_path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise WorkflowCheckError("reference workflow does not exist") from error
    except (OSError, UnicodeError) as error:
        raise WorkflowCheckError("reference workflow could not be read") from error

    checkout_steps = _checkout_steps(workflow)
    if not checkout_steps:
        raise WorkflowCheckError("workflow contains no actions/checkout steps")

    expected = {source.repository: source for source in sources}
    project_steps: list[dict[str, str]] = []
    reference_steps: dict[str, dict[str, str]] = {}
    for step_number, fields in enumerate(checkout_steps, start=1):
        checkout_match = _CHECKOUT_PATTERN.fullmatch(fields.get("uses", ""))
        if checkout_match is None:
            raise WorkflowCheckError(
                f"workflow checkout {step_number}: action is not pinned to a "
                "40-character lowercase SHA"
            )
        if fields.get("persist-credentials") != "false":
            raise WorkflowCheckError(
                f"workflow checkout {step_number}: persist-credentials must be false"
            )
        if "repository" not in fields:
            project_steps.append(fields)
            continue

        repository = fields["repository"]
        if repository not in expected:
            raise WorkflowCheckError(
                f"workflow checkout repository {repository!r} is not in the manifest"
            )
        if repository in reference_steps:
            raise WorkflowCheckError(
                f"workflow checkout for {repository!r} is duplicated"
            )
        reference_steps[repository] = fields

    if len(project_steps) != 1:
        raise WorkflowCheckError(
            "workflow must contain exactly one project checkout"
        )
    if project_steps[0].get("path") != "project":
        raise WorkflowCheckError(
            "project checkout path must be 'project'"
        )

    for source in sources:
        fields = reference_steps.get(source.repository)
        if fields is None:
            raise WorkflowCheckError(
                f"workflow checkout for {source.repository!r} is missing"
            )
        if fields.get("ref") != source.commit:
            raise WorkflowCheckError(
                f"workflow checkout for {source.repository!r}: "
                "ref does not match the manifest"
            )
        if fields.get("path") != f"reference-stage/{source.key}":
            raise WorkflowCheckError(
                f"workflow checkout for {source.repository!r}: "
                "path does not match the manifest key"
            )
        if source.history and fields.get("fetch-depth") != "0":
            raise WorkflowCheckError(
                f"workflow checkout for {source.repository!r}: "
                "history source requires fetch-depth: 0"
            )

    _check_workflow_staging(workflow, sources)
    return sources


def _read_workflow(path: Path, failure: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise WorkflowCheckError(failure) from error
    except (OSError, UnicodeError) as error:
        raise WorkflowCheckError(failure) from error


def _yaml_section_fields(workflow: str, section: str) -> set[str]:
    lines = workflow.splitlines()
    fields: set[str] = set()
    for index, line in enumerate(lines):
        if line.rstrip() != f"{section}:":
            continue
        section_end = len(lines)
        for later_index in range(index + 1, len(lines)):
            candidate = lines[later_index]
            stripped = candidate.lstrip()
            if stripped and not stripped.startswith("#") and candidate == stripped:
                section_end = later_index
                break
        for candidate in lines[index + 1 : section_end]:
            match = re.fullmatch(r"  (?P<name>[A-Za-z0-9_-]+)\s*:\s*(?P<value>.*)", candidate)
            if match is not None:
                fields.add(match.group("name"))
        return fields
    return fields


def _check_oracle_workflow_events(workflow: str) -> None:
    events = _yaml_section_fields(workflow, "on")
    if events != {"workflow_dispatch", "pull_request", "schedule"}:
        raise WorkflowCheckError(
            "oracle workflow must expose pull-request smoke plus scheduled/manual jobs"
        )
    if not re.search(r"^\s{4}-\s+cron:\s+\S+", workflow, re.MULTILINE):
        raise WorkflowCheckError("oracle workflow schedule is missing a cron trigger")
    lines = workflow.splitlines()
    paths: set[str] = set()
    inside_paths = False
    for line in lines:
        if line == "    paths:":
            inside_paths = True
            continue
        if inside_paths:
            match = re.fullmatch(r'      - (?P<value>.+)', line)
            if match is None:
                inside_paths = False
                continue
            try:
                paths.add(_yaml_scalar(match.group("value")))
            except ValueError as error:
                raise WorkflowCheckError(
                    "oracle workflow contains an invalid path scalar"
                ) from error
    if paths != ORACLE_PULL_REQUEST_PATHS:
        raise WorkflowCheckError(
            "oracle workflow pull-request paths do not match the oracle contract"
        )


def _check_oracle_workflow_permissions(workflow: str) -> None:
    lines = workflow.splitlines()
    if "permissions:" not in lines:
        raise WorkflowCheckError("oracle workflow permissions are missing")
    if _yaml_section_fields(workflow, "permissions") != {"contents"}:
        raise WorkflowCheckError(
            "oracle workflow must declare only read-only contents permission"
        )
    if not any(line == "  contents: read" for line in lines):
        raise WorkflowCheckError("oracle workflow must use read-only contents permission")
    for line in lines:
        permission = re.fullmatch(
            r"\s{2}(?:contents|actions|checks|issues|id-token|packages|"
            r"pull-requests|statuses):\s*(?P<value>.+)",
            line,
        )
        if permission is not None and permission.group("value") != "read":
            raise WorkflowCheckError("oracle workflow grants a non-read permission")


def _check_oracle_staging(
    workflow: str,
    sources: Sequence[OracleSourceSpec],
) -> None:
    lines = workflow.splitlines()
    destination = '$RUNNER_TEMP/adblock-ast-regex-oracles'
    if not any(
        line.strip() == f'destination="{destination}"'
        for line in lines
    ):
        raise WorkflowCheckError(
            "oracle workflow is missing the RUNNER_TEMP staging destination"
        )

    loops = list(
        match.group("keys").split()
        for match in (
            _SOURCE_LOOP_PATTERN.fullmatch(line)
            for line in lines
        )
        if match is not None
    )
    if len(loops) != 1:
        raise WorkflowCheckError(
            "oracle workflow must contain exactly one source staging loop"
        )
    expected_keys = {source.key for source in sources}
    if set(loops[0]) != expected_keys or len(loops[0]) != len(expected_keys):
        raise WorkflowCheckError(
            "oracle workflow staging loop does not contain exactly the top-level sources"
        )
    move_line = 'mv "reference-stage/$source" "$destination/$source"'
    if not any(line.strip() == move_line for line in lines):
        raise WorkflowCheckError(
            "oracle workflow does not move reference-stage entries into RUNNER_TEMP"
        )
    if not any(line.strip() == 'rmdir reference-stage' for line in lines):
        raise WorkflowCheckError(
            "oracle workflow does not remove the staging directory"
        )
    if "$GITHUB_ENV" not in workflow:
        raise WorkflowCheckError(
            "oracle workflow does not export source environments"
        )
    for source in sources:
        expected = (
            f'echo "{source.environment}=$destination/{source.key}"'
        )
        if not any(line.strip() == expected for line in lines):
            raise WorkflowCheckError(
                f"oracle workflow does not export environment {source.environment}"
            )

    for source in sources:
        for submodule in source.submodules:
            expected = (
                f'git -C "$destination/{source.key}" '
                f'submodule update --init -- "{submodule.path}"'
            )
            if not any(line.strip() == expected for line in lines):
                raise WorkflowCheckError(
                    f"oracle workflow does not materialize submodule "
                    f"{source.key}/{submodule.path}"
                )


def check_oracle_workflow(
    manifest_path: Path,
    workflow_path: Path,
) -> list[OracleSourceSpec]:
    """Statically verify the scheduled regex oracle source workflow."""

    sources = load_oracle_manifest(manifest_path)
    workflow = _read_workflow(
        workflow_path,
        "regex oracle workflow does not exist",
    )
    _check_oracle_workflow_events(workflow)
    _check_oracle_workflow_permissions(workflow)

    action_steps = _action_steps(workflow)
    checkout_steps = _checkout_steps(workflow)
    if not checkout_steps:
        raise WorkflowCheckError(
            "oracle workflow contains no actions/checkout steps"
        )
    use_lines = [
        _yaml_scalar(match.group("value"))
        for line in workflow.splitlines()
        if (match := re.fullmatch(r"\s+uses:\s*(?P<value>.+)", line)) is not None
    ]
    if len(use_lines) != len(action_steps):
        raise WorkflowCheckError(
            "oracle workflow contains an action outside a steps block"
        )
    runtime_actions = {
        "node": (_SETUP_NODE_PATTERN, "node-version"),
        "go": (_SETUP_GO_PATTERN, "go-version"),
        "swift": (_SETUP_SWIFT_PATTERN, "swift-version"),
    }
    scripted_runtimes = {"rust"}
    setup_steps: dict[str, list[dict[str, str]]] = {
        runtime: [] for runtime in runtime_actions
    }
    upload_steps: list[dict[str, str]] = []
    for fields in action_steps:
        uses = fields.get("uses", "")
        if uses == "actions/checkout" or uses.startswith("actions/checkout@"):
            continue
        if _UPLOAD_ARTIFACT_PATTERN.fullmatch(uses):
            upload_steps.append(fields)
            continue
        matched_runtime = next(
            (
                runtime
                for runtime, (pattern, _field) in runtime_actions.items()
                if pattern.fullmatch(uses)
            ),
            None,
        )
        if matched_runtime is None:
            raise WorkflowCheckError(
                f"oracle workflow uses unsupported action {uses!r}"
            )
        setup_steps[matched_runtime].append(fields)
    if len(upload_steps) != 1:
        raise WorkflowCheckError(
            "oracle workflow must contain one failure artifact upload"
        )
    upload = upload_steps[0]
    if (
        upload.get("if") != "failure()"
        or upload.get("name") != "regex-oracle-observations"
        or upload.get("path") != "$RUNNER_TEMP/regex-oracle-*.jsonl"
        or upload.get("if-no-files-found") != "ignore"
        or upload.get("retention-days") != "7"
    ):
        raise WorkflowCheckError(
            "oracle workflow failure artifact contract is invalid"
        )
    manifest_runtimes = {
        runtime
        for source in sources
        for runtime in [
            source.runtime,
            *[item.name for item in source.additional_runtimes],
        ]
        if runtime is not None
    }
    if manifest_runtimes - runtime_actions.keys() - scripted_runtimes:
        raise WorkflowCheckError(
            "oracle workflow has no action mapping for a manifest runtime"
        )
    for runtime, (_pattern, version_field) in runtime_actions.items():
        versions = {
            version
            for source in sources
            for item_runtime, version in [
                (source.runtime, source.runtime_version),
                *[
                    (item.name, item.version)
                    for item in source.additional_runtimes
                ],
            ]
            if item_runtime == runtime and version is not None
        }
        configured_versions = [
            step.get(version_field)
            for step in setup_steps[runtime]
        ]
        if (
            not versions
            or set(configured_versions) != versions
            or len(configured_versions) != len(versions)
        ):
            raise WorkflowCheckError(
                f"oracle workflow {runtime} versions do not match the source manifest"
            )

    github_sources = {
        source.repository: source
        for source in sources
        if source.provider == "github"
    }
    gitlab_sources = [
        source for source in sources if source.provider == "gitlab"
    ]
    project_steps: list[dict[str, str]] = []
    source_steps: dict[str, dict[str, str]] = {}
    for step_number, fields in enumerate(checkout_steps, start=1):
        checkout_match = _CHECKOUT_PATTERN.fullmatch(fields.get("uses", ""))
        if checkout_match is None:
            raise WorkflowCheckError(
                f"oracle workflow checkout {step_number}: action is not pinned "
                "to a 40-character lowercase SHA"
            )
        if fields.get("persist-credentials") != "false":
            raise WorkflowCheckError(
                f"oracle workflow checkout {step_number}: "
                "persist-credentials must be false"
            )
        repository = fields.get("repository")
        if repository is None:
            project_steps.append(fields)
            continue
        source = github_sources.get(repository)
        if source is None:
            if any(item.repository == repository for item in gitlab_sources):
                raise WorkflowCheckError(
                    f"GitLab source {repository!r} must be materialized "
                    "without actions/checkout"
                )
            raise WorkflowCheckError(
                f"oracle workflow checkout repository {repository!r} "
                "is not a GitHub source in the manifest"
            )
        if repository in source_steps:
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r} is duplicated"
            )
        if fields.get("ref") != source.commit:
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "ref does not match the manifest"
            )
        if fields.get("path") != f"reference-stage/{source.key}":
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "path does not match the manifest key"
            )
        if fields.get("submodules") != "false":
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "submodules must be materialized separately"
            )
        source_steps[repository] = fields

    if (
        len(project_steps) != 2
        or any(step.get("path") != "project" for step in project_steps)
    ):
        raise WorkflowCheckError(
            "oracle workflow must contain smoke/full project checkouts at path 'project'"
        )
    missing_checkout = github_sources.keys() - source_steps.keys()
    if missing_checkout:
        raise WorkflowCheckError(
            f"oracle workflow checkout for {min(missing_checkout)!r} is missing"
        )

    stripped_lines = {line.strip() for line in workflow.splitlines()}
    for source in gitlab_sources:
        clone = (
            f'git clone --no-checkout --filter=blob:none '
            f'"{source.checkout}" "reference-stage/{source.key}"'
        )
        checkout = (
            f'git -C "reference-stage/{source.key}" '
            f'checkout --detach {source.commit}'
        )
        if clone not in stripped_lines:
            raise WorkflowCheckError(
                f"oracle workflow is missing exact GitLab materialization "
                f"for {source.repository!r}"
            )
        if checkout not in stripped_lines:
            raise WorkflowCheckError(
                f"oracle workflow GitLab ref for {source.repository!r} "
                "does not match the manifest"
            )

    _check_oracle_staging(workflow, sources)

    required_commands = {
        "python3 tools/reference_check.py check-oracle-sources",
        "python3 tools/reference_check.py verify-oracle-sources",
        "python3 tools/reference_check.py check-oracle-workflow",
        'python3 -m unittest discover -s tools/tests -p "test_*.py"',
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles.jsonl "
            "--adapter "
            "fixture-self=tools/tests/fakes/regex_oracle_adapter.py "
            '--report "$RUNNER_TEMP/regex-oracle-smoke.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles.jsonl "
            "--adapter "
            "fixture-self=tools/tests/fakes/regex_oracle_adapter.py "
            '--report "$RUNNER_TEMP/regex-oracle-fake.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-ubo.jsonl "
            "--adapter ubo=tools/regex-oracle-adapters/ubo.mjs "
            "--adapter ubol=tools/regex-oracle-adapters/ubol.mjs "
            '--report "$RUNNER_TEMP/regex-oracle-ubo.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-adguard.jsonl "
            "--startup-timeout 180 --case-timeout 10 "
            "--adapter tsurlfilter=tools/regex-oracle-adapters/tsurlfilter.mjs "
            "--adapter urlfilter=tools/regex-oracle-adapters/urlfilter.py "
            '--report "$RUNNER_TEMP/regex-oracle-adguard.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-safari.jsonl "
            "--startup-timeout 600 --case-timeout 30 "
            "--adapter "
            "safari-converter=tools/regex-oracle-adapters/safari_converter.py "
            '--report "$RUNNER_TEMP/regex-oracle-safari.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-abp.jsonl "
            "--adapter "
            "abp-extensions=tools/regex-oracle-adapters/abp_extensions.mjs "
            "--adapter abp2dnr=tools/regex-oracle-adapters/abp2dnr.mjs "
            '--report "$RUNNER_TEMP/regex-oracle-abp.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-wblock.jsonl "
            "--startup-timeout 300 --case-timeout 20 "
            "--adapter wblock=tools/regex-oracle-adapters/wblock.py "
            '--report "$RUNNER_TEMP/regex-oracle-wblock.jsonl"'
        ),
    }
    command_lines = {
        line.removeprefix("run: ").strip()
        for line in stripped_lines
    }
    if any(command not in command_lines for command in required_commands):
        raise WorkflowCheckError(
            "oracle workflow is missing required source, protocol, or fake checks"
        )
    adapter_lines = [
        line
        for line in workflow.splitlines()
        if "tools/regex_oracle.py" in line and "--adapter" in line
    ]
    expected_adapter_lines = {
        f"run: {command}"
        for command in required_commands
        if "tools/regex_oracle.py run" in command
    }
    if len(adapter_lines) != 7 or {
        line.strip() for line in adapter_lines
    } != expected_adapter_lines:
        raise WorkflowCheckError(
            "oracle workflow adapters do not match the pinned product contract"
        )
    required_build_lines = {
        'npm exec --yes --package=pnpm@10.33.4 -- pnpm --dir '
        '"$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT" install --frozen-lockfile',
        'node "$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT/scripts/'
        'inject-package-versions.mjs"',
        'npm exec --yes --package=pnpm@10.33.4 -- pnpm --dir '
        '"$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT" exec lerna run build '
        '--scope=@adguard/tsurlfilter --scope=@adguard/dnr-converter '
        '--include-dependencies',
    }
    if any(line not in stripped_lines for line in required_build_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned tsurlfilter build contract"
        )
    required_abp_build_lines = {
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" ci',
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" run rebuild',
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" test',
    }
    if any(line not in stripped_lines for line in required_abp_build_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned ABP2DNR build contract"
        )
    rust_versions = {
        version
        for source in sources
        for item_runtime, version in [
            (source.runtime, source.runtime_version),
            *[
                (item.name, item.version)
                for item in source.additional_runtimes
            ],
        ]
        if item_runtime == "rust" and version is not None
    }
    if len(rust_versions) != 1:
        raise WorkflowCheckError(
            "oracle workflow must declare one exact rust runtime pin"
        )
    rust_version = next(iter(rust_versions))
    required_wblock_lines = {
        f"rustup toolchain install {rust_version} "
        "--profile minimal --no-self-update",
        'npm --prefix "$ADBLOCK_AST_WBLOCK_ROOT/'
        'Packages/wblock-engine/harness" ci',
    }
    if any(
        line not in stripped_lines
        and f"run: {line}" not in stripped_lines
        for line in required_wblock_lines
    ):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned wBlock build contract"
        )
    required_job_guards = {
        "if: github.event_name == 'pull_request'",
        "if: github.event_name != 'pull_request'",
    }
    if any(line not in stripped_lines for line in required_job_guards):
        raise WorkflowCheckError(
            "oracle workflow is missing smoke/full job event guards"
        )
    required_smoke_lines = {
        "python3 tools/reference_check.py check-repository",
        "python3 tools/reference_check.py check-oracle-sources",
        "python3 tools/reference_check.py check-oracle-workflow",
        "python3 tools/reference_check.py check-package",
        'python3 -m unittest discover -s tools/tests -p "test_*.py"',
    }
    if any(line not in stripped_lines for line in required_smoke_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pull-request smoke contract"
        )
    return sources


def pin_freshness(manifest_path: Path) -> list[PinFreshnessResult]:
    """Read each public source's default HEAD and compare it with the pin."""

    results: list[PinFreshnessResult] = []
    for source in load_manifest(manifest_path):
        result = _run(
            ["git", "ls-remote", source.url, "HEAD"],
            error_type=PinFreshnessError,
            failure=(
                f"source {source.key} at {source.commit}: "
                "remote HEAD could not be queried"
            ),
        )
        if result.returncode != 0:
            raise PinFreshnessError(
                f"source {source.key} at {source.commit}: "
                "remote HEAD could not be queried"
            )

        matches = [
            line.split("\t", 1)[0]
            for line in result.stdout.splitlines()
            if line.endswith("\tHEAD")
        ]
        if len(matches) != 1 or not SHA_PATTERN.fullmatch(matches[0]):
            raise PinFreshnessError(
                f"source {source.key} at {source.commit}: "
                "remote HEAD response is invalid"
            )
        results.append(
            PinFreshnessResult(
                key=source.key,
                pinned=source.commit,
                current=matches[0],
            )
        )
    return results


def forbidden_package_paths(lines: Iterable[str]) -> list[str]:
    """Return sanitized package paths containing forbidden components."""

    forbidden: list[str] = []
    for line in lines:
        path = line.removesuffix("\r")
        if not path or not path.strip():
            continue
        try:
            parts = _safe_relative_parts(path)
        except ValueError as error:
            raise PackageContentError(
                "cargo package produced an invalid path"
            ) from error
        if any(part in FORBIDDEN_PACKAGE_PARTS for part in parts):
            forbidden.append(_display_relative_path(path))
    return forbidden


def check_package_list(output: str) -> None:
    """Validate paths produced by ``cargo package --list``."""

    forbidden = forbidden_package_paths(output.splitlines())
    if forbidden:
        raise PackageContentError(
            f"package contains forbidden content: {', '.join(forbidden)}"
        )


def check_package_provenance(
    output: str,
    project_root: Path,
    sources: Sequence[SourceSpec | OracleSourceSpec],
) -> None:
    """Reject package-listed files whose exact Git blobs came from references."""

    reference_blob_shas = _manifest_blob_shas(sources)
    for line in output.splitlines():
        path = line.removesuffix("\r")
        if not path or not path.strip():
            continue
        if path in VIRTUAL_GENERATED_PACKAGE_FILES:
            continue
        try:
            parts = _safe_relative_parts(path)
        except ValueError as error:
            raise PackageContentError(
                "cargo package produced an invalid path"
            ) from error
        package_file = project_root.joinpath(*parts)
        try:
            actual_sha = _path_blob_sha(package_file)
        except OSError as error:
            raise PackageContentError(
                f"package file could not be inspected: "
                f"{_display_relative_path(path)}"
            ) from error
        if actual_sha in reference_blob_shas:
            raise PackageContentError(
                f"package file matches reference blob: "
                f"{_display_relative_path(path)}"
            )


def check_package(project_root: Path) -> None:
    """Run Cargo package listing and reject forbidden package content."""

    result = _run(
        ["cargo", "package", "--list", "--locked", "--allow-dirty"],
        cwd=project_root,
        error_type=PackageContentError,
        failure="cargo package could not be run",
    )
    if result.returncode != 0:
        raise PackageContentError("cargo package listing failed")
    check_package_list(result.stdout)
    try:
        sources = _hygiene_sources(project_root.resolve())
    except (ManifestError, OSError) as error:
        raise PackageContentError(
            "reference manifests could not be read"
        ) from error
    check_package_provenance(result.stdout, project_root.resolve(), sources)


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate external references and package hygiene."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify_parser = subparsers.add_parser(
        "verify", help="verify all configured reference checkouts"
    )
    verify_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_MANIFEST.as_posix()})",
    )
    subparsers.add_parser(
        "check-repository", help="reject reference copies and nested repositories"
    )
    subparsers.add_parser(
        "check-package", help="reject forbidden Cargo package content"
    )
    workflow_parser = subparsers.add_parser(
        "check-workflow", help="verify workflow checkout pins match the manifest"
    )
    workflow_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_MANIFEST.as_posix()})",
    )
    workflow_parser.add_argument(
        "--workflow",
        type=Path,
        default=None,
        help=f"workflow path (default: {DEFAULT_WORKFLOW.as_posix()})",
    )
    freshness_parser = subparsers.add_parser(
        "pin-freshness", help="compare pins with current public default HEADs"
    )
    freshness_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_MANIFEST.as_posix()})",
    )
    oracle_manifest_parser = subparsers.add_parser(
        "check-oracle-sources",
        help="validate the regex oracle source manifest",
    )
    oracle_manifest_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_ORACLE_MANIFEST.as_posix()})",
    )
    oracle_verify_parser = subparsers.add_parser(
        "verify-oracle-sources",
        help="verify all configured regex oracle checkouts",
    )
    oracle_verify_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_ORACLE_MANIFEST.as_posix()})",
    )
    oracle_workflow_parser = subparsers.add_parser(
        "check-oracle-workflow",
        help="verify the scheduled regex oracle workflow",
    )
    oracle_workflow_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"manifest path (default: {DEFAULT_ORACLE_MANIFEST.as_posix()})",
    )
    oracle_workflow_parser.add_argument(
        "--workflow",
        type=Path,
        default=None,
        help=f"workflow path (default: {DEFAULT_ORACLE_WORKFLOW.as_posix()})",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line interface."""

    arguments = _parser().parse_args(argv)
    project_root = _project_root()
    try:
        if arguments.command == "verify":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_MANIFEST
            sources = verify_references(
                manifest_path,
                project_root=project_root,
            )
            for source in sources:
                print(f"source {source.key} at {source.commit}: verified")
        elif arguments.command == "check-repository":
            check_repository(project_root)
            print("repository hygiene: verified")
        elif arguments.command == "check-package":
            check_package(project_root)
            print("package content: verified")
        elif arguments.command == "check-workflow":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_MANIFEST
            workflow_path = arguments.workflow
            if workflow_path is None:
                workflow_path = project_root / DEFAULT_WORKFLOW
            sources = check_workflow(manifest_path, workflow_path)
            print(f"workflow references: verified ({len(sources)} sources)")
        elif arguments.command == "pin-freshness":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_MANIFEST
            results = pin_freshness(manifest_path)
            for result in results:
                print(f"{result.key} {result.pinned} {result.current}")
            if any(result.pinned != result.current for result in results):
                return 1
        elif arguments.command == "check-oracle-sources":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_ORACLE_MANIFEST
            sources = load_oracle_manifest(manifest_path)
            print(f"regex oracle sources: verified ({len(sources)} sources)")
        elif arguments.command == "verify-oracle-sources":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_ORACLE_MANIFEST
            sources = verify_oracle_references(
                manifest_path,
                project_root=project_root,
            )
            for source in sources:
                print(f"oracle source {source.key} at {source.commit}: verified")
        elif arguments.command == "check-oracle-workflow":
            manifest_path = arguments.manifest
            if manifest_path is None:
                manifest_path = project_root / DEFAULT_ORACLE_MANIFEST
            workflow_path = arguments.workflow
            if workflow_path is None:
                workflow_path = project_root / DEFAULT_ORACLE_WORKFLOW
            sources = check_oracle_workflow(manifest_path, workflow_path)
            print(f"oracle workflow references: verified ({len(sources)} sources)")
        else:
            raise AssertionError("argparse accepted an unknown command")
    except ReferenceCheckError as error:
        print(f"reference-check: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
