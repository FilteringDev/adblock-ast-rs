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
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
ISO_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
KEY_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ENVIRONMENT_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
REFERENCE_ENVIRONMENT_PATTERN = re.compile(r"ADBLOCK_AST_[A-Z0-9_]+_ROOT\Z")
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
}
VIRTUAL_GENERATED_PACKAGE_FILES = frozenset({"Cargo.toml.orig"})


class ReferenceCheckError(Exception):
    """Base class for expected reference-check failures."""


class ManifestError(ReferenceCheckError):
    """The reference manifest is invalid."""


class ReferenceVerificationError(ReferenceCheckError):
    """A configured reference checkout could not be verified."""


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


def _manifest_blob_shas(sources: Iterable[SourceSpec]) -> frozenset[str]:
    return frozenset(blob.sha for source in sources for blob in source.blobs)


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

    sources = load_manifest(resolved_project_root / DEFAULT_MANIFEST)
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


def _checkout_steps(workflow: str) -> list[dict[str, str]]:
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
            uses = fields.get("uses")
            if uses is not None and (
                uses == "actions/checkout"
                or uses.startswith("actions/checkout@")
            ):
                steps.append(fields)
    return steps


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
    sources: Sequence[SourceSpec],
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
        sources = load_manifest(project_root.resolve() / DEFAULT_MANIFEST)
    except OSError as error:
        raise PackageContentError("reference manifest could not be read") from error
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
        else:
            raise AssertionError("argparse accepted an unknown command")
    except ReferenceCheckError as error:
        print(f"reference-check: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
