"""Verify pinned reference and oracle Git checkouts."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Mapping, Sequence

if __package__:
    from .reference_check_common import (
        OracleSourceSpec,
        OracleSubmoduleSpec,
        OracleVerificationError,
        ReferenceVerificationError,
        SourceSpec,
        _run,
        _safe_relative_parts,
    )
    from .reference_check_manifest import load_manifest, load_oracle_manifest
else:
    from reference_check_common import (
        OracleSourceSpec,
        OracleSubmoduleSpec,
        OracleVerificationError,
        ReferenceVerificationError,
        SourceSpec,
        _run,
        _safe_relative_parts,
    )
    from reference_check_manifest import load_manifest, load_oracle_manifest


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
