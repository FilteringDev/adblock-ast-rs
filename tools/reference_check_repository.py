"""Repository hygiene checks for forbidden reference content."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

if __package__:
    from .reference_check_common import (
        DEFAULT_AGTREE_PUBLIC_SURFACE_MANIFEST,
        DEFAULT_DIFF_UPDATE_MANIFEST,
        DEFAULT_EXTENDED_CSS_ORACLE_MANIFEST,
        DEFAULT_MANIFEST,
        DEFAULT_ORACLE_MANIFEST,
        KNOWN_REFERENCE_NAMES,
        RepositoryHygieneError,
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from .reference_check_manifest import load_manifest, load_oracle_manifest
else:
    from reference_check_common import (
        DEFAULT_AGTREE_PUBLIC_SURFACE_MANIFEST,
        DEFAULT_DIFF_UPDATE_MANIFEST,
        DEFAULT_EXTENDED_CSS_ORACLE_MANIFEST,
        DEFAULT_MANIFEST,
        DEFAULT_ORACLE_MANIFEST,
        KNOWN_REFERENCE_NAMES,
        RepositoryHygieneError,
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from reference_check_manifest import load_manifest, load_oracle_manifest


def _tracked_paths(project_root: Path) -> list[str]:
    result = _run(
        ["git", "-C", os.fspath(project_root), "ls-files", "-z"],
        error_type=RepositoryHygieneError,
        failure="tracked files could not be inspected",
    )
    if result.returncode != 0:
        raise RepositoryHygieneError("tracked files could not be inspected")
    return [path for path in result.stdout.split("\0") if path]
def forbidden_repository_path(path: str) -> bool:
    """Return whether a tracked path contains a forbidden reference root."""

    parts = _safe_relative_parts(path)
    return ".gitmodules" in parts or any(
        part in KNOWN_REFERENCE_NAMES for part in parts
    )
def _hygiene_sources(
    project_root: Path,
) -> list[SourceSpec | OracleSourceSpec]:
    public_surface = project_root / DEFAULT_AGTREE_PUBLIC_SURFACE_MANIFEST
    public_sources = load_manifest(public_surface) if public_surface.is_file() else []
    return [
        *load_manifest(project_root / DEFAULT_MANIFEST),
        *load_manifest(project_root / DEFAULT_DIFF_UPDATE_MANIFEST),
        *public_sources,
        *load_oracle_manifest(project_root / DEFAULT_ORACLE_MANIFEST),
        *load_oracle_manifest(
            project_root / DEFAULT_EXTENDED_CSS_ORACLE_MANIFEST
        ),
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
