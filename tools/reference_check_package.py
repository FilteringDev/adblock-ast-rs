"""Validate Cargo package paths and reference provenance."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable, Sequence

if __package__:
    from .reference_check_common import (
        FORBIDDEN_PACKAGE_PARTS,
        VIRTUAL_GENERATED_PACKAGE_FILES,
        ManifestError,
        OracleSourceSpec,
        PackageContentError,
        SourceSpec,
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from .reference_check_repository import _hygiene_sources
else:
    from reference_check_common import (
        FORBIDDEN_PACKAGE_PARTS,
        VIRTUAL_GENERATED_PACKAGE_FILES,
        ManifestError,
        OracleSourceSpec,
        PackageContentError,
        SourceSpec,
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from reference_check_repository import _hygiene_sources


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
def check_package(
    project_root: Path,
    *,
    runner: Callable[..., object] = _run,
) -> None:
    """Run Cargo package listing and reject forbidden package content."""

    result = runner(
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
