#!/usr/bin/env python3
"""Compatibility CLI and module entry point for reference checks."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence
import sys

if __package__:
    from .reference_check_common import *
    from .reference_check_common import (
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from .reference_check_manifest import *
    from .reference_check_manifest import (
        _is_string,
        _oracle_checkout,
        _oracle_commit,
        _oracle_safe_path,
        _parse_oracle_blob,
        _parse_oracle_source,
        _parse_oracle_submodule,
        _parse_source,
        _reject_oracle_terms,
        _require_exact_fields,
        _require_string,
        _source_context,
    )
    from .reference_check_repository import *
    from .reference_check_adapters import check_oracle_adapters
    from .reference_check_repository import (
        _hygiene_sources,
        _reject_symlink_escape,
        _tracked_paths,
    )
    from .reference_check_workflow import *
    from .reference_check_workflow import (
        _action_steps,
        _check_oracle_staging,
        _check_oracle_workflow_events,
        _check_oracle_workflow_permissions,
        _check_workflow_staging,
        _checkout_steps,
        _CHECKOUT_PATTERN,
        _FIELD_PATTERN,
        _LIST_ITEM_PATTERN,
        _read_workflow,
        _SETUP_GO_PATTERN,
        _SETUP_NODE_PATTERN,
        _SETUP_SWIFT_PATTERN,
        _SOURCE_LOOP_PATTERN,
        _STAGING_DESTINATION_PATTERN,
        _STAGING_MOVE_PATTERN,
        _UPLOAD_ARTIFACT_PATTERN,
        _yaml_scalar,
        _yaml_section_fields,
    )
    from .reference_check_verification import *
    from .reference_check_verification import (
        _git,
        _oracle_git,
        _oracle_resolved_directory,
        _resolved_directory,
        _verify_oracle_blobs,
        _verify_oracle_submodule,
    )
    from .reference_check_package import *
    from . import reference_check_package as _package
    from . import reference_check_provenance as _provenance
else:
    from reference_check_common import *
    from reference_check_common import (
        _display_relative_path,
        _manifest_blob_shas,
        _path_blob_sha,
        _run,
        _safe_relative_parts,
    )
    from reference_check_manifest import *
    from reference_check_manifest import (
        _is_string,
        _oracle_checkout,
        _oracle_commit,
        _oracle_safe_path,
        _parse_oracle_blob,
        _parse_oracle_source,
        _parse_oracle_submodule,
        _parse_source,
        _reject_oracle_terms,
        _require_exact_fields,
        _require_string,
        _source_context,
    )
    from reference_check_repository import *
    from reference_check_adapters import check_oracle_adapters
    from reference_check_repository import (
        _hygiene_sources,
        _reject_symlink_escape,
        _tracked_paths,
    )
    from reference_check_workflow import *
    from reference_check_workflow import (
        _action_steps,
        _check_oracle_staging,
        _check_oracle_workflow_events,
        _check_oracle_workflow_permissions,
        _check_workflow_staging,
        _checkout_steps,
        _CHECKOUT_PATTERN,
        _FIELD_PATTERN,
        _LIST_ITEM_PATTERN,
        _read_workflow,
        _SETUP_GO_PATTERN,
        _SETUP_NODE_PATTERN,
        _SETUP_SWIFT_PATTERN,
        _SOURCE_LOOP_PATTERN,
        _STAGING_DESTINATION_PATTERN,
        _STAGING_MOVE_PATTERN,
        _UPLOAD_ARTIFACT_PATTERN,
        _yaml_scalar,
        _yaml_section_fields,
    )
    from reference_check_verification import *
    from reference_check_verification import (
        _git,
        _oracle_git,
        _oracle_resolved_directory,
        _resolved_directory,
        _verify_oracle_blobs,
        _verify_oracle_submodule,
    )
    from reference_check_package import *
    import reference_check_package as _package
    import reference_check_provenance as _provenance


def pin_freshness(manifest_path: Path) -> list[PinFreshnessResult]:
    """Read each public source's default HEAD and compare it with the pin."""

    return _provenance.pin_freshness(manifest_path, runner=_run)


def check_package(project_root: Path) -> None:
    """Run Cargo package listing and reject forbidden package content."""

    _package.check_package(project_root, runner=_run)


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
    oracle_adapter_parser = subparsers.add_parser(
        "check-oracle-adapters",
        help="check hard-coded adapter pins against an oracle manifest",
    )
    oracle_adapter_parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="oracle source manifest path",
    )
    oracle_adapter_parser.add_argument(
        "--adapters-dir",
        type=Path,
        required=True,
        help="directory containing the product oracle adapters",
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
        elif arguments.command == "check-oracle-adapters":
            manifest_path = arguments.manifest
            if not manifest_path.is_absolute():
                manifest_path = project_root / manifest_path
            adapters_directory = arguments.adapters_dir
            if not adapters_directory.is_absolute():
                adapters_directory = project_root / adapters_directory
            check_oracle_adapters(manifest_path, adapters_directory)
            print("oracle adapter pins: verified")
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
