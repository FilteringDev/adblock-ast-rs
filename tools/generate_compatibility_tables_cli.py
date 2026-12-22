"""Compatibility-table generation CLI and orchestration."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

if __package__:
    from .generate_compatibility_tables_common import *
    from .generate_compatibility_tables_model import (
        compatibility_rows,
        independent_compatibility,
        validate_aliases,
    )
    from .generate_compatibility_tables_render import generate_source
    from .generate_compatibility_tables_source import (
        approved_paths,
        source_manifest,
        verify_reference,
    )
else:
    from generate_compatibility_tables_common import *
    from generate_compatibility_tables_model import (
        compatibility_rows,
        independent_compatibility,
        validate_aliases,
    )
    from generate_compatibility_tables_render import generate_source
    from generate_compatibility_tables_source import (
        approved_paths,
        source_manifest,
        verify_reference,
    )

_CLI_DESCRIPTION = (
    "Generate static Rust compatibility tables from an exact AGTree checkout."
    "\n\nThis deliberately implements only the audited YAML subset used by the "
    "pinned AGTree compatibility data. It does not import PyYAML or another "
    "runtime parser."
)

__all__ = [
    'load_checked_data',
    'check_generated',
    'parse_arguments',
    'main',
]

def load_checked_data(
    root: Path,
    manifest_path: Path,
    independent_path: Path = DEFAULT_INDEPENDENT_CATALOG,
) -> str:
    """Verify, load, and render the complete approved compatibility set."""

    source = source_manifest(manifest_path)
    verify_reference(root, source)
    selected = approved_paths(source)
    rows, manifest_rows, aggregate = compatibility_rows(root, selected)
    (
        independent_rows,
        independent_manifests,
        resource_catalogs,
        value_contracts,
        consumer_modifier_sets,
        consumer_modifier_shapes,
    ) = independent_compatibility(independent_path)
    rows["scriptlets"].extend(independent_rows)
    rows["scriptlets"].sort(key=lambda row: row.identity)
    validate_aliases(rows)
    manifest_rows.extend(sorted(independent_manifests, key=lambda row: row.identity))
    return generate_source(
        rows,
        manifest_rows,
        aggregate,
        resource_catalogs,
        value_contracts,
        consumer_modifier_sets,
        consumer_modifier_shapes,
    )


def check_generated(output: Path, expected: str) -> None:
    """Fail unless checked-in generated output is byte-identical."""

    try:
        actual = output.read_text(encoding="utf-8")
    except OSError as error:
        raise GenerationError(
            f"generated output could not be read: {output}"
        ) from error
    if actual != expected:
        fail(f"generated output is stale: {output}; run with --write")


def parse_arguments(arguments: Sequence[str]) -> argparse.Namespace:
    """Parse the generator command line."""

    parser = argparse.ArgumentParser(description=_CLI_DESCRIPTION)
    parser.add_argument(
        "--agtree-root",
        type=Path,
        required=True,
        help="explicit clean checkout of the pinned tsurlfilter commit",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="verify generated output")
    mode.add_argument("--write", action="store_true", help="replace generated output")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--independent-catalog",
        type=Path,
        default=DEFAULT_INDEPENDENT_CATALOG,
        help="project-authored behavior-derived supplemental metadata",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    """Run deterministic generation or drift checking."""

    parsed = parse_arguments(sys.argv[1:] if arguments is None else arguments)
    try:
        generated = load_checked_data(
            parsed.agtree_root, parsed.manifest, parsed.independent_catalog
        )
        if parsed.check:
            check_generated(parsed.output, generated)
            print(
                "compatibility tables: generated output verified "
                f"(schema {SCHEMA_VERSION}, generator {GENERATOR_VERSION})"
            )
        else:
            parsed.output.write_text(generated, encoding="utf-8", newline="\n")
            print(f"compatibility tables: wrote {parsed.output.relative_to(PROJECT_ROOT)}")
        return 0
    except GenerationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
