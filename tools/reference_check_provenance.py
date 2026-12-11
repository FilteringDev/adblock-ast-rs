"""Inspect public HEADs for configured reference pin drift."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

if __package__:
    from .reference_check_common import (
        PinFreshnessError,
        PinFreshnessResult,
        SHA_PATTERN,
        _run,
    )
    from .reference_check_manifest import load_manifest
else:
    from reference_check_common import (
        PinFreshnessError,
        PinFreshnessResult,
        SHA_PATTERN,
        _run,
    )
    from reference_check_manifest import load_manifest


def pin_freshness(
    manifest_path: Path,
    *,
    runner: Callable[..., object] = _run,
) -> list[PinFreshnessResult]:
    """Read each public source's default HEAD and compare it with the pin."""

    results: list[PinFreshnessResult] = []
    for source in load_manifest(manifest_path):
        result = runner(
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
