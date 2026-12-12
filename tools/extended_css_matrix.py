#!/usr/bin/env python3
"""Aggregate normalized extended-CSS oracle reports into a bounded matrix."""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
from typing import Any, Sequence
import sys


SCHEMA_VERSION = 1
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
REPORT_FIELDS = {
    "schema",
    "id",
    "adapter",
    "stage",
    "expected",
    "observation",
    "status",
}


class ExtendedCssMatrixError(Exception):
    """A report or matrix aggregation contract failure."""


def _decode_json(text: str, context: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(key)
            result[key] = value
        return result

    try:
        return json.loads(text, object_pairs_hook=reject_duplicates)
    except (ValueError, UnicodeError) as error:
        raise ExtendedCssMatrixError(f"{context}: malformed JSON") from error


def load_reports(paths: Sequence[Path]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError as error:
            raise ExtendedCssMatrixError(
                f"matrix report could not be read: {path}"
            ) from error
        if len(data) > MAX_REPORT_BYTES:
            raise ExtendedCssMatrixError(
                f"matrix report exceeds the byte bound: {path}"
            )
        for index, raw in enumerate(data.splitlines(), start=1):
            if not raw:
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: blank report lines are not allowed"
                )
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: report is not UTF-8"
                ) from error
            record = _decode_json(text, f"{path}:{index}")
            if not isinstance(record, dict) or set(record) != REPORT_FIELDS:
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: report fields are not exact"
                )
            if (
                type(record["schema"]) is not int
                or record["schema"] != SCHEMA_VERSION
                or record["status"] != "matched"
                or not isinstance(record["id"], str)
                or not isinstance(record["adapter"], str)
                or not isinstance(record["stage"], str)
                or not isinstance(record["expected"], dict)
                or not isinstance(record["observation"], dict)
            ):
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: report row is invalid"
                )
            if record["expected"] != record["observation"]:
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: matched report has divergent observations"
                )
            identity = (record["adapter"], record["id"])
            if identity in seen:
                raise ExtendedCssMatrixError(
                    f"{path}:{index}: duplicate adapter/id {identity!r}"
                )
            seen.add(identity)
            records.append(record)
    if not records:
        raise ExtendedCssMatrixError("matrix has no report rows")
    return records


def outcome(record: dict[str, Any]) -> str:
    observation = record["observation"]
    if observation.get("accepted") is True:
        return "observed"
    issues = observation.get("issues", [])
    if isinstance(issues, list) and "advanced-runtime-required" in issues:
        return "unavailable"
    return "unsupported"


def aggregate(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[(record["adapter"], record["stage"])].append(record)
    adapters: list[dict[str, Any]] = []
    for (adapter, stage), rows in sorted(groups.items()):
        counts = {"observed": 0, "unsupported": 0, "unavailable": 0}
        for row in rows:
            counts[outcome(row)] += 1
        adapters.append(
            {
                "adapter": adapter,
                "stage": stage,
                "cases": len(rows),
                **counts,
            }
        )
    return {
        "schema": SCHEMA_VERSION,
        "kind": "extended-css-conformance-matrix",
        "cases": len(records),
        "rows": adapters,
    }


def write_matrix(path: Path, matrix: dict[str, Any]) -> None:
    encoded = (
        json.dumps(matrix, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise ExtendedCssMatrixError("matrix output exceeds the byte bound")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded)
    except OSError as error:
        raise ExtendedCssMatrixError(
            "matrix output could not be written"
        ) from error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Aggregate extended-CSS oracle observations by adapter and stage."
    )
    parser.add_argument(
        "--report",
        action="append",
        required=True,
        type=Path,
        help="normalized oracle JSONL report",
    )
    parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        matrix = aggregate(load_reports(arguments.report))
        write_matrix(arguments.output, matrix)
    except ExtendedCssMatrixError as error:
        print(f"extended CSS matrix error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
