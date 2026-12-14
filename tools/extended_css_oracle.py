#!/usr/bin/env python3
"""Strict bounded JSONL driver for extended-CSS behavior-only adapters."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Mapping, Sequence


PROTOCOL_VERSION = 1
MAX_FIXTURE_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_FIXTURE_CASES = 10_000
MAX_LINE_BYTES = 64 * 1024
MAX_STRING_BYTES = 16 * 1024
MAX_COLLECTION_ITEMS = 1024
MAX_JSON_DEPTH = 12
IDENTIFIER_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
STAGES = frozenset({"recognize", "parse", "normalize", "analyze"})
FIXTURE_FIELDS = frozenset(
    {
        "schema",
        "id",
        "case",
        "adapter",
        "stage",
        "context",
        "input",
        "options",
        "expected",
    }
)
RESPONSE_FIELDS = frozenset({"v", "id", "observation"})
OBSERVATION_FIELDS = frozenset(
    {"accepted", "reason", "normalized", "operators", "actions", "issues"}
)


class ExtendedCssOracleError(Exception):
    """A fixture, protocol, adapter, or execution failure."""


class _DuplicateObjectKey(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateObjectKey(key)
        result[key] = value
    return result


def _reject_nonfinite(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _load_json(text: str, context: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        raise ExtendedCssOracleError(f"{context}: malformed JSON") from error


def _require_text(
    value: object,
    field: str,
    context: str,
    *,
    allow_empty: bool = False,
    maximum: int = MAX_STRING_BYTES,
) -> str:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise ExtendedCssOracleError(
            f"{context}: field {field!r} must be a non-empty string"
        )
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ExtendedCssOracleError(
            f"{context}: field {field!r} is not valid UTF-8"
        ) from error
    if len(encoded) > maximum:
        raise ExtendedCssOracleError(
            f"{context}: field {field!r} exceeds the byte bound"
        )
    if any(
        ord(character) < 0x20
        or ord(character) == 0x7F
        or 0xD800 <= ord(character) <= 0xDFFF
        for character in value
    ):
        raise ExtendedCssOracleError(
            f"{context}: field {field!r} contains a control character"
        )
    return value


def _identifier(value: object, field: str, context: str) -> str:
    text = _require_text(value, field, context, maximum=128)
    if not IDENTIFIER_PATTERN.fullmatch(text):
        raise ExtendedCssOracleError(
            f"{context}: field {field!r} must match [a-z0-9._-]+"
        )
    return text


def _validate_json_value(value: object, context: str, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ExtendedCssOracleError(f"{context}: JSON depth exceeds the bound")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -(1 << 63) <= value < (1 << 63):
            raise ExtendedCssOracleError(f"{context}: integer exceeds the bound")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ExtendedCssOracleError(f"{context}: number is not finite")
        return
    if isinstance(value, str):
        _require_text(value, "JSON string", context, allow_empty=True)
        return
    if isinstance(value, list):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise ExtendedCssOracleError(f"{context}: array exceeds the item bound")
        for item in value:
            _validate_json_value(item, context, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise ExtendedCssOracleError(f"{context}: object exceeds the item bound")
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise ExtendedCssOracleError(
                    f"{context}: object keys must be non-empty strings"
                )
            _require_text(key, "object key", context, maximum=128)
            _validate_json_value(item, context, depth + 1)
        return
    raise ExtendedCssOracleError(f"{context}: unsupported JSON value")


def _string_list(value: object, field: str, context: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_COLLECTION_ITEMS:
        raise ExtendedCssOracleError(
            f"{context}: {field} must be a bounded array"
        )
    return [
        _require_text(item, field, context, maximum=1024)
        for item in value
    ]


def validate_observation(value: object, context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not set(value) <= OBSERVATION_FIELDS:
        raise ExtendedCssOracleError(
            f"{context}: observation contains unknown fields"
        )
    if "accepted" not in value or type(value["accepted"]) is not bool:
        raise ExtendedCssOracleError(
            f"{context}: observation requires a Boolean accepted field"
        )
    normalized = dict(value)
    if "reason" in value:
        normalized["reason"] = _require_text(
            value["reason"], "reason", context, maximum=1024
        )
    if "normalized" in value:
        normalized["normalized"] = _require_text(
            value["normalized"], "normalized", context
        )
    for field in ("operators", "actions", "issues"):
        if field in value:
            normalized[field] = _string_list(value[field], field, context)
    if not value["accepted"] and "reason" not in value:
        raise ExtendedCssOracleError(
            f"{context}: rejected observations require a reason"
        )
    return normalized


@dataclass(frozen=True)
class FixtureCase:
    """One validated extended-CSS oracle fixture."""

    id: str
    case: str
    adapter: str
    stage: str
    context: str
    input: str
    options: dict[str, Any]
    expected: dict[str, Any]

    def request(self) -> dict[str, Any]:
        """Build the exact v1 request without expected observations."""

        return {
            "v": PROTOCOL_VERSION,
            "id": self.id,
            "adapter": self.adapter,
            "stage": self.stage,
            "context": self.context,
            "input": self.input,
            "options": self.options,
        }


def parse_fixture(value: object, index: int) -> FixtureCase:
    context = f"fixture {index}"
    if not isinstance(value, dict) or set(value) != FIXTURE_FIELDS:
        raise ExtendedCssOracleError(f"{context}: fixture fields are not exact")
    if type(value["schema"]) is not int or value["schema"] != PROTOCOL_VERSION:
        raise ExtendedCssOracleError(f"{context}: schema must be 1")
    identifier = _identifier(value["id"], "id", context)
    case = _require_text(value["case"], "case", context, maximum=1024)
    adapter = _identifier(value["adapter"], "adapter", context)
    stage = _identifier(value["stage"], "stage", context)
    if stage not in STAGES:
        raise ExtendedCssOracleError(f"{context}: unsupported stage {stage!r}")
    source_context = _identifier(value["context"], "context", context)
    source_input = _require_text(
        value["input"], "input", context, maximum=MAX_LINE_BYTES
    )
    options = value["options"]
    if not isinstance(options, dict) or len(options) > MAX_COLLECTION_ITEMS:
        raise ExtendedCssOracleError(f"{context}: options must be a bounded object")
    _validate_json_value(options, context)
    expected = validate_observation(value["expected"], context)
    return FixtureCase(
        identifier,
        case,
        adapter,
        stage,
        source_context,
        source_input,
        options,
        expected,
    )


def load_fixtures(path: Path) -> list[FixtureCase]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise ExtendedCssOracleError(f"fixture corpus could not be read: {path}") from error
    if len(data) > MAX_FIXTURE_BYTES:
        raise ExtendedCssOracleError("fixture corpus exceeds the byte bound")
    fixtures: list[FixtureCase] = []
    identifiers: set[str] = set()
    for index, raw_line in enumerate(data.splitlines(), start=1):
        if not raw_line:
            raise ExtendedCssOracleError(f"fixture {index}: blank lines are not allowed")
        if len(raw_line) > MAX_LINE_BYTES:
            raise ExtendedCssOracleError(f"fixture {index}: line exceeds the byte bound")
        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ExtendedCssOracleError(f"fixture {index}: line is not UTF-8") from error
        fixture = parse_fixture(_load_json(text, f"fixture {index}"), index)
        if fixture.id in identifiers:
            raise ExtendedCssOracleError(f"fixture {index}: duplicate id {fixture.id!r}")
        identifiers.add(fixture.id)
        fixtures.append(fixture)
        if len(fixtures) > MAX_FIXTURE_CASES:
            raise ExtendedCssOracleError("fixture corpus exceeds the case bound")
    if not fixtures:
        raise ExtendedCssOracleError("fixture corpus is empty")
    return fixtures


@dataclass(frozen=True)
class AdapterExecutable:
    name: str
    command: tuple[str, ...]


def parse_adapter(value: str) -> AdapterExecutable:
    name, separator, raw_path = value.partition("=")
    if not separator or not name or not raw_path:
        raise ExtendedCssOracleError("adapter must use NAME=PATH")
    name = _identifier(name, "adapter name", "adapter")
    path = Path(raw_path)
    if not path.is_file() or path.is_symlink():
        raise ExtendedCssOracleError(f"adapter {name!r} path is not a regular file")
    if path.suffix == ".py":
        command = (sys.executable, os.fspath(path))
    elif path.suffix == ".mjs":
        node = shutil.which("node")
        if not node:
            raise ExtendedCssOracleError("Node.js is unavailable")
        command = (node, os.fspath(path))
    else:
        command = (os.fspath(path),)
    return AdapterExecutable(name, command)


def parse_adapters(values: Sequence[str]) -> dict[str, AdapterExecutable]:
    adapters: dict[str, AdapterExecutable] = {}
    for value in values:
        executable = parse_adapter(value)
        if executable.name in adapters:
            raise ExtendedCssOracleError(
                f"adapter {executable.name!r} is configured more than once"
            )
        adapters[executable.name] = executable
    return adapters


def run_fixtures(
    fixtures: Sequence[FixtureCase],
    adapters: Mapping[str, AdapterExecutable],
    *,
    timeout: float = 30.0,
    environment: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    if not fixtures:
        raise ExtendedCssOracleError("no fixtures were supplied")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ExtendedCssOracleError("timeout must be positive")
    for fixture in fixtures:
        if fixture.adapter not in adapters:
            raise ExtendedCssOracleError(
                f"fixture {fixture.id!r}: adapter {fixture.adapter!r} is unavailable"
            )
    grouped: dict[str, list[tuple[int, FixtureCase]]] = {}
    for index, fixture in enumerate(fixtures):
        grouped.setdefault(fixture.adapter, []).append((index, fixture))
    reports: list[dict[str, Any] | None] = [None] * len(fixtures)
    process_environment = {
        **os.environ,
        **({} if environment is None else dict(environment)),
    }
    for name, entries in grouped.items():
        payload = b"".join(
            (
                json.dumps(
                    fixture.request(),
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                + "\n"
            ).encode("utf-8")
            for _, fixture in entries
        )
        if len(payload) > MAX_FIXTURE_BYTES:
            raise ExtendedCssOracleError(f"adapter {name!r}: request batch exceeds bound")
        try:
            completed = subprocess.run(
                adapters[name].command,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout * len(entries),
                env=process_environment,
                check=False,
            )
        except (OSError, ValueError) as error:
            raise ExtendedCssOracleError(
                f"adapter {name!r} could not be started"
            ) from error
        except subprocess.TimeoutExpired as error:
            raise ExtendedCssOracleError(f"adapter {name!r} timed out") from error
        if completed.returncode != 0:
            raise ExtendedCssOracleError(
                f"adapter {name!r} exited nonzero ({completed.returncode})"
            )
        if len(completed.stderr) > 4096:
            raise ExtendedCssOracleError(
                f"adapter {name!r} stderr exceeds the bound"
            )
        lines = completed.stdout.splitlines()
        if len(lines) != len(entries):
            raise ExtendedCssOracleError(
                f"adapter {name!r} response count does not match requests"
            )
        for raw_line, (index, fixture) in zip(lines, entries, strict=True):
            if len(raw_line) > MAX_LINE_BYTES:
                raise ExtendedCssOracleError(
                    f"adapter {name!r} response exceeds the line bound"
                )
            try:
                response_text = raw_line.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ExtendedCssOracleError(
                    f"adapter {name!r} response is not UTF-8"
                ) from error
            response = _load_json(response_text, f"fixture {fixture.id!r} response")
            if not isinstance(response, dict) or set(response) != RESPONSE_FIELDS:
                raise ExtendedCssOracleError(
                    f"fixture {fixture.id!r}: invalid response envelope"
                )
            if (
                type(response["v"]) is not int
                or response["v"] != PROTOCOL_VERSION
                or response["id"] != fixture.id
            ):
                raise ExtendedCssOracleError(
                    f"fixture {fixture.id!r}: response identity mismatch"
                )
            observation = validate_observation(
                response["observation"], f"fixture {fixture.id!r}"
            )
            status = "matched" if observation == fixture.expected else "mismatch"
            reports[index] = {
                "schema": PROTOCOL_VERSION,
                "id": fixture.id,
                "adapter": fixture.adapter,
                "stage": fixture.stage,
                "expected": fixture.expected,
                "observation": observation,
                "status": status,
            }
            if status == "mismatch":
                raise ExtendedCssOracleError(
                    f"fixture {fixture.id!r}: observation mismatch for {name!r}"
                )
    return [report for report in reports if report is not None]


def write_report(path: Path, reports: Sequence[dict[str, Any]]) -> None:
    encoded = b"".join(
        (
            json.dumps(report, ensure_ascii=False, separators=(",", ":"))
            + "\n"
        ).encode("utf-8")
        for report in reports
    )
    if len(encoded) > MAX_REPORT_BYTES:
        raise ExtendedCssOracleError("observation report exceeds the byte bound")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded)
    except OSError as error:
        raise ExtendedCssOracleError("observation report could not be written") from error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run bounded JSONL fixtures against extended-CSS oracle adapters."
    )
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument(
        "--adapter",
        action="append",
        default=[],
        required=True,
        metavar="NAME=PATH",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--report", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        reports = run_fixtures(
            load_fixtures(arguments.fixtures),
            parse_adapters(arguments.adapter),
            timeout=arguments.timeout,
        )
        if arguments.report is not None:
            write_report(arguments.report, reports)
    except ExtendedCssOracleError as error:
        print(f"extended CSS oracle error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
