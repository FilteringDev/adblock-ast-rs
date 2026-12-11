"""Compatibility row and schema normalization."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

if __package__:
    from .generate_compatibility_tables_common import *
    from .generate_compatibility_tables_source import (
        AuditedYamlParser,
        expected_source_paths,
        git,
    )
else:
    from generate_compatibility_tables_common import *
    from generate_compatibility_tables_source import (
        AuditedYamlParser,
        expected_source_paths,
        git,
    )

__all__ = [
    'as_bool',
    'as_string',
    'optional_string',
    'string_list',
    'parse_platforms',
    'check_fields',
    'normalize_base',
    'normalize_modifier',
    'normalize_redirect',
    'normalize_parameter',
    'normalize_scriptlet',
    'parse_row',
    'validate_aliases',
    'compatibility_rows',
]

def as_bool(value: Any, context: str, default: bool | None = None) -> bool:
    """Validate a schema boolean."""

    if value is None and default is not None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    fail(f"{context}: expected a boolean")


def as_string(value: Any, context: str) -> str:
    """Validate and trim a non-empty schema string."""

    if not isinstance(value, str) or not value.strip():
        fail(f"{context}: expected a non-empty string")
    return value.strip()


def optional_string(value: Any, context: str) -> str | None:
    """Validate an optional non-empty schema string."""

    return None if value is None else as_string(value, context)


def string_list(value: Any, context: str) -> list[str]:
    """Validate an optional list of non-empty strings."""

    if value is None:
        return []
    if not isinstance(value, list):
        fail(f"{context}: expected a list")
    result = [as_string(item, f"{context}[{index}]") for index, item in enumerate(value)]
    if len(result) != len(set(result)):
        fail(f"{context}: duplicate values in one list are not allowed")
    return result


def parse_platforms(raw: str, context: str) -> int:
    """Parse AGTree's platform union/subtraction syntax."""

    result = 0
    for raw_part in raw.split("|"):
        part = raw_part.strip()
        negated = part.startswith("~")
        name = part[1:].strip() if negated else part
        value = SPECIFIC_PLATFORMS.get(name, GENERIC_PLATFORMS.get(name))
        if value is None:
            fail(f"{context}: unknown platform {name!r}")
        result = result & ~value if negated else result | value
    if result == 0:
        fail(f"{context}: platform expression selects no platform")
    return result & ALL_PLATFORM_BITS


def check_fields(value: dict[str, Any], allowed: set[str], context: str) -> None:
    """Reject unsupported schema fields."""

    unknown = sorted(set(value) - allowed)
    if unknown:
        fail(f"{context}: unsupported fields: {', '.join(unknown)}")


def normalize_base(data: dict[str, Any], context: str) -> None:
    """Normalize and validate base compatibility fields in place."""

    data["name"] = as_string(data.get("name"), f"{context}.name")
    data["aliases"] = string_list(data.get("aliases"), f"{context}.aliases")
    for field in ("description", "docs", "version_added", "version_removed", "deprecation_message", "removal_message"):
        data[field] = optional_string(data.get(field), f"{context}.{field}")
    data["deprecated"] = as_bool(data.get("deprecated"), f"{context}.deprecated", False)
    data["removed"] = as_bool(data.get("removed"), f"{context}.removed", False)
    if data["deprecated"] != (data["deprecation_message"] is not None):
        fail(f"{context}: deprecation_message must be present exactly when deprecated")
    if not data["removed"] and data["removal_message"] is not None:
        fail(f"{context}: removal_message requires removed")


def normalize_modifier(data: dict[str, Any], context: str) -> dict[str, Any]:
    """Validate one modifier schema record."""

    check_fields(data, MODIFIER_FIELDS, context)
    normalize_base(data, context)
    defaults = {
        "conflicts": [],
        "inverse_conflicts": False,
        "assignable": False,
        "negatable": True,
        "block_only": False,
        "exception_only": False,
        "value_optional": False,
        "value_optional_exception_only": False,
        "value_format": None,
        "value_format_flags": None,
    }
    for field, default in defaults.items():
        data.setdefault(field, default)
    data["conflicts"] = string_list(data["conflicts"], f"{context}.conflicts")
    for field in (
        "inverse_conflicts",
        "assignable",
        "negatable",
        "block_only",
        "exception_only",
        "value_optional",
        "value_optional_exception_only",
    ):
        data[field] = as_bool(data[field], f"{context}.{field}")
    data["value_format"] = optional_string(data["value_format"], f"{context}.value_format")
    data["value_format_flags"] = optional_string(
        data["value_format_flags"], f"{context}.value_format_flags"
    )
    if data["block_only"] and data["exception_only"]:
        fail(f"{context}: block_only and exception_only are mutually exclusive")
    if data["value_optional_exception_only"] and not data["value_optional"]:
        fail(f"{context}: value_optional_exception_only requires value_optional")
    if data["assignable"] and data["value_format"] is None:
        fail(f"{context}: assignable modifier requires value_format")
    if data["value_format"] is None and data["value_format_flags"] is not None:
        fail(f"{context}: value_format_flags requires value_format")
    if data["value_format"] in KNOWN_VALIDATORS and data["value_format_flags"] is not None:
        fail(f"{context}: known validators cannot have regex flags")
    return data


def normalize_redirect(data: dict[str, Any], context: str) -> dict[str, Any]:
    """Validate one redirect schema record."""

    check_fields(data, REDIRECT_FIELDS, context)
    normalize_base(data, context)
    data["is_blocking"] = as_bool(data.get("is_blocking"), f"{context}.is_blocking", False)
    data["resource_types"] = string_list(
        data.get("resource_types"), f"{context}.resource_types"
    )
    unknown = sorted(set(data["resource_types"]) - RESOURCE_TYPES.keys())
    if unknown:
        fail(f"{context}: unknown resource types: {', '.join(unknown)}")
    return data


def normalize_parameter(value: Any, context: str) -> dict[str, Any]:
    """Validate and normalize one scriptlet parameter."""

    if not isinstance(value, dict):
        fail(f"{context}: parameter must be a mapping")
    check_fields(value, PARAMETER_FIELDS, context)
    data = dict(value)
    data["name"] = as_string(data.get("name"), f"{context}.name")
    if "required" not in data:
        fail(f"{context}: required field 'required' is missing")
    data["required"] = as_bool(data["required"], f"{context}.required")
    for field in ("description", "pattern", "default"):
        data[field] = optional_string(data.get(field), f"{context}.{field}")
    data["debug"] = as_bool(data.get("debug"), f"{context}.debug", False)
    return data


def normalize_scriptlet(data: dict[str, Any], context: str) -> dict[str, Any]:
    """Validate one scriptlet schema record."""

    check_fields(data, SCRIPTLET_FIELDS, context)
    normalize_base(data, context)
    parameters_known = "parameters" in data
    raw_parameters = data.get("parameters", [])
    if not isinstance(raw_parameters, list):
        fail(f"{context}.parameters: expected a list")
    parameters = [
        normalize_parameter(value, f"{context}.parameters[{index}]")
        for index, value in enumerate(raw_parameters)
    ]
    optional_found = False
    for parameter in parameters:
        if optional_found and parameter["required"]:
            fail(f"{context}: required parameters must precede optional parameters")
        if not parameter["required"]:
            optional_found = True
    data["parameters"] = parameters
    data["parameters_known"] = parameters_known
    return data


def parse_row(path: Path, relative: str, blob_sha: str, group: str) -> Row:
    """Parse and strictly validate one admitted YAML row."""

    document = AuditedYamlParser(path.read_text(encoding="utf-8"), relative).parse()
    document.pop("define", None)
    if not document:
        fail(f"{relative}: row has no platform records")
    entries: list[Entry] = []
    assigned_platforms = 0
    for raw_platforms, raw_data in document.items():
        context = f"{relative}:{raw_platforms}"
        if not isinstance(raw_data, dict):
            fail(f"{context}: platform data must be a mapping")
        platforms = parse_platforms(raw_platforms, context)
        if assigned_platforms & platforms:
            fail(f"{context}: platform expressions overlap within one row")
        assigned_platforms |= platforms
        data = dict(raw_data)
        if group == "modifiers":
            data = normalize_modifier(data, context)
        elif group == "redirects":
            data = normalize_redirect(data, context)
        else:
            data = normalize_scriptlet(data, context)
        entries.append(Entry(platforms, data))
    entries.sort(key=lambda entry: entry.platforms)
    names = sorted(
        {name for entry in entries for name in [entry.data["name"], *entry.data["aliases"]]}
    )
    identity = f"{group}/{path.stem}"
    return Row(group, identity, relative, blob_sha, tuple(names), tuple(entries))


def validate_aliases(rows: dict[str, list[Row]]) -> None:
    """Reject aliases shared by distinct logical rows in the same table."""

    owners: dict[tuple[str, str], str] = {}
    for group, group_rows in rows.items():
        for row in group_rows:
            for name in row.names:
                owner_key = (group, name)
                existing = owners.get(owner_key)
                if existing is not None and existing != row.identity:
                    fail(
                        f"ambiguous normalized alias {name!r}: "
                        f"{existing} and {row.identity}"
                    )
                owners[owner_key] = row.identity


def compatibility_rows(
    root: Path, selected: dict[str, BlobSpec]
) -> tuple[dict[str, list[Row]], list[ManifestRow], str]:
    """Load all YAML rows and produce complete source-set metadata."""

    expected = expected_source_paths(root)
    if expected != set(selected):
        missing = sorted(expected - selected.keys())
        extra = sorted(selected.keys() - expected)
        fail(f"compatibility admission mismatch; missing={missing}, extra={extra}")

    aggregate = hashlib.sha256()
    rows: dict[str, list[Row]] = {"modifiers": [], "redirects": [], "scriptlets": []}
    manifest_rows: list[ManifestRow] = []
    for path in sorted(expected):
        blob = selected[path]
        relative_file = root / path
        contents = relative_file.read_bytes()
        commit_sha = git(root, "hash-object", str(relative_file))
        if commit_sha != blob.sha:
            fail(f"{path}: working-tree content does not match the pinned blob")
        aggregate.update(path.encode())
        aggregate.update(b"\0")
        aggregate.update(blob.sha.encode())
        aggregate.update(b"\0")
        aggregate.update(contents)
        aggregate.update(b"\n")

        if path.endswith(".yml"):
            group = Path(path).parent.name
            row = parse_row(relative_file, path, blob.sha, group)
            rows[group].append(row)
            manifest_rows.append(
                ManifestRow(
                    row.identity,
                    path,
                    blob.sha,
                    group[:-1].title(),
                    len(row.entries),
                )
            )
        else:
            identity = f"schema/{Path(path).stem}"
            manifest_rows.append(ManifestRow(identity, path, blob.sha, "Schema", 0))

    for group_rows in rows.values():
        group_rows.sort(key=lambda row: row.identity)
    validate_aliases(rows)
    manifest_rows.sort(key=lambda row: row.path)
    return rows, manifest_rows, aggregate.hexdigest()
