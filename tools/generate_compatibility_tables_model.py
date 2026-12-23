"""Compatibility row and schema normalization."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tomllib
from typing import Any

if __package__:
    from .generate_compatibility_tables_common import *
    from .generate_compatibility_tables_source import (
        AuditedYamlParser,
        expected_source_paths,
        git,
        reference_source,
    )
else:
    from generate_compatibility_tables_common import *
    from generate_compatibility_tables_source import (
        AuditedYamlParser,
        expected_source_paths,
        git,
        reference_source,
    )

__all__ = [
    'as_bool',
    'as_string',
    'optional_string',
    'string_list',
    'literal_string_list',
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
    'independent_compatibility',
    'ConsumerModifierSet',
    'ConsumerModifierShape',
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


def literal_string_list(value: Any, context: str) -> list[str]:
    """Validate a list of exact strings, including one empty semantic value."""

    if not isinstance(value, list):
        fail(f"{context}: expected a list")
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or item != item.strip():
            fail(f"{context}[{index}]: expected an exact trimmed string")
        result.append(item)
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


def _independent_source(
    catalog_path: Path, source_key: str, source_path: str, source_manifest: str
) -> tuple[SourceSpec, BlobSpec]:
    """Resolve an independently authored catalog row to admitted evidence."""

    relative_manifest = Path(source_manifest)
    if relative_manifest.is_absolute() or ".." in relative_manifest.parts:
        fail(f"{source_key}: source_manifest must be project-relative")
    reference = reference_source(catalog_path.parent / relative_manifest, source_key)
    blobs = [blob for blob in reference.blobs if blob.path == source_path]
    if len(blobs) != 1:
        fail(f"{source_key}: source path {source_path!r} is not admitted")
    if reference.admitted_use != "behavior-only":
        fail(f"{source_key}: independently authored catalog requires behavior-only admission")
    return reference, blobs[0]


def _independent_parameter(
    value: Any, context: str
) -> dict[str, Any]:
    """Validate one independently authored scriptlet parameter."""

    if not isinstance(value, dict):
        fail(f"{context}: parameter must be a table")
    check_fields(
        value,
        {
            "name",
            "required",
            "description",
            "pattern",
            "default",
            "debug",
            "role",
        },
        context,
    )
    data = dict(value)
    data["name"] = as_string(data.get("name"), f"{context}.name")
    if "required" not in data:
        fail(f"{context}: required field 'required' is missing")
    data["required"] = as_bool(data["required"], f"{context}.required")
    for field in ("description", "pattern", "default"):
        data[field] = optional_string(data.get(field), f"{context}.{field}")
    data["debug"] = as_bool(data.get("debug"), f"{context}.debug", False)
    role = as_string(data.get("role"), f"{context}.role")
    if role not in {
        "Value",
        "JsonPath",
        "JsonPathNeedle",
        "Mode",
        "Selector",
        "Stack",
        "RegularExpression",
    }:
        fail(f"{context}: unknown semantic argument role {role!r}")
    data["role"] = role
    return data


def _independent_scriptlet(
    raw: Any, catalog_path: Path
) -> tuple[Row, ManifestRow]:
    """Normalize one independently authored behavior-derived scriptlet row."""

    if not isinstance(raw, dict):
        fail(f"{catalog_path.name}: scriptlet entries must be tables")
    context = str(raw.get("identity", "scriptlet"))
    check_fields(
        raw,
        {
            "source_key",
            "source_manifest",
            "source_path",
            "identity",
            "platforms",
            "name",
            "aliases",
            "description",
            "parameters_known",
            "parameters_variadic",
            "requires_trust",
            "parameter",
        },
        context,
    )
    source_key = as_string(raw.get("source_key"), f"{context}.source_key")
    source_manifest = as_string(raw.get("source_manifest"), f"{context}.source_manifest")
    source_path = as_string(raw.get("source_path"), f"{context}.source_path")
    source, blob = _independent_source(
        catalog_path, source_key, source_path, source_manifest
    )
    identity = as_string(raw.get("identity"), f"{context}.identity")
    if not identity.startswith("scriptlets/") or identity == "scriptlets/":
        fail(f"{context}: scriptlet identity must begin with scriptlets/")
    platforms = parse_platforms(as_string(raw.get("platforms"), f"{context}.platforms"), context)
    if platforms & ~GENERIC_PLATFORMS["ubo_any"]:
        fail(f"{context}: independent uBO rows must select only uBO platforms")
    name = as_string(raw.get("name"), f"{context}.name")
    aliases = string_list(raw.get("aliases"), f"{context}.aliases")
    raw_parameters = raw.get("parameter", [])
    if not isinstance(raw_parameters, list):
        fail(f"{context}.parameter: expected a list")
    parameters = [
        _independent_parameter(value, f"{context}.parameter[{index}]")
        for index, value in enumerate(raw_parameters)
    ]
    optional_found = False
    for parameter in parameters:
        if optional_found and parameter["required"]:
            fail(f"{context}: required parameters must precede optional parameters")
        optional_found |= not parameter["required"]
    parameters_known = as_bool(
        raw.get("parameters_known"), f"{context}.parameters_known"
    )
    parameters_variadic = as_bool(
        raw.get("parameters_variadic"), f"{context}.parameters_variadic"
    )
    if parameters_variadic and not parameters_known:
        fail(f"{context}: variadic parameters require a known argument contract")
    requires_trust = as_bool(
        raw.get("requires_trust"), f"{context}.requires_trust"
    )
    if name.startswith("trusted-") != requires_trust:
        fail(
            f"{context}: requires_trust must match the canonical trusted- name"
        )
    data = {
        "name": name,
        "aliases": aliases,
        "description": optional_string(raw.get("description"), f"{context}.description"),
        "docs": None,
        "version_added": None,
        "version_removed": None,
        "deprecated": False,
        "deprecation_message": None,
        "removed": False,
        "removal_message": None,
        "parameters": parameters,
        "parameters_known": parameters_known,
        "parameters_variadic": parameters_variadic,
        "requires_trust": requires_trust,
    }
    names = tuple(sorted({name, *aliases}))
    provenance = (
        source.repository,
        source.commit,
        source.license,
        "IndependentlyAuthoredFactualMetadata",
    )
    row = Row(
        "scriptlets",
        identity,
        source_path,
        blob.sha,
        names,
        (Entry(platforms, data),),
        *provenance,
    )
    manifest = ManifestRow(
        identity,
        source_path,
        blob.sha,
        "Scriptlet",
        1,
        *provenance,
    )
    return row, manifest


def _resource_catalog(
    raw: Any, catalog_path: Path
) -> tuple[ResourceCatalog, ManifestRow]:
    """Normalize one independently authored consumer resource-name catalog."""

    if not isinstance(raw, dict):
        fail(f"{catalog_path.name}: resource catalog entries must be tables")
    context = str(raw.get("identity", "resource_catalog"))
    check_fields(
        raw,
        {
            "source_key",
            "source_manifest",
            "source_path",
            "identity",
            "category",
            "names",
            "resource_types",
        },
        context,
    )
    source_key = as_string(raw.get("source_key"), f"{context}.source_key")
    source_manifest = as_string(raw.get("source_manifest"), f"{context}.source_manifest")
    source_path = as_string(raw.get("source_path"), f"{context}.source_path")
    source, blob = _independent_source(
        catalog_path, source_key, source_path, source_manifest
    )
    identity = as_string(raw.get("identity"), f"{context}.identity")
    category = as_string(raw.get("category"), f"{context}.category").title()
    if category not in {"Redirect", "Scriptlet"}:
        fail(f"{context}: resource category must be redirect or scriptlet")
    names = tuple(string_list(raw.get("names"), f"{context}.names"))
    if not names or tuple(sorted(set(names))) != tuple(sorted(names)):
        fail(f"{context}: resource names must be nonempty and unique")
    resource_types = tuple(
        string_list(raw.get("resource_types"), f"{context}.resource_types")
    )
    if resource_types and category != "Redirect":
        fail(f"{context}: only redirect catalogs may declare resource types")
    unknown = sorted(set(resource_types) - RESOURCE_TYPES.keys())
    if unknown:
        fail(f"{context}: unknown resource types: {', '.join(unknown)}")
    catalog = ResourceCatalog(
        identity,
        category,
        names,
        source.repository,
        source.commit,
        source_path,
        blob.sha,
        source.license,
        resource_types,
    )
    manifest = ManifestRow(
        identity,
        source_path,
        blob.sha,
        category,
        len(names),
        source.repository,
        source.commit,
        source.license,
        "IndependentlyAuthoredFactualMetadata",
    )
    return catalog, manifest


def _scriptlet_value_contract(
    raw: Any, catalog_path: Path
) -> tuple[ScriptletValueContract, ManifestRow]:
    """Normalize one independently authored limited-value contract."""

    if not isinstance(raw, dict):
        fail(f"{catalog_path.name}: scriptlet value entries must be tables")
    context = str(raw.get("identity", "scriptlet_value_contract"))
    check_fields(
        raw,
        {
            "source_key",
            "source_manifest",
            "source_path",
            "identity",
            "syntax",
            "parameter",
            "cookie_scriptlets",
            "storage_scriptlets",
            "shared_keywords",
            "storage_keywords",
            "empty_array_keyword",
            "empty_object_keyword",
            "remove_keyword",
            "minimum_integer",
            "maximum_integer",
            "double_quoted_values",
            "ascii_case_folding",
        },
        context,
    )
    source_key = as_string(raw.get("source_key"), f"{context}.source_key")
    source_manifest = as_string(raw.get("source_manifest"), f"{context}.source_manifest")
    source_path = as_string(raw.get("source_path"), f"{context}.source_path")
    source, blob = _independent_source(
        catalog_path, source_key, source_path, source_manifest
    )
    syntax = as_string(raw.get("syntax"), f"{context}.syntax")
    if syntax not in {"AdGuard", "UBlockOrigin"}:
        fail(f"{context}: limited-value syntax must be explicitly product-scoped")
    parameter = as_string(raw.get("parameter"), f"{context}.parameter")
    cookie_scriptlets = tuple(
        string_list(raw.get("cookie_scriptlets"), f"{context}.cookie_scriptlets")
    )
    storage_scriptlets = tuple(
        string_list(raw.get("storage_scriptlets"), f"{context}.storage_scriptlets")
    )
    if not cookie_scriptlets or not storage_scriptlets:
        fail(f"{context}: cookie and storage scriptlet sets must be nonempty")
    if set(cookie_scriptlets) & set(storage_scriptlets):
        fail(f"{context}: cookie and storage scriptlet sets must be disjoint")
    shared_keywords = tuple(
        string_list(raw.get("shared_keywords"), f"{context}.shared_keywords")
    )
    storage_keywords = tuple(
        literal_string_list(
            raw.get("storage_keywords"), f"{context}.storage_keywords"
        )
    )
    if shared_keywords != tuple(sorted(shared_keywords)):
        fail(f"{context}: shared_keywords must be sorted")
    if storage_keywords != tuple(sorted(storage_keywords)):
        fail(f"{context}: storage_keywords must be sorted")
    minimum_integer = raw.get("minimum_integer")
    maximum_integer = raw.get("maximum_integer")
    if (
        isinstance(minimum_integer, bool)
        or not isinstance(minimum_integer, int)
        or isinstance(maximum_integer, bool)
        or not isinstance(maximum_integer, int)
        or minimum_integer > maximum_integer
    ):
        fail(f"{context}: integer bounds must be ordered integers")
    identity = as_string(raw.get("identity"), f"{context}.identity")
    if not identity.startswith("scriptlet-values/"):
        fail(f"{context}: identity must begin with scriptlet-values/")
    contract = ScriptletValueContract(
        identity,
        syntax,
        parameter,
        cookie_scriptlets,
        storage_scriptlets,
        shared_keywords,
        storage_keywords,
        as_string(
            raw.get("empty_array_keyword"), f"{context}.empty_array_keyword"
        ),
        as_string(
            raw.get("empty_object_keyword"), f"{context}.empty_object_keyword"
        ),
        as_string(raw.get("remove_keyword"), f"{context}.remove_keyword"),
        minimum_integer,
        maximum_integer,
        as_bool(
            raw.get("double_quoted_values"),
            f"{context}.double_quoted_values",
        ),
        as_bool(
            raw.get("ascii_case_folding"),
            f"{context}.ascii_case_folding",
        ),
        source.repository,
        source.commit,
        source_path,
        blob.sha,
        source.license,
    )
    manifest = ManifestRow(
        identity,
        source_path,
        blob.sha,
        "Scriptlet",
        1,
        source.repository,
        source.commit,
        source.license,
        "IndependentlyAuthoredFactualMetadata",
    )
    return contract, manifest


def _consumer_modifier_set(
    raw: Any, catalog_path: Path
) -> tuple[ConsumerModifierSet, ManifestRow]:
    """Normalize one exact consumer-stage modifier spelling set."""

    if not isinstance(raw, dict):
        fail(f"{catalog_path.name}: consumer modifier set entries must be tables")
    context = str(raw.get("identity", "consumer_modifier_set"))
    check_fields(
        raw,
        {
            "source_key",
            "source_manifest",
            "source_path",
            "identity",
            "consumer",
            "stage",
            "names",
        },
        context,
    )
    source, blob = _independent_source(
        catalog_path,
        as_string(raw.get("source_key"), f"{context}.source_key"),
        as_string(raw.get("source_path"), f"{context}.source_path"),
        as_string(raw.get("source_manifest"), f"{context}.source_manifest"),
    )
    identity = as_string(raw.get("identity"), f"{context}.identity")
    if not identity.startswith("consumer-modifiers/"):
        fail(f"{context}: identity must begin with consumer-modifiers/")
    consumer = as_string(raw.get("consumer"), f"{context}.consumer")
    if consumer not in {
        "UBlockOrigin",
        "UBlockOriginLite",
        "Brave",
        "Firefox",
        "WBlock",
        "WBlockSafariDnr",
    }:
        fail(f"{context}: unknown consumer {consumer!r}")
    stage = as_string(raw.get("stage"), f"{context}.stage")
    if stage not in {"Source", "Mv2", "Dnr", "WebKit", "SafariDnr"}:
        fail(f"{context}: unknown consumer modifier stage {stage!r}")
    names = tuple(string_list(raw.get("names"), f"{context}.names"))
    if not names or tuple(sorted(set(names))) != tuple(sorted(names)):
        fail(f"{context}: names must be nonempty and unique")
    modifier_set = ConsumerModifierSet(
        identity,
        consumer,
        stage,
        names,
        source.repository,
        source.commit,
        blob.path,
        blob.sha,
        source.license,
    )
    manifest = ManifestRow(
        identity,
        blob.path,
        blob.sha,
        "Modifier",
        len(names),
        source.repository,
        source.commit,
        source.license,
        "IndependentlyAuthoredFactualMetadata",
    )
    return modifier_set, manifest


def _consumer_modifier_shape(
    raw: Any, catalog_path: Path
) -> tuple[ConsumerModifierShape, ManifestRow]:
    """Normalize an independently authored current-consumer modifier shape."""

    if not isinstance(raw, dict):
        fail(f"{catalog_path.name}: consumer modifier shape entries must be tables")
    context = str(raw.get("identity", "consumer_modifier_shape"))
    check_fields(
        raw,
        {
            "source_key",
            "source_manifest",
            "source_path",
            "identity",
            "consumer",
            "name",
            "aliases",
            "assignable",
            "negatable",
            "block_only",
            "exception_only",
            "value_optional",
            "value_optional_exception_only",
        },
        context,
    )
    source, blob = _independent_source(
        catalog_path,
        as_string(raw.get("source_key"), f"{context}.source_key"),
        as_string(raw.get("source_path"), f"{context}.source_path"),
        as_string(raw.get("source_manifest"), f"{context}.source_manifest"),
    )
    identity = as_string(raw.get("identity"), f"{context}.identity")
    if not identity.startswith("consumer-modifier/"):
        fail(f"{context}: identity must begin with consumer-modifier/")
    name = as_string(raw.get("name"), f"{context}.name")
    consumer = as_string(raw.get("consumer"), f"{context}.consumer")
    if consumer not in {"UBlockOrigin", "Brave", "Firefox", "WBlock"}:
        fail(f"{context}: unknown modifier shape consumer {consumer!r}")
    aliases = string_list(raw.get("aliases"), f"{context}.aliases")
    names = tuple(sorted({name, *aliases}))
    data = {
        "name": name,
        "aliases": aliases,
        "description": None,
        "docs": None,
        "version_added": None,
        "version_removed": None,
        "deprecated": False,
        "deprecation_message": None,
        "removed": False,
        "removal_message": None,
        "conflicts": [],
        "inverse_conflicts": False,
        "assignable": as_bool(raw.get("assignable"), f"{context}.assignable"),
        "negatable": as_bool(raw.get("negatable"), f"{context}.negatable"),
        "block_only": as_bool(
            raw.get("block_only"), f"{context}.block_only", False
        ),
        "exception_only": as_bool(
            raw.get("exception_only"), f"{context}.exception_only", False
        ),
        "value_optional": as_bool(
            raw.get("value_optional"), f"{context}.value_optional", False
        ),
        "value_optional_exception_only": as_bool(
            raw.get("value_optional_exception_only"),
            f"{context}.value_optional_exception_only",
            False,
        ),
        "value_format": None,
        "value_format_flags": None,
    }
    if (
        data["value_optional_exception_only"]
        and not data["value_optional"]
    ):
        fail(f"{context}: value_optional_exception_only requires value_optional")
    shape = ConsumerModifierShape(
        identity,
        consumer,
        names,
        data,
        source.repository,
        source.commit,
        blob.path,
        blob.sha,
        source.license,
    )
    manifest = ManifestRow(
        identity,
        blob.path,
        blob.sha,
        "Modifier",
        1,
        source.repository,
        source.commit,
        source.license,
        "IndependentlyAuthoredFactualMetadata",
    )
    return shape, manifest


def independent_compatibility(
    catalog_path: Path,
) -> tuple[
    list[Row],
    list[ManifestRow],
    list[ResourceCatalog],
    list[ScriptletValueContract],
    list[ConsumerModifierSet],
    list[ConsumerModifierShape],
]:
    """Load independent metadata derived from current admitted behavior sources."""

    try:
        with catalog_path.open("rb") as catalog_file:
            catalog = tomllib.load(catalog_file)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GenerationError(
            f"could not read independent compatibility catalog: {catalog_path}"
        ) from error
    if catalog.get("schema_version") != 3:
        fail("independent compatibility catalog schema is unsupported")
    check_fields(
        catalog,
        {
            "schema_version",
            "scriptlet",
            "resource_catalog",
            "scriptlet_value_contract",
            "consumer_modifier_set",
            "consumer_modifier_shape",
        },
        "catalog",
    )
    rows: list[Row] = []
    manifests: list[ManifestRow] = []
    for raw in catalog.get("scriptlet", []):
        row, manifest = _independent_scriptlet(raw, catalog_path)
        rows.append(row)
        manifests.append(manifest)
    resources: list[ResourceCatalog] = []
    for raw in catalog.get("resource_catalog", []):
        resource, manifest = _resource_catalog(raw, catalog_path)
        resources.append(resource)
        manifests.append(manifest)
    contracts: list[ScriptletValueContract] = []
    for raw in catalog.get("scriptlet_value_contract", []):
        contract, manifest = _scriptlet_value_contract(raw, catalog_path)
        contracts.append(contract)
        manifests.append(manifest)
    modifier_sets: list[ConsumerModifierSet] = []
    for raw in catalog.get("consumer_modifier_set", []):
        modifier_set, manifest = _consumer_modifier_set(raw, catalog_path)
        modifier_sets.append(modifier_set)
        manifests.append(manifest)
    modifier_shapes: list[ConsumerModifierShape] = []
    for raw in catalog.get("consumer_modifier_shape", []):
        modifier_shape, manifest = _consumer_modifier_shape(raw, catalog_path)
        modifier_shapes.append(modifier_shape)
        manifests.append(manifest)
    for field, values in (
        ("consumer modifier set", modifier_sets),
        ("consumer modifier shape", modifier_shapes),
    ):
        names = [value.identity for value in values]
        if len(names) != len(set(names)):
            fail(f"{field} identities must be unique")
    identities = (
        [row.identity for row in rows]
        + [resource.identity for resource in resources]
        + [contract.identity for contract in contracts]
        + [modifier_set.identity for modifier_set in modifier_sets]
        + [modifier_shape.identity for modifier_shape in modifier_shapes]
    )
    if len(identities) != len(set(identities)):
        fail("independent compatibility identities must be unique")
    return rows, manifests, resources, contracts, modifier_sets, modifier_shapes
