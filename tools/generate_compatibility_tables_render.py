"""Deterministic Rust rendering for compatibility data."""

from __future__ import annotations

from typing import Any, Sequence

if __package__:
    from .generate_compatibility_tables_common import *
else:
    from generate_compatibility_tables_common import *

__all__ = [
    'rust_string',
    'rust_option_string',
    'rust_string_slice',
    'render_metadata',
    'indent',
    'render_modifier',
    'render_redirect',
    'dialect_for_platforms',
    'argument_role',
    'render_parameter',
    'render_scriptlet',
    'render_row',
    'render_source_manifest',
    'render_brave_redirect',
    'render_consumer_redirect',
    'render_brave_scriptlet',
    'render_consumer_scriptlet',
    'consumer_source_data',
    'render_consumer_modifier_set',
    'render_consumer_modifier_shape',
    'render_scriptlet_value_contract',
    'generate_source',
]

def rust_string(value: str) -> str:
    """Quote one value as a deterministic Rust string literal."""

    escaped = []
    for char in value:
        if char == "\\":
            escaped.append("\\\\")
        elif char == '"':
            escaped.append('\\"')
        elif char == "\n":
            escaped.append("\\n")
        elif char == "\r":
            escaped.append("\\r")
        elif char == "\t":
            escaped.append("\\t")
        elif ord(char) < 32 or char == "\x7f":
            escaped.append(f"\\u{{{ord(char):x}}}")
        else:
            escaped.append(char)
    return '"' + "".join(escaped) + '"'


def rust_option_string(value: str | None) -> str:
    """Render an optional Rust static string."""

    return "None" if value is None else f"Some({rust_string(value)})"


def rust_string_slice(values: Sequence[str]) -> str:
    """Render a static slice of copied strings."""

    return "&[" + ", ".join(rust_string(value) for value in values) + "]"


def render_metadata(data: dict[str, Any]) -> str:
    """Render common compatibility metadata."""

    return "\n".join(
        [
            "CompatibilityMetadata {",
            f'    name: {rust_string(data["name"])},',
            f'    aliases: {rust_string_slice(data["aliases"])},',
            f'    description: {rust_option_string(data["description"])},',
            f'    docs: {rust_option_string(data["docs"])},',
            f'    version_added: {rust_option_string(data["version_added"])},',
            f'    version_removed: {rust_option_string(data["version_removed"])},',
            f'    deprecated: {str(data["deprecated"]).lower()},',
            f'    deprecation_message: {rust_option_string(data["deprecation_message"])},',
            f'    removed: {str(data["removed"]).lower()},',
            f'    removal_message: {rust_option_string(data["removal_message"])},',
            "}",
        ]
    )


def indent(value: str, spaces: int = 4) -> str:
    """Indent each line of generated Rust."""

    prefix = " " * spaces
    return "\n".join(prefix + line for line in value.splitlines())


def render_modifier(data: dict[str, Any]) -> str:
    """Render a modifier variant."""

    validator = KNOWN_VALIDATORS.get(data["value_format"])
    validator_value = "None" if validator is None else f"Some(ModifierValueValidator::{validator})"
    return "\n".join(
        [
            "ModifierData {",
            indent("metadata: " + render_metadata(data) + ","),
            f'    conflicts: {rust_string_slice(data["conflicts"])},',
            f'    inverse_conflicts: {str(data["inverse_conflicts"]).lower()},',
            f'    assignable: {str(data["assignable"]).lower()},',
            f'    negatable: {str(data["negatable"]).lower()},',
            f'    block_only: {str(data["block_only"]).lower()},',
            f'    exception_only: {str(data["exception_only"]).lower()},',
            f'    value_optional: {str(data["value_optional"]).lower()},',
            f'    value_optional_exception_only: {str(data["value_optional_exception_only"]).lower()},',
            f'    value_format: {rust_option_string(data["value_format"])},',
            f"    value_validator: {validator_value},",
            f'    value_format_flags: {rust_option_string(data["value_format_flags"])},',
            "}",
        ]
    )


def render_redirect(data: dict[str, Any]) -> str:
    """Render a redirect variant."""

    resources = ", ".join(f"ResourceType::{RESOURCE_TYPES[name]}" for name in data["resource_types"])
    return "\n".join(
        [
            "RedirectData {",
            indent("metadata: " + render_metadata(data) + ","),
            f'    is_blocking: {str(data["is_blocking"]).lower()},',
            f"    resource_types: &[{resources}],",
            f'    requires_trust: {str(data.get("requires_trust", False)).lower()},',
            "    trust_provenance: "
            "ProvenanceKind::IndependentlyAuthoredFactualMetadata,",
            "}",
        ]
    )


def dialect_for_platforms(platforms: int) -> str:
    """Select the only source product represented by a scriptlet entry."""

    if platforms & GENERIC_PLATFORMS["adg_any"]:
        if platforms & ~GENERIC_PLATFORMS["adg_any"]:
            fail("one scriptlet variant spans multiple products")
        return "AdGuard"
    if platforms & GENERIC_PLATFORMS["ubo_any"]:
        return "UBlockOrigin"
    if platforms & GENERIC_PLATFORMS["abp_any"]:
        return "AdblockPlus"
    fail("scriptlet platform mask selects no supported product")


def argument_role(scriptlet: str, name: str) -> tuple[str, bool]:
    """Classify audited scriptlet parameters without parsing their values."""

    base_name = scriptlet[:-3] if scriptlet.endswith(".js") else scriptlet
    base_name = SCRIPTLET_NAME_ALIASES.get(base_name, base_name)
    path_role = PATH_PARAMETER_ROLES.get(base_name, {}).get(name)
    if path_role is not None:
        return path_role, True
    if name in REGEX_PARAMETERS.get(base_name, set()):
        return "RegularExpression", False
    if name == "stack":
        return "Stack", False
    if name in MODE_PARAMETERS.get(base_name, set()):
        return "Mode", False
    if name in SELECTOR_PARAMETERS.get(base_name, set()):
        return "Selector", False
    return "Value", False


def render_parameter(
    scriptlet: str, parameter: dict[str, Any], dialect: str
) -> str:
    """Render scriptlet parameter and audited semantic role metadata."""

    explicit_role = parameter.get("role")
    if explicit_role is None:
        role, json_path = argument_role(scriptlet, parameter["name"])
    else:
        role = explicit_role
        json_path = role in {"JsonPath", "JsonPathNeedle"}
    dialect_value = (
        f"Some(JsonPathDialect::{dialect})" if json_path else "None"
    )
    return "\n".join(
        [
            "ScriptletParameter {",
            f'    name: {rust_string(parameter["name"])},',
            f'    required: {str(parameter["required"]).lower()},',
            f'    description: {rust_option_string(parameter["description"])},',
            f'    pattern: {rust_option_string(parameter["pattern"])},',
            f'    default: {rust_option_string(parameter["default"])},',
            f'    debug: {str(parameter["debug"]).lower()},',
            f"    role: ArgumentRole::{role},",
            f"    json_path_dialect: {dialect_value},",
            "    role_provenance: "
            "ProvenanceKind::IndependentlyAuthoredFactualMetadata,",
            "}",
        ]
    )


def render_scriptlet(data: dict[str, Any], platforms: int) -> str:
    """Render a scriptlet variant."""

    dialect = dialect_for_platforms(platforms)
    parameters = ",\n".join(
        indent(render_parameter(data["name"], parameter, dialect), 4)
        for parameter in data["parameters"]
    )
    if parameters:
        parameter_slice = "&[\n" + parameters + "\n]"
    else:
        parameter_slice = "&[]"
    return "\n".join(
        [
            "ScriptletData {",
            indent("metadata: " + render_metadata(data) + ","),
            f"    parameters: {parameter_slice},",
            f'    parameters_known: {str(data["parameters_known"]).lower()},',
            f'    parameters_variadic: {str(data.get("parameters_variadic", False)).lower()},',
            f'    requires_trust: {str(data.get("requires_trust", data["name"].lower().startswith("trusted-"))).lower()},',
            "    trust_provenance: "
            "ProvenanceKind::IndependentlyAuthoredFactualMetadata,",
            "}",
        ]
    )


def render_row(row: Row) -> str:
    """Render one generated logical compatibility row."""

    kind = {
        "modifiers": "Modifier",
        "redirects": "Redirect",
        "scriptlets": "Scriptlet",
    }[row.group]
    renderers = {
        "modifiers": lambda entry: render_modifier(entry.data),
        "redirects": lambda entry: render_redirect(entry.data),
        "scriptlets": lambda entry: render_scriptlet(entry.data, entry.platforms),
    }
    entries = []
    for entry in row.entries:
        entries.append(
            "PlatformData {\n"
            f'    platforms: PlatformMask::new(0x{entry.platforms:05x}).expect("generated platform mask"),\n'
            f"    data: {indent(renderers[row.group](entry), 4).lstrip()},\n"
            "}"
        )
    names = rust_string_slice(tuple(row.names))
    return "\n".join(
        [
            "CompatibilityRow {",
            f"    identity: {rust_string(row.identity)},",
            "    provenance: Provenance {",
            f'        repository: {rust_string(row.repository)},',
            f'        commit: {rust_string(row.commit)},',
            f'        path: {rust_string(row.path)},',
            f'        blob_sha: {rust_string(row.blob_sha)},',
            f'        license: {rust_string(row.license)},',
            f"        kind: ProvenanceKind::{row.provenance_kind},",
            f"        category: CompatibilityCategory::{kind},",
            "    },",
            f"    names: {names},",
            "    entries: &[\n"
            + ",\n".join(indent(entry, 8) for entry in entries)
            + "\n    ],",
            "}",
        ]
    )


def render_source_manifest(rows: Sequence[ManifestRow]) -> str:
    """Render the exact complete approved-source manifest."""

    rendered = []
    for row in rows:
        rendered.append(
            "\n".join(
                [
                    "SourceRowManifest {",
                    f"    identity: {rust_string(row.identity)},",
                    "    provenance: Provenance {",
                    f'        repository: {rust_string(row.repository)},',
                    f'        commit: {rust_string(row.commit)},',
                    f'        path: {rust_string(row.path)},',
                    f'        blob_sha: {rust_string(row.blob_sha)},',
                    f'        license: {rust_string(row.license)},',
                    f"        kind: ProvenanceKind::{row.provenance_kind},",
                    f"        category: CompatibilityCategory::{row.kind},",
                    "    },",
                    f"    entry_count: {row.entry_count},",
                    "}",
                ]
            )
        )
    return "&[\n" + ",\n".join(indent(row, 4) for row in rendered) + "\n]"


def render_brave_redirect(name: str) -> str:
    """Render one name-only redirect from the admitted Brave MIME resource manifest."""

    return render_consumer_redirect(name, ("script",))


def render_consumer_redirect(
    name: str,
    resource_types: Sequence[str],
    aliases: Sequence[str] = (),
    requires_trust: bool = False,
    source_data: dict[str, Any] | None = None,
) -> str:
    """Render one name-only consumer redirect with its default request types."""

    data = {
        "name": name,
        "aliases": list(aliases),
        "description": None,
        "docs": None,
        "version_added": None,
        "version_removed": None,
        "deprecated": False,
        "deprecation_message": None,
        "removed": False,
        "removal_message": None,
        "is_blocking": False,
        "resource_types": list(resource_types),
        "requires_trust": requires_trust,
    }
    if source_data is not None:
        data = dict(source_data)
        data["name"] = name
        data["aliases"] = list(aliases)
        data["requires_trust"] = requires_trust
    return render_redirect(data)


def render_brave_scriptlet(name: str) -> str:
    """Render one name-only injectable resource with an unknown argument contract."""

    return render_consumer_scriptlet(name)


def render_consumer_scriptlet(
    name: str,
    requires_trust: bool = False,
    aliases: Sequence[str] = (),
    source_data: dict[str, Any] | None = None,
) -> str:
    """Render one name-only consumer scriptlet without inventing an argument role."""

    data = {
        "name": name,
        "aliases": list(aliases),
        "description": None,
        "docs": None,
        "version_added": None,
        "version_removed": None,
        "deprecated": False,
        "deprecation_message": None,
        "removed": False,
        "removal_message": None,
        "parameters": [],
        "parameters_known": False,
        "parameters_variadic": False,
        "requires_trust": requires_trust,
    }
    if source_data is not None:
        data = dict(source_data)
        data["name"] = name
        data["aliases"] = list(aliases)
        data["requires_trust"] = requires_trust
    return render_scriptlet(data, 1 << 10)


def consumer_source_data(
    rows: dict[str, list[Row]],
    group: str,
    name: str,
    aliases: Sequence[str],
) -> dict[str, Any] | None:
    """Return the uBO semantic variant when committed registration retains it."""

    spellings = {name, *aliases}
    for row in rows[group]:
        if not spellings.intersection(row.names):
            continue
        for platform_data in row.entries:
            if platform_data.platforms & GENERIC_PLATFORMS["ubo_any"]:
                return platform_data.data
    return None


def render_scriptlet_value_contract(contract: ScriptletValueContract) -> str:
    """Render one independently authored shared scriptlet value contract."""

    return "\n".join(
        [
            "ScriptletValueContract {",
            f"    identity: {rust_string(contract.identity)},",
            f"    syntax: {rust_string(contract.syntax)},",
            f"    parameter: {rust_string(contract.parameter)},",
            f"    cookie_scriptlets: {rust_string_slice(contract.cookie_scriptlets)},",
            f"    storage_scriptlets: {rust_string_slice(contract.storage_scriptlets)},",
            f"    shared_keywords: {rust_string_slice(contract.shared_keywords)},",
            f"    storage_keywords: {rust_string_slice(contract.storage_keywords)},",
            f"    empty_array_keyword: {rust_string(contract.empty_array_keyword)},",
            f"    empty_object_keyword: {rust_string(contract.empty_object_keyword)},",
            f"    remove_keyword: {rust_string(contract.remove_keyword)},",
            f"    minimum_integer: {contract.minimum_integer},",
            f"    maximum_integer: {contract.maximum_integer},",
            "    double_quoted_values: "
            f"{str(contract.double_quoted_values).lower()},",
            "    ascii_case_folding: "
            f"{str(contract.ascii_case_folding).lower()},",
            "}",
        ]
    )


def render_consumer_modifier_set(modifier_set: ConsumerModifierSet) -> str:
    """Render one exact consumer-stage modifier name set."""

    return "\n".join(
        [
            "ConsumerModifierSet {",
            f"    identity: {rust_string(modifier_set.identity)},",
            "    provenance: Provenance {",
            f"        repository: {rust_string(modifier_set.repository)},",
            f"        commit: {rust_string(modifier_set.commit)},",
            f"        path: {rust_string(modifier_set.path)},",
            f"        blob_sha: {rust_string(modifier_set.blob_sha)},",
            f"        license: {rust_string(modifier_set.license)},",
            "        kind: ProvenanceKind::IndependentlyAuthoredFactualMetadata,",
            "        category: CompatibilityCategory::Modifier,",
            "    },",
            f"    consumer: ModifierConsumer::{modifier_set.consumer},",
            f"    stage: ModifierStage::{modifier_set.stage},",
            f"    names: {rust_string_slice(modifier_set.names)},",
            "}",
        ]
    )


def render_consumer_modifier_shape(shape: ConsumerModifierShape) -> str:
    """Render one independently authored current-consumer modifier shape."""

    return "\n".join(
        [
            "ConsumerModifierShape {",
            f"    identity: {rust_string(shape.identity)},",
            "    provenance: Provenance {",
            f"        repository: {rust_string(shape.repository)},",
            f"        commit: {rust_string(shape.commit)},",
            f"        path: {rust_string(shape.path)},",
            f"        blob_sha: {rust_string(shape.blob_sha)},",
            f"        license: {rust_string(shape.license)},",
            "        kind: ProvenanceKind::IndependentlyAuthoredFactualMetadata,",
            "        category: CompatibilityCategory::Modifier,",
            "    },",
            f"    consumer: ModifierConsumer::{shape.consumer},",
            f"    names: {rust_string_slice(shape.names)},",
            f"    data: {indent(render_modifier(shape.data), 4).lstrip()},",
            "}",
        ]
    )


def generate_source(
    rows: dict[str, list[Row]],
    manifest_rows: Sequence[ManifestRow],
    aggregate: str,
    resource_catalogs: Sequence[ResourceCatalog] = (),
    scriptlet_value_contracts: Sequence[ScriptletValueContract] = (),
    consumer_modifier_sets: Sequence[ConsumerModifierSet] = (),
    consumer_modifier_shapes: Sequence[ConsumerModifierShape] = (),
) -> str:
    """Render the deterministic generated Rust module."""

    modifier_entries = sum(len(row.entries) for row in rows["modifiers"])
    redirect_entries = sum(len(row.entries) for row in rows["redirects"])
    scriptlet_entries = sum(len(row.entries) for row in rows["scriptlets"])
    lines = [
        MARKER,
        "",
        "use super::{",
        "    ArgumentRole, CompatibilityCategory, CompatibilityMetadata, CompatibilityRow, ConsumerModifierSet,",
        "    ConsumerModifierShape, JsonPathDialect, ModifierConsumer, ModifierData, ModifierStage,",
        "    ModifierValueValidator, PlatformData, PlatformMask, Provenance, ProvenanceKind,",
        "    RedirectData, ResourceType, ScriptletData, ScriptletParameter, ScriptletValueContract,",
        "    SourceRowManifest,",
        "};",
        "",
        f"pub const GENERATED_SCHEMA_VERSION: u32 = {SCHEMA_VERSION};",
        f"pub const GENERATOR_VERSION: u32 = {GENERATOR_VERSION};",
        f"pub const GENERATED_AT_SOURCE_COMMIT: &str = {rust_string(SOURCE_COMMIT)};",
        f"pub const GENERATED_AGGREGATE_SHA256: &str = {rust_string(aggregate)};",
        f"pub const MODIFIER_ROW_COUNT: usize = {len(rows['modifiers'])};",
        f"pub const MODIFIER_ENTRY_COUNT: usize = {modifier_entries};",
        f"pub const REDIRECT_ROW_COUNT: usize = {len(rows['redirects'])};",
        f"pub const REDIRECT_ENTRY_COUNT: usize = {redirect_entries};",
        f"pub const SCRIPTLET_ROW_COUNT: usize = {len(rows['scriptlets'])};",
        f"pub const SCRIPTLET_ENTRY_COUNT: usize = {scriptlet_entries};",
        "",
        "pub const SOURCE_ROW_MANIFEST: &[SourceRowManifest] = "
        + render_source_manifest(manifest_rows)
        + ";",
    ]
    for resource_catalog in resource_catalogs:
        if (
            resource_catalog.identity == "consumer/brave/adblock-resources"
            and resource_catalog.category == "Redirect"
        ):
            lines.extend(
                [
                    "",
                    "pub static BRAVE_REDIRECT_DATA: &[RedirectData] = &[\n"
                    + ",\n".join(
                        indent(render_brave_redirect(entry.name), 4)
                        for entry in resource_catalog.entries
                    )
                    + "\n];",
                ]
            )
        elif (
            resource_catalog.identity == "consumer/brave/adblock-scriptlets"
            and resource_catalog.category == "Scriptlet"
        ):
            lines.extend(
                [
                    "",
                    "pub static BRAVE_SCRIPTLET_DATA: &[ScriptletData] = &[\n"
                    + ",\n".join(
                        indent(render_brave_scriptlet(entry.name), 4)
                        for entry in resource_catalog.entries
                    )
                    + "\n];",
                ]
            )
        elif (
            resource_catalog.identity == "consumer/wblock/trusted-scriptlets"
            and resource_catalog.category == "Scriptlet"
        ):
            lines.extend(
                [
                    "",
                    "pub static WBLOCK_TRUSTED_SCRIPTLET_NAMES: &[&str] = "
                    + rust_string_slice(resource_catalog.names)
                    + ";",
                ]
            )
        elif (
            resource_catalog.identity == "consumer/ubo/scriptlets"
            and resource_catalog.category == "Scriptlet"
        ):
            lines.extend(
                [
                    "",
                    "pub static UBO_SCRIPTLET_DATA: &[ScriptletData] = &[\n"
                    + ",\n".join(
                    indent(
                        render_consumer_scriptlet(
                            entry.name,
                            entry.requires_trust,
                            entry.aliases,
                            consumer_source_data(
                                rows,
                                "scriptlets",
                                entry.name,
                                entry.aliases,
                            ),
                        ),
                        4,
                    )
                    for entry in resource_catalog.entries
                    )
                    + "\n];",
                ]
            )
        elif (
            resource_catalog.identity == "consumer/ubo/redirects"
            and resource_catalog.category == "Redirect"
        ):
            lines.extend(
                [
                    "",
                    "pub static UBO_REDIRECT_DATA: &[RedirectData] = &[\n"
                    + ",\n".join(
                    indent(
                        render_consumer_redirect(
                            entry.name,
                            (
                                consumer_source_data(
                                    rows,
                                    "redirects",
                                    entry.name,
                                    entry.aliases,
                                )
                                or {"resource_types": []}
                            )["resource_types"],
                            entry.aliases,
                            entry.requires_trust,
                            consumer_source_data(
                                rows,
                                "redirects",
                                entry.name,
                                entry.aliases,
                            ),
                        ),
                        4,
                    )
                    for entry in resource_catalog.entries
                    )
                    + "\n];",
                ]
            )
        elif (
            resource_catalog.identity == "consumer/wblock/ubo-scriptlets"
            and resource_catalog.category == "Scriptlet"
        ):
            lines.extend(
                [
                    "",
                    "pub static WBLOCK_SCRIPTLET_NAMES: &[&str] = "
                    + rust_string_slice(resource_catalog.names)
                    + ";",
                    "",
                    "pub static WBLOCK_SCRIPTLET_DATA: &[ScriptletData] = &[\n"
                    + ",\n".join(
                        indent(render_brave_scriptlet(entry.name), 4)
                        for entry in resource_catalog.entries
                    )
                    + "\n];",
                ]
            )
    wblock_redirects = sorted(
        (entry.name, catalog.resource_types)
        for catalog in resource_catalogs
        if catalog.identity.startswith("consumer/wblock/redirects/")
        and catalog.category == "Redirect"
        for entry in catalog.entries
    )
    if wblock_redirects:
        lines.extend(
            [
                "",
                "pub static WBLOCK_REDIRECT_DATA: &[RedirectData] = &[\n"
                + ",\n".join(
                    indent(render_consumer_redirect(name, resource_types), 4)
                    for name, resource_types in wblock_redirects
                )
                + "\n];",
            ]
        )
    if scriptlet_value_contracts:
        lines.extend(
            [
                "",
                "pub static SCRIPTLET_VALUE_CONTRACTS: &[ScriptletValueContract] = &[",
                ",\n".join(
                    indent(render_scriptlet_value_contract(contract), 4)
                    for contract in scriptlet_value_contracts
                ),
                "];",
            ]
        )
    if consumer_modifier_sets:
        lines.extend(
            [
                "",
                "pub static CONSUMER_MODIFIER_SETS: &[ConsumerModifierSet] = &[",
                ",\n".join(
                    indent(render_consumer_modifier_set(modifier_set), 4)
                    for modifier_set in consumer_modifier_sets
                ),
                "];",
            ]
        )
    if consumer_modifier_shapes:
        lines.extend(
            [
                "",
                "pub static CONSUMER_MODIFIER_SHAPES: &[ConsumerModifierShape] = &[",
                ",\n".join(
                    indent(render_consumer_modifier_shape(shape), 4)
                    for shape in consumer_modifier_shapes
                ),
                "];",
            ]
        )
    for group, type_name in (
        ("modifiers", "Modifier"),
        ("redirects", "Redirect"),
        ("scriptlets", "Scriptlet"),
    ):
        constant = group.upper()[:-1] if group.endswith("s") else group.upper()
        constant = {"MODIFIER": "MODIFIER", "REDIRECT": "REDIRECT", "SCRIPTLET": "SCRIPTLET"}[constant]
        lines.extend(
            [
                "",
                f"pub static {constant}_ROWS: &[CompatibilityRow<{type_name}Data>] = &[",
                ",\n".join(indent(render_row(row), 4) for row in rows[group]),
                "];",
            ]
        )
    return "\n".join(lines) + "\n"
