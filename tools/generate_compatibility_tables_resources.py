"""Normalize exact consumer resource catalogs and per-entry provenance."""

from __future__ import annotations

from pathlib import Path
from typing import Any

if __package__:
    from .generate_compatibility_tables_common import *
    from .generate_compatibility_tables_model import (
        _independent_source,
        as_bool,
        as_string,
        check_fields,
        string_list,
    )
else:
    from generate_compatibility_tables_common import *
    from generate_compatibility_tables_model import (
        _independent_source,
        as_bool,
        as_string,
        check_fields,
        string_list,
    )


def resource_catalog(
    raw: Any, catalog_path: Path
) -> tuple[ResourceCatalog, list[ManifestRow]]:
    """Normalize one consumer catalog with exact aliases and trust."""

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
            "entry",
            "resource_types",
        },
        context,
    )
    source_key = as_string(raw.get("source_key"), f"{context}.source_key")
    source_manifest = as_string(
        raw.get("source_manifest"), f"{context}.source_manifest"
    )
    source_path = as_string(raw.get("source_path"), f"{context}.source_path")
    source, blob = _independent_source(
        catalog_path, source_key, source_path, source_manifest
    )
    identity = as_string(raw.get("identity"), f"{context}.identity")
    category = as_string(raw.get("category"), f"{context}.category").title()
    if category not in {"Redirect", "Scriptlet"}:
        fail(f"{context}: resource category must be redirect or scriptlet")
    raw_names = raw.get("names")
    raw_entries = raw.get("entry")
    if (raw_names is None) == (raw_entries is None):
        fail(f"{context}: exactly one of names or entry must be present")
    if raw_names is not None:
        names = tuple(string_list(raw_names, f"{context}.names"))
        entry_values = [
            {
                "name": name,
                "aliases": [],
                "requires_trust": False,
                "source_path": source_path,
            }
            for name in names
        ]
    else:
        if not isinstance(raw_entries, list) or not raw_entries:
            fail(f"{context}.entry: expected a nonempty list")
        entry_values = raw_entries
    resource_types = tuple(
        string_list(raw.get("resource_types"), f"{context}.resource_types")
    )
    if resource_types and category != "Redirect":
        fail(f"{context}: only redirect catalogs may declare resource types")
    unknown = sorted(set(resource_types) - RESOURCE_TYPES.keys())
    if unknown:
        fail(f"{context}: unknown resource types: {', '.join(unknown)}")
    entries: list[ResourceCatalogEntry] = []
    for index, value in enumerate(entry_values):
        entry_context = f"{context}.entry[{index}]"
        if not isinstance(value, dict):
            fail(f"{entry_context}: entry must be a table")
        check_fields(
            value,
            {"name", "aliases", "requires_trust", "source_path"},
            entry_context,
        )
        name = as_string(value.get("name"), f"{entry_context}.name")
        aliases = tuple(
            string_list(value.get("aliases"), f"{entry_context}.aliases")
        )
        if name in aliases:
            fail(f"{entry_context}: canonical name must not repeat in aliases")
        requires_trust = as_bool(
            value.get("requires_trust"), f"{entry_context}.requires_trust"
        )
        entry_path = as_string(
            value.get("source_path"), f"{entry_context}.source_path"
        )
        entry_source, entry_blob = _independent_source(
            catalog_path, source_key, entry_path, source_manifest
        )
        if (
            entry_source.repository != source.repository
            or entry_source.commit != source.commit
        ):
            fail(f"{entry_context}: per-entry source must match catalog source")
        entries.append(
            ResourceCatalogEntry(
                name,
                aliases,
                requires_trust,
                entry_source.repository,
                entry_source.commit,
                entry_path,
                entry_blob.sha,
                entry_source.license,
            )
        )
    names = tuple(entry.name for entry in entries)
    all_names = [name for entry in entries for name in (entry.name, *entry.aliases)]
    if len(all_names) != len(set(all_names)):
        fail(f"{context}: canonical names and aliases must be unique")
    if not names:
        fail(f"{context}: resource entries must be nonempty")
    if raw_names is None and tuple(sorted(names)) != names:
        fail(f"{context}: rich resource entries must be sorted by canonical name")
    catalog = ResourceCatalog(
        identity,
        category,
        names,
        source.repository,
        source.commit,
        source_path,
        blob.sha,
        source.license,
        tuple(entries),
        resource_types,
    )
    if raw_names is not None:
        manifests = [
            ManifestRow(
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
        ]
    else:
        manifests = [
            ManifestRow(
                f"{identity}/{entry.name}",
                entry.path,
                entry.blob_sha,
                category,
                1,
                entry.repository,
                entry.commit,
                entry.license,
                "IndependentlyAuthoredFactualMetadata",
            )
            for entry in entries
        ]
    return catalog, manifests
