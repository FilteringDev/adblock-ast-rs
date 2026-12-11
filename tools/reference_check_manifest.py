"""Strict parsing for external reference manifests."""

from __future__ import annotations

import re
import tomllib
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Mapping

if __package__:
    from .reference_check_common import (
    ALLOWED_LICENSE_USE_PAIRS,
    BlobSpec,
    ENVIRONMENT_PATTERN,
    ISO_DATE_PATTERN,
    KEY_PATTERN,
    ManifestError,
    NODE_VERSION_PATTERN,
    ORACLE_ADAPTER_PATTERN,
    ORACLE_BLOB_FIELDS,
    ORACLE_BLOB_KINDS,
    ORACLE_LICENSES,
    ORACLE_RUNTIME_FIELDS,
    ORACLE_SOURCE_FIELDS,
    ORACLE_SOURCE_OPTIONAL_FIELDS,
    ORACLE_SUBMODULE_FIELDS,
    OracleBlobSpec,
    OracleRuntimeSpec,
    OracleSourceSpec,
    OracleSubmoduleSpec,
    REFERENCE_ENVIRONMENT_PATTERN,
    REPOSITORY_PATTERN,
    RUNTIME_PATTERN,
    RUNTIME_VERSION_PATTERN,
    SHA_PATTERN,
    SourceSpec,
    _safe_relative_parts,
)
else:
    from reference_check_common import (
    ALLOWED_LICENSE_USE_PAIRS,
    BlobSpec,
    ENVIRONMENT_PATTERN,
    ISO_DATE_PATTERN,
    KEY_PATTERN,
    ManifestError,
    NODE_VERSION_PATTERN,
    ORACLE_ADAPTER_PATTERN,
    ORACLE_BLOB_FIELDS,
    ORACLE_BLOB_KINDS,
    ORACLE_LICENSES,
    ORACLE_RUNTIME_FIELDS,
    ORACLE_SOURCE_FIELDS,
    ORACLE_SOURCE_OPTIONAL_FIELDS,
    ORACLE_SUBMODULE_FIELDS,
    OracleBlobSpec,
    OracleRuntimeSpec,
    OracleSourceSpec,
    OracleSubmoduleSpec,
    REFERENCE_ENVIRONMENT_PATTERN,
    REPOSITORY_PATTERN,
    RUNTIME_PATTERN,
    RUNTIME_VERSION_PATTERN,
    SHA_PATTERN,
    SourceSpec,
    _safe_relative_parts,
)


def _is_string(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _require_string(table: Mapping[str, object], name: str, context: str) -> str:
    value = table.get(name)
    if not _is_string(value):
        raise ManifestError(f"{context}: required field {name!r} is not a non-empty string")
    return value


def _source_context(index: int, key: object) -> str:
    if isinstance(key, str) and KEY_PATTERN.fullmatch(key):
        return f"source {key!r}"
    return f"source {index}"


def _parse_source(value: object, index: int) -> SourceSpec:
    if not isinstance(value, dict):
        raise ManifestError(f"source {index}: entry must be a table")

    context = _source_context(index, value.get("key"))
    key = _require_string(value, "key", context)
    if not KEY_PATTERN.fullmatch(key):
        raise ManifestError(f"{context}: invalid key")
    environment = _require_string(value, "environment", context)
    if (
        not ENVIRONMENT_PATTERN.fullmatch(environment)
        or not REFERENCE_ENVIRONMENT_PATTERN.fullmatch(environment)
    ):
        raise ManifestError(
            f"{context}: environment must match ADBLOCK_AST_[A-Z0-9_]+_ROOT"
        )
    repository = _require_string(value, "repository", context)
    url = _require_string(value, "url", context)
    commit = _require_string(value, "commit", context)
    if not SHA_PATTERN.fullmatch(commit):
        raise ManifestError(f"{context}: commit must be a 40-character lowercase SHA")
    snapshot = _require_string(value, "snapshot", context)
    if not ISO_DATE_PATTERN.fullmatch(snapshot):
        raise ManifestError(f"{context}: snapshot must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(snapshot)
    except ValueError as error:
        raise ManifestError(
            f"{context}: snapshot must be an ISO date (YYYY-MM-DD)"
        ) from error
    license_name = _require_string(value, "license", context)
    admitted_use = _require_string(value, "admitted_use", context)
    if (license_name, admitted_use) not in ALLOWED_LICENSE_USE_PAIRS:
        raise ManifestError(
            f"{context}: license/admitted_use pair is not allowed"
        )
    authority = _require_string(value, "authority", context)
    history = value.get("history")
    if not isinstance(history, bool):
        raise ManifestError(f"{context}: required field 'history' is not a boolean")

    blobs_value = value.get("blobs")
    if not isinstance(blobs_value, list):
        raise ManifestError(f"{context}: required field 'blobs' is not an array")
    blobs: list[BlobSpec] = []
    seen_blob_paths: set[str] = set()
    for blob_index, blob_value in enumerate(blobs_value, start=1):
        blob_context = f"{context}, blob {blob_index}"
        if not isinstance(blob_value, dict):
            raise ManifestError(f"{blob_context}: entry must be an inline table")
        path = _require_string(blob_value, "path", blob_context)
        if path in seen_blob_paths:
            raise ManifestError(f"{context}: duplicate blob path")
        seen_blob_paths.add(path)
        sha = _require_string(blob_value, "sha", blob_context)
        if not SHA_PATTERN.fullmatch(sha):
            raise ManifestError(
                f"{blob_context}: sha must be a 40-character lowercase SHA"
            )
        blob_admitted_use = blob_value.get("admitted_use", admitted_use)
        if not _is_string(blob_admitted_use):
            fail_context = f"{blob_context}: admitted_use must be a non-empty string"
            raise ManifestError(fail_context)
        if blob_admitted_use not in {"behavior-only", "compatibility-data"}:
            raise ManifestError(
                f"{blob_context}: blob admitted_use is not allowed"
            )
        if (
            blob_admitted_use == "compatibility-data"
            and (license_name, admitted_use)
            != ("MIT", "behavior-and-compatibility-data")
        ):
            raise ManifestError(
                f"{blob_context}: compatibility-data requires an admitted MIT source"
            )
        if admitted_use == "behavior-only" and blob_admitted_use != "behavior-only":
            raise ManifestError(
                f"{blob_context}: blob admitted_use exceeds the source admission"
            )
        blobs.append(
            BlobSpec(path=path, sha=sha, admitted_use=blob_admitted_use)
        )

    return SourceSpec(
        key=key,
        environment=environment,
        repository=repository,
        url=url,
        commit=commit,
        snapshot=snapshot,
        license=license_name,
        admitted_use=admitted_use,
        authority=authority,
        history=history,
        blobs=tuple(blobs),
    )


def load_manifest(path: Path) -> list[SourceSpec]:
    """Read and strictly validate a reference manifest."""

    try:
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
    except FileNotFoundError as error:
        raise ManifestError("reference manifest does not exist") from error
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        raise ManifestError("reference manifest could not be read") from error

    if type(manifest.get("schema_version")) is not int:
        raise ManifestError("manifest schema_version must be 1")
    if manifest["schema_version"] != 1:
        raise ManifestError("manifest schema_version must be 1")

    sources_value = manifest.get("source")
    if not isinstance(sources_value, list) or not sources_value:
        raise ManifestError("manifest must contain at least one [[source]] table")

    sources = [_parse_source(value, index) for index, value in enumerate(sources_value, 1)]
    keys = [source.key for source in sources]
    if len(set(keys)) != len(keys):
        raise ManifestError("manifest source keys must be unique")
    environments = [source.environment for source in sources]
    if len(set(environments)) != len(environments):
        raise ManifestError("manifest source environments must be unique")
    repositories = [source.repository for source in sources]
    if len(set(repositories)) != len(repositories):
        raise ManifestError("manifest source repositories must be unique")
    return sources


def _require_exact_fields(
    table: Mapping[str, object],
    required: frozenset[str],
    context: str,
    *,
    optional: frozenset[str] = frozenset(),
) -> None:
    fields = set(table)
    missing = sorted(required - fields)
    if missing:
        raise ManifestError(f"{context}: missing required field {missing[0]!r}")
    unknown = sorted(fields - required - optional)
    if unknown:
        raise ManifestError(f"{context}: unknown field {unknown[0]!r}")


def _oracle_checkout(
    value: Mapping[str, object],
    context: str,
) -> tuple[str, str, str]:
    provider = _require_string(value, "provider", context)
    if provider not in {"github", "gitlab"}:
        raise ManifestError(f"{context}: provider must be 'github' or 'gitlab'")
    repository = _require_string(value, "repository", context)
    if not REPOSITORY_PATTERN.fullmatch(repository):
        raise ManifestError(f"{context}: invalid repository")
    separator_count = repository.count("/")
    if provider == "github" and separator_count != 1:
        raise ManifestError(
            f"{context}: GitHub repository must contain exactly owner and name"
        )
    if provider == "gitlab" and separator_count < 1:
        raise ManifestError(f"{context}: invalid GitLab repository")
    checkout = _require_string(value, "checkout", context)
    expected = f"https://{provider}.com/{repository}"
    if checkout not in {expected, f"{expected}.git"}:
        raise ManifestError(
            f"{context}: checkout must be the exact public URL for the provider "
            "and repository"
        )
    _reject_oracle_terms(repository, f"{context}, repository")
    _reject_oracle_terms(checkout, f"{context}, checkout")
    return provider, repository, checkout


def _reject_oracle_terms(value: str, context: str) -> None:
    lowered = value.casefold()
    if any(
        term in lowered
        for term in ("corelib", "compatibility-data", "compatibility_data")
    ):
        raise ManifestError(
            f"{context}: CoreLib and compatibility-data admissions are forbidden"
        )


def _oracle_commit(value: Mapping[str, object], context: str) -> str:
    commit = _require_string(value, "commit", context)
    if not SHA_PATTERN.fullmatch(commit):
        raise ManifestError(f"{context}: commit must be a 40-character lowercase SHA")
    return commit


def _oracle_safe_path(value: str, context: str) -> str:
    if (
        "\\" in value
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
        or PurePosixPath(value).as_posix() != value
    ):
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        )
    try:
        parts = _safe_relative_parts(value)
    except ValueError as error:
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        ) from error
    if any(part in {"", ".", ".."} for part in parts):
        raise ManifestError(
            f"{context}: path must be a safe repository-relative path"
        )
    _reject_oracle_terms(value, context)
    return value


def _parse_oracle_blob(value: object, context: str) -> OracleBlobSpec:
    if not isinstance(value, dict):
        raise ManifestError(f"{context}: entry must be an inline table")
    _require_exact_fields(value, ORACLE_BLOB_FIELDS, context)
    kind = _require_string(value, "kind", context)
    if kind not in ORACLE_BLOB_KINDS:
        raise ManifestError(
            f"{context}: kind must be 'license', 'manifest', or 'code-entry'"
        )
    path = _oracle_safe_path(_require_string(value, "path", context), context)
    sha = _require_string(value, "sha", context)
    if not SHA_PATTERN.fullmatch(sha):
        raise ManifestError(f"{context}: sha must be a 40-character lowercase SHA")
    return OracleBlobSpec(kind=kind, path=path, sha=sha)


def _parse_oracle_submodule(
    value: object,
    source_key: str,
    index: int,
) -> OracleSubmoduleSpec:
    context = f"source {source_key!r}, submodule {index}"
    if not isinstance(value, dict):
        raise ManifestError(f"{context}: entry must be an inline table")
    _require_exact_fields(value, ORACLE_SUBMODULE_FIELDS, context)
    path = _oracle_safe_path(_require_string(value, "path", context), context)
    provider, repository, checkout = _oracle_checkout(value, context)
    commit = _oracle_commit(value, context)
    return OracleSubmoduleSpec(
        path=path,
        provider=provider,
        repository=repository,
        checkout=checkout,
        commit=commit,
    )


def _parse_oracle_source(value: object, index: int) -> OracleSourceSpec:
    context = _source_context(index, value.get("key") if isinstance(value, dict) else None)
    if not isinstance(value, dict):
        raise ManifestError(f"source {index}: entry must be a table")
    _require_exact_fields(
        value,
        ORACLE_SOURCE_FIELDS - ORACLE_SOURCE_OPTIONAL_FIELDS,
        context,
        optional=ORACLE_SOURCE_OPTIONAL_FIELDS,
    )

    key = _require_string(value, "key", context)
    if not KEY_PATTERN.fullmatch(key):
        raise ManifestError(f"{context}: invalid key")
    environment = _require_string(value, "environment", context)
    if (
        not ENVIRONMENT_PATTERN.fullmatch(environment)
        or not REFERENCE_ENVIRONMENT_PATTERN.fullmatch(environment)
    ):
        raise ManifestError(
            f"{context}: environment must match ADBLOCK_AST_[A-Z0-9_]+_ROOT"
        )
    adapter = _require_string(value, "adapter", context)
    if not ORACLE_ADAPTER_PATTERN.fullmatch(adapter):
        raise ManifestError(f"{context}: invalid adapter")
    group_value = value.get("group")
    group: str | None = None
    if group_value is not None:
        group = _require_string(value, "group", context)
        if not KEY_PATTERN.fullmatch(group):
            raise ManifestError(f"{context}: invalid group")
    provider, repository, checkout = _oracle_checkout(value, context)
    for field, field_value in (
        ("key", key),
        ("environment", environment),
        ("adapter", adapter),
        ("provider URL", f"{provider}:{repository}:{checkout}"),
    ):
        _reject_oracle_terms(field_value, f"{context}, {field}")
    commit = _oracle_commit(value, context)
    snapshot = _require_string(value, "snapshot", context)
    if not ISO_DATE_PATTERN.fullmatch(snapshot):
        raise ManifestError(f"{context}: snapshot must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(snapshot)
    except ValueError as error:
        raise ManifestError(
            f"{context}: snapshot must be an ISO date (YYYY-MM-DD)"
        ) from error
    license_name = _require_string(value, "license", context)
    if license_name not in ORACLE_LICENSES:
        raise ManifestError(
            f"{context}: regex oracle sources must declare a supported behavior-only license"
        )
    admitted_use = _require_string(value, "admitted_use", context)
    if admitted_use != "behavior-only":
        raise ManifestError(
            f"{context}: regex oracle admission must be behavior-only"
        )
    authority = _require_string(value, "authority", context)
    _reject_oracle_terms(authority, f"{context}, authority")

    blobs_value = value.get("blobs")
    if not isinstance(blobs_value, list) or not blobs_value:
        raise ManifestError(f"{context}: required field 'blobs' is a non-empty array")
    blobs = tuple(
        _parse_oracle_blob(blob, f"{context}, blob {blob_index}")
        for blob_index, blob in enumerate(blobs_value, start=1)
    )
    blob_paths = [blob.path for blob in blobs]
    if len(set(blob_paths)) != len(blob_paths):
        raise ManifestError(f"{context}: duplicate blob path")
    kinds = {blob.kind for blob in blobs}
    if kinds != ORACLE_BLOB_KINDS:
        raise ManifestError(
            f"{context}: blobs must include license, manifest, and code-entry kinds"
        )

    submodules_value = value.get("submodules", [])
    if not isinstance(submodules_value, list):
        raise ManifestError(f"{context}: submodules must be an array")
    submodules = tuple(
        _parse_oracle_submodule(submodule, key, submodule_index)
        for submodule_index, submodule in enumerate(submodules_value, start=1)
    )
    submodule_paths = [submodule.path for submodule in submodules]
    if len(set(submodule_paths)) != len(submodule_paths):
        raise ManifestError(f"{context}: duplicate submodule path")

    runtime_value = value.get("runtime")
    runtime_version_value = value.get("runtime_version")
    if (runtime_value is None) != (runtime_version_value is None):
        raise ManifestError(
            f"{context}: runtime and runtime_version must be supplied together"
        )
    runtime: str | None = None
    runtime_version: str | None = None
    if runtime_value is not None:
        runtime = _require_string(value, "runtime", context)
        if not RUNTIME_PATTERN.fullmatch(runtime):
            raise ManifestError(f"{context}: invalid runtime")
        runtime_version = _require_string(value, "runtime_version", context)
        if (
            len(runtime_version.encode("utf-8")) > 128
            or not RUNTIME_VERSION_PATTERN.fullmatch(runtime_version)
            or (
                runtime == "node"
                and not NODE_VERSION_PATTERN.fullmatch(runtime_version)
            )
        ):
            raise ManifestError(f"{context}: invalid runtime_version")

    additional_runtimes_value = value.get("additional_runtimes", [])
    if not isinstance(additional_runtimes_value, list):
        raise ManifestError(f"{context}: additional_runtimes must be an array")
    additional_runtimes: list[OracleRuntimeSpec] = []
    for runtime_index, runtime_value in enumerate(
        additional_runtimes_value,
        start=1,
    ):
        runtime_context = f"{context}, runtime {runtime_index}"
        if not isinstance(runtime_value, dict):
            raise ManifestError(f"{runtime_context}: entry must be an inline table")
        _require_exact_fields(
            runtime_value,
            ORACLE_RUNTIME_FIELDS,
            runtime_context,
        )
        name = _require_string(runtime_value, "name", runtime_context)
        version = _require_string(runtime_value, "version", runtime_context)
        if (
            not RUNTIME_PATTERN.fullmatch(name)
            or len(version.encode("utf-8")) > 128
            or not RUNTIME_VERSION_PATTERN.fullmatch(version)
            or (name == "node" and not NODE_VERSION_PATTERN.fullmatch(version))
        ):
            raise ManifestError(f"{runtime_context}: invalid runtime pin")
        additional_runtimes.append(OracleRuntimeSpec(name=name, version=version))
    runtime_names = [
        runtime.name for runtime in additional_runtimes
    ]
    if len(set(runtime_names)) != len(runtime_names):
        raise ManifestError(f"{context}: duplicate additional runtime")
    if runtime is not None and runtime in runtime_names:
        raise ManifestError(f"{context}: duplicate runtime")

    return OracleSourceSpec(
        key=key,
        provider=provider,
        repository=repository,
        checkout=checkout,
        environment=environment,
        adapter=adapter,
        group=group,
        commit=commit,
        snapshot=snapshot,
        license=license_name,
        admitted_use=admitted_use,
        authority=authority,
        blobs=blobs,
        submodules=submodules,
        runtime=runtime,
        runtime_version=runtime_version,
        additional_runtimes=tuple(additional_runtimes),
    )


def load_oracle_manifest(path: Path) -> list[OracleSourceSpec]:
    """Read and strictly validate the behavior-only regex oracle manifest."""

    try:
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
    except FileNotFoundError as error:
        raise ManifestError("regex oracle manifest does not exist") from error
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        raise ManifestError("regex oracle manifest could not be read") from error

    _require_exact_fields(
        manifest,
        frozenset({"schema_version", "source"}),
        "oracle manifest",
    )
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise ManifestError("oracle manifest schema_version must be 1")
    sources_value = manifest["source"]
    if not isinstance(sources_value, list) or not sources_value:
        raise ManifestError("oracle manifest must contain at least one [[source]] table")

    sources = [
        _parse_oracle_source(value, index)
        for index, value in enumerate(sources_value, start=1)
    ]
    for field, label in (
        ("key", "keys"),
        ("environment", "environments"),
        ("repository", "repositories"),
    ):
        values = [getattr(source, field) for source in sources]
        if len(set(values)) != len(values):
            raise ManifestError(f"oracle manifest source {label} must be unique")

    adapters: dict[str, list[OracleSourceSpec]] = {}
    groups: dict[str, list[OracleSourceSpec]] = {}
    for source in sources:
        adapters.setdefault(source.adapter, []).append(source)
        if source.group is not None:
            groups.setdefault(source.group, []).append(source)
    for adapter, members in adapters.items():
        if len(members) == 1:
            if members[0].group is not None:
                raise ManifestError(
                    f"oracle adapter {adapter!r} group must contain at least two sources"
                )
            continue
        member_groups = {member.group for member in members}
        if None in member_groups or len(member_groups) != 1:
            raise ManifestError(
                f"oracle adapter {adapter!r} must declare one composite source group"
            )
    for group, members in groups.items():
        if len(members) < 2:
            raise ManifestError(
                f"oracle group {group!r} must contain at least two sources"
            )
        if len({member.adapter for member in members}) != 1:
            raise ManifestError(
                f"oracle group {group!r} must use one adapter"
            )

    submodule_paths = [
        (source.key, submodule.path)
        for source in sources
        for submodule in source.submodules
    ]
    if len(set(submodule_paths)) != len(submodule_paths):
        raise ManifestError("oracle manifest submodule paths must be unique per source")
    return sources
