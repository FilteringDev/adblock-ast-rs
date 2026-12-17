"""Strict bounded manifest and limit contracts for local corpus audits."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import tomllib
from typing import Mapping


DEFAULT_MANIFEST = Path("tools/corpus-sources.toml")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
KEY_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ENV_PATTERN = re.compile(r"ADBLOCK_AST_[A-Z0-9_]+_ROOT\Z")
MAX_MANIFEST_BYTES = 256 * 1024
MAX_MANIFEST_SOURCES = 16
MAX_MANIFEST_PATHS = 64
MAX_MANIFEST_STRING_BYTES = 1024
MAX_PATHS_PER_SOURCE = 32
MAX_SUFFIXES_PER_SOURCE = 8


class CorpusAuditError(Exception):
    """The audit manifest or local tool configuration is invalid."""


@dataclass(frozen=True)
class Source:
    key: str
    environment: str
    repository: str
    platform: str
    paths: tuple[str, ...]
    suffixes: tuple[str, ...]
    pin: str | None


@dataclass(frozen=True)
class Limits:
    max_files: int = 32
    max_file_bytes: int = 1024 * 1024
    max_total_bytes: int = 16 * 1024 * 1024
    max_file_lines: int = 100_000
    max_total_lines: int = 1_000_000
    max_work_entries: int = 100_000
    worker_timeout: int = 120
    max_report_bytes: int = 512 * 1024


def _require_string(table: Mapping[str, object], field: str, context: str) -> str:
    value = table.get(field)
    if not isinstance(value, str) or not value:
        raise CorpusAuditError(f"{context}: {field} must be a non-empty string")
    if len(value.encode("utf-8")) > MAX_MANIFEST_STRING_BYTES:
        raise CorpusAuditError(f"{context}: {field} is too long")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise CorpusAuditError(f"{context}: {field} contains control characters")
    return value


def _string_array(table: Mapping[str, object], field: str, context: str) -> tuple[str, ...]:
    value = table.get(field)
    if not isinstance(value, list) or not value:
        raise CorpusAuditError(f"{context}: {field} must be a non-empty array")
    maximum = MAX_PATHS_PER_SOURCE if field == "paths" else MAX_SUFFIXES_PER_SOURCE
    if len(value) > maximum:
        raise CorpusAuditError(f"{context}: too many {field}")
    result = tuple(_require_string({"value": item}, "value", context) for item in value)
    return result


def safe_relative(value: str, context: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise CorpusAuditError(f"{context}: control characters are not allowed")
    if len(value.encode("utf-8")) > MAX_MANIFEST_STRING_BYTES:
        raise CorpusAuditError(f"{context}: path is too long")
    if value == ".":
        return value
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or not path.parts or "\\" in value:
        raise CorpusAuditError(f"{context}: path must be repository-relative")
    return path.as_posix()


def load_manifest(path: Path) -> list[Source]:
    try:
        with path.open("rb") as stream:
            contents = stream.read(MAX_MANIFEST_BYTES + 1)
    except (OSError, ValueError) as error:
        raise CorpusAuditError("corpus manifest could not be read") from error
    if len(contents) > MAX_MANIFEST_BYTES:
        raise CorpusAuditError("corpus manifest byte limit exceeded")
    try:
        document = tomllib.loads(contents.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, tomllib.TOMLDecodeError) as error:
        raise CorpusAuditError("corpus manifest could not be read") from error
    if document.get("schema_version") != 1:
        raise CorpusAuditError("corpus manifest schema_version must be 1")
    entries = document.get("source")
    if not isinstance(entries, list) or not entries:
        raise CorpusAuditError("corpus manifest requires at least one source")
    if len(entries) > MAX_MANIFEST_SOURCES:
        raise CorpusAuditError("corpus manifest source limit exceeded")
    sources: list[Source] = []
    seen_keys: set[str] = set()
    seen_environments: set[str] = set()
    allowed = {"key", "environment", "repository", "platform", "paths", "suffixes", "pin"}
    path_count = 0
    for index, raw in enumerate(entries, 1):
        if not isinstance(raw, dict):
            raise CorpusAuditError(f"source {index}: entry must be a table")
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise CorpusAuditError(f"source {index}: unknown field {unknown[0]!r}")
        key = _require_string(raw, "key", f"source {index}")
        if not KEY_PATTERN.fullmatch(key) or key in seen_keys:
            raise CorpusAuditError(f"source {index}: key is invalid or duplicated")
        environment = _require_string(raw, "environment", f"source {key}")
        if not ENV_PATTERN.fullmatch(environment) or environment in seen_environments:
            raise CorpusAuditError(f"source {key}: invalid or duplicated environment")
        repository = _require_string(raw, "repository", f"source {key}")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise CorpusAuditError(f"source {key}: invalid repository")
        platform = _require_string(raw, "platform", f"source {key}")
        if platform not in {"adguard", "ubo", "abp", "brave"}:
            raise CorpusAuditError(f"source {key}: unsupported platform")
        paths = tuple(
            safe_relative(item, f"source {key}")
            for item in _string_array(raw, "paths", f"source {key}")
        )
        path_count += len(paths)
        if path_count > MAX_MANIFEST_PATHS:
            raise CorpusAuditError("corpus manifest path limit exceeded")
        suffixes = _string_array(raw, "suffixes", f"source {key}")
        if any(not item.startswith(".") or "/" in item for item in suffixes):
            raise CorpusAuditError(f"source {key}: invalid suffixes")
        pin = raw.get("pin")
        if pin is not None and (
            not isinstance(pin, str)
            or not SHA_PATTERN.fullmatch(pin)
            or any(ord(character) < 32 for character in pin)
        ):
            raise CorpusAuditError(f"source {key}: pin must be a 40-character SHA")
        sources.append(Source(key, environment, repository, platform, paths, suffixes, pin))
        seen_keys.add(key)
        seen_environments.add(environment)
    return sources
