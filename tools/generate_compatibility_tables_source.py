"""Audited YAML parsing and pinned-source validation."""

from __future__ import annotations

import ast
import subprocess
import tomllib
from pathlib import Path
from typing import Any

if __package__:
    from .generate_compatibility_tables_common import *
else:
    from generate_compatibility_tables_common import *

__all__ = [
    'strip_inline_comment',
    'parse_scalar',
    'split_mapping',
    'AuditedYamlParser',
    'source_manifest',
    'reference_source',
    'git',
    'verify_reference',
    'approved_paths',
    'expected_source_paths',
]

def strip_inline_comment(value: str) -> str:
    """Strip a YAML comment only when `#` begins a whitespace-delimited token."""

    for index, char in enumerate(value):
        if char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def parse_scalar(text: str, context: str) -> Any:
    """Parse the scalar subset used by the pinned source."""

    text = strip_inline_comment(text).strip()
    if not text:
        return None
    if text in {"null", "Null", "NULL", "~"}:
        return None
    if text in {"true", "True", "TRUE"}:
        return True
    if text in {"false", "False", "FALSE"}:
        return False
    if text[0:1] in {"'", '"'}:
        try:
            value = ast.literal_eval(text)
        except (SyntaxError, ValueError) as error:
            raise GenerationError(
                f"{context}: unsupported quoted scalar: {text!r}"
            ) from error
        if not isinstance(value, str):
            fail(f"{context}: quoted scalar did not produce a string")
        return value
    if text.startswith("[") or text.startswith("{") or text.startswith("&"):
        fail(f"{context}: unsupported inline YAML value: {text!r}")
    return text


def split_mapping(text: str, context: str) -> tuple[str, str | None]:
    """Split a YAML mapping entry at its first colon."""

    if ":" not in text:
        fail(f"{context}: mapping entry is missing ':'")
    key, value = text.split(":", 1)
    key = key.strip()
    if not key:
        fail(f"{context}: mapping key is empty")
    return key, value.strip() if value.strip() else None


class AuditedYamlParser:
    """Parser for mappings, scalar/block lists, anchors, and merge keys."""

    def __init__(self, text: str, context: str) -> None:
        self.context = context
        self.lines: list[Line] = []
        self.anchors: dict[str, Any] = {}
        block_scalar_indent: int | None = None
        for number, raw in enumerate(text.splitlines(), start=1):
            expanded = raw.expandtabs(8)
            stripped = expanded.strip()
            indent = len(expanded) - len(expanded.lstrip(" "))
            if block_scalar_indent is not None:
                if not stripped or indent > block_scalar_indent:
                    self.lines.append(
                        Line(
                            indent if stripped else block_scalar_indent + 2,
                            expanded[indent:] if stripped else "",
                            number,
                        )
                    )
                    continue
                block_scalar_indent = None
            if not stripped or stripped.startswith("#"):
                continue
            content = expanded[indent:]
            self.lines.append(Line(indent, content, number))
            if content.rstrip().endswith(("|-", "|", "|+")):
                block_scalar_indent = indent

    def parse(self) -> dict[str, Any]:
        """Parse the complete YAML document as a mapping."""

        if not self.lines:
            fail(f"{self.context}: empty YAML document")
        value, index = self._parse_block(0, 0)
        if index != len(self.lines):
            line = self.lines[index]
            fail(f"{self.context}:{line.number}: unexpected trailing indentation")
        if not isinstance(value, dict):
            fail(f"{self.context}: document root must be a mapping")
        return value

    def _parse_block(self, index: int, indent: int) -> tuple[Any, int]:
        if index >= len(self.lines):
            fail(f"{self.context}: expected a nested YAML block")
        line = self.lines[index]
        if line.indent != indent:
            fail(f"{self.context}:{line.number}: expected indentation {indent}")
        if line.text.startswith("- "):
            return self._parse_sequence(index, indent)
        return self._parse_mapping(index, indent)

    def _parse_mapping(self, index: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        merges: list[dict[str, Any]] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent < indent:
                break
            if line.indent > indent:
                fail(f"{self.context}:{line.number}: unexpected indentation")
            if line.text.startswith("- "):
                break
            key, raw_value = split_mapping(line.text, f"{self.context}:{line.number}")
            if key in result or key == "<<" and merges:
                fail(f"{self.context}:{line.number}: duplicate mapping key {key!r}")

            anchor: str | None = None
            if raw_value is not None and raw_value.startswith("&"):
                parts = raw_value.split(maxsplit=1)
                anchor = parts[0][1:]
                if not anchor or len(parts) != 1:
                    fail(f"{self.context}:{line.number}: unsupported anchor syntax")
                raw_value = None

            if key == "<<":
                merge_value = self._parse_merge(raw_value, line.number)
                merges.append(merge_value)
                index += 1
                continue

            if raw_value in {"|-", "|-", "|", "|+"}:
                value, index = self._parse_block_scalar(index + 1, line.indent)
            elif raw_value is None:
                index += 1
                if index < len(self.lines) and self.lines[index].indent > indent:
                    child_indent = self.lines[index].indent
                    value, index = self._parse_block(index, child_indent)
                else:
                    value = None
            else:
                value = parse_scalar(raw_value, f"{self.context}:{line.number}")
                index += 1

            result[key] = value
            if anchor is not None:
                if anchor in self.anchors:
                    fail(f"{self.context}:{line.number}: duplicate anchor {anchor!r}")
                self.anchors[anchor] = value

        combined: dict[str, Any] = {}
        for merge in merges:
            for key, value in merge.items():
                if key in result:
                    continue
                combined[key] = value
        combined.update(result)
        return combined, index

    def _parse_sequence(self, index: int, indent: int) -> tuple[list[Any], int]:
        result: list[Any] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent < indent:
                break
            if line.indent != indent or not line.text.startswith("- "):
                break
            raw = line.text[2:].strip()
            if not raw:
                index += 1
                if index >= len(self.lines) or self.lines[index].indent <= indent:
                    fail(f"{self.context}:{line.number}: empty sequence item")
                value, index = self._parse_block(index, self.lines[index].indent)
                result.append(value)
                continue
            if raw.startswith("&") and " " not in raw:
                anchor = raw[1:]
                index += 1
                if index >= len(self.lines) or self.lines[index].indent <= indent:
                    fail(f"{self.context}:{line.number}: anchor sequence item is empty")
                value, index = self._parse_block(index, self.lines[index].indent)
                if not anchor or not isinstance(value, dict):
                    fail(f"{self.context}:{line.number}: unsupported sequence anchor")
                if anchor in self.anchors:
                    fail(f"{self.context}:{line.number}: duplicate anchor {anchor!r}")
                self.anchors[anchor] = value
                result.append(value)
                continue
            if ":" in raw and not raw.startswith(("'", '"')):
                key, raw_value = split_mapping(raw, f"{self.context}:{line.number}")
                item: dict[str, Any] = {key: parse_scalar(raw_value or "", f"{self.context}:{line.number}")}
                index += 1
                if index < len(self.lines) and self.lines[index].indent > indent:
                    child_indent = self.lines[index].indent
                    extra, index = self._parse_mapping(index, child_indent)
                    overlap = item.keys() & extra.keys()
                    if overlap:
                        fail(f"{self.context}:{line.number}: duplicate sequence mapping key")
                    item.update(extra)
                result.append(item)
                continue
            result.append(parse_scalar(raw, f"{self.context}:{line.number}"))
            index += 1
        return result, index

    def _parse_block_scalar(self, index: int, parent_indent: int) -> tuple[str, int]:
        collected: list[tuple[int, str]] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent <= parent_indent:
                break
            collected.append((line.indent, line.text))
            index += 1
        if not collected:
            return "", index
        content_indent = min(indent for indent, _ in collected)
        value = "\n".join(
            " " * (indent - content_indent) + text for indent, text in collected
        )
        return value.strip("\n"), index

    def _parse_merge(self, raw_value: str | None, line_number: int) -> dict[str, Any]:
        if raw_value is None or not raw_value.startswith("*"):
            fail(f"{self.context}:{line_number}: merge key requires one anchor")
        anchor = raw_value[1:].strip()
        value = self.anchors.get(anchor)
        if not isinstance(value, dict):
            fail(f"{self.context}:{line_number}: unknown mapping anchor {anchor!r}")
        return value


def _manifest(path: Path) -> dict[str, Any]:
    """Load one supported reference manifest."""
    try:
        with path.open("rb") as source_file:
            manifest = tomllib.load(source_file)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GenerationError(
            f"could not read reference manifest: {path}"
        ) from error
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("source"), list):
        fail("reference manifest schema is unsupported")
    return manifest


def reference_source(path: Path, key: str) -> SourceSpec:
    """Load and normalize one exact source admission from the manifest."""

    manifest = _manifest(path)
    matches = [
        source
        for source in manifest["source"]
        if isinstance(source, dict) and source.get("key") == key
    ]
    if len(matches) != 1:
        fail(f"reference manifest must contain exactly one {key} source")
    source = matches[0]
    blobs_value = source.get("blobs")
    if not isinstance(blobs_value, list):
        fail(f"{key} source blobs must be a list")
    blobs: list[BlobSpec] = []
    for raw in blobs_value:
        if not isinstance(raw, dict):
            fail(f"{key} source blob must be a table")
        path_value = raw.get("path")
        sha = raw.get("sha")
        admitted_use = raw.get("admitted_use", source.get("admitted_use"))
        if not all(isinstance(value, str) and value for value in (path_value, sha, admitted_use)):
            fail(f"{key} blob is missing path, sha, or admitted_use")
        blobs.append(BlobSpec(path_value, sha, admitted_use))
    return SourceSpec(
        source.get("repository", ""),
        source.get("commit", ""),
        source.get("license", ""),
        source.get("admitted_use", ""),
        tuple(blobs),
    )


def source_manifest(path: Path) -> SourceSpec:
    """Load and validate the AGTree admission used by this generator."""

    source = reference_source(path, "agtree")
    return source


def git(root: Path, *arguments: str) -> str:
    """Run a read-only Git command in the explicitly supplied reference."""

    process = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if process.returncode != 0:
        fail(f"git {' '.join(arguments)} failed: {process.stderr.strip()}")
    return process.stdout.strip()


def verify_reference(root: Path, source: SourceSpec) -> None:
    """Verify source pin, cleanliness, license, and every selected blob."""

    if source.repository != SOURCE_REPOSITORY:
        fail(f"AGTree repository manifest drift: expected {SOURCE_REPOSITORY}")
    if source.commit != SOURCE_COMMIT:
        fail(f"AGTree commit manifest drift: expected {SOURCE_COMMIT}")
    if source.license != SOURCE_LICENSE:
        fail(f"AGTree source license is not {SOURCE_LICENSE}")
    if source.admitted_use != "behavior-and-compatibility-data":
        fail("AGTree source must admit behavior and compatibility-data use")
    try:
        resolved = root.resolve(strict=True)
        project = PROJECT_ROOT.resolve()
        resolved.relative_to(project)
    except ValueError:
        pass
    except OSError as error:
        raise GenerationError(
            f"AGTree checkout does not exist: {root}"
        ) from error
    else:
        fail("AGTree checkout must be outside the project repository")
    if git(root, "rev-parse", "HEAD") != source.commit:
        fail("AGTree checkout HEAD does not equal the manifest pin")
    if git(root, "status", "--porcelain"):
        fail("AGTree checkout must be clean")
    if git(root, "rev-parse", "--is-shallow-repository") != "false":
        fail("AGTree checkout must not be shallow")
    for blob in source.blobs:
        commit_sha = git(root, "rev-parse", "--verify", f"{source.commit}:{blob.path}")
        if commit_sha != blob.sha:
            fail(f"{blob.path}: manifest blob SHA does not match the pinned commit")


def approved_paths(source: SourceSpec) -> dict[str, BlobSpec]:
    """Return the exactly admitted compatibility-data blobs by path."""

    selected = {
        blob.path: blob
        for blob in source.blobs
        if blob.admitted_use == "compatibility-data"
    }
    if len(selected) != sum(
        blob.admitted_use == "compatibility-data" for blob in source.blobs
    ):
        fail("compatibility-data blob paths must be unique")
    return selected


def expected_source_paths(root: Path) -> set[str]:
    """List the complete approved compatibility source set."""

    directory = root / SOURCE_ROOT
    result = {
        (SOURCE_ROOT / "platforms.ts").as_posix(),
        *((SOURCE_ROOT / "schemas" / path.name).as_posix() for path in (directory / "schemas").glob("*.ts")),
    }
    for group in ("modifiers", "redirects", "scriptlets"):
        result.update(
            (SOURCE_ROOT / group / path.name).as_posix()
            for path in (directory / group).glob("*.yml")
        )
    return result
