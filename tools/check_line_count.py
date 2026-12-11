#!/usr/bin/env python3
"""Enforce the repository's maintained-code physical line-count policy."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib
from typing import Sequence


DEFAULT_POLICY = ".github/line-count-policy.toml"
POLICY_FIELDS = frozenset(
    {"schema_version", "max_lines", "roots", "extensions", "exclude"}
)
NEWLINE_PATTERN = re.compile(rb"\r\n|\r|\n")


class LineCountError(Exception):
    """The policy or repository input could not be checked safely."""


@dataclass(frozen=True)
class LineCountPolicy:
    """Validated line-count policy."""

    max_lines: int
    roots: tuple[PurePosixPath, ...]
    extensions: tuple[str, ...]
    exclude: frozenset[PurePosixPath]

    def includes(self, path: PurePosixPath) -> bool:
        """Return whether a repository-relative path is in policy scope."""
        if path in self.exclude:
            return False
        return any(path.is_relative_to(root) for root in self.roots) and any(
            path.name.endswith(extension) for extension in self.extensions
        )


@dataclass(frozen=True)
class Violation:
    """One source file exceeding the configured physical line limit."""

    path: PurePosixPath
    line_count: int
    max_lines: int


def _repository_path(value: object, field: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise LineCountError(f"policy {field} entries must be nonempty POSIX paths")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        raise LineCountError(f"policy {field} entry is not a normalized relative path: {value}")
    return path


def _string_list(value: object, field: str) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or not item for item in value)
    ):
        raise LineCountError(f"policy {field} must be a nonempty string array")
    return value


def load_policy(root: Path, policy_path: str | Path = DEFAULT_POLICY) -> LineCountPolicy:
    """Load and strictly validate the repository line-count policy."""
    root = root.resolve()
    configured_path = Path(policy_path)
    path = configured_path if configured_path.is_absolute() else root / configured_path
    path = path.resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise LineCountError(f"policy path is outside the repository: {policy_path}") from error
    try:
        with path.open("rb") as policy_file:
            raw = tomllib.load(policy_file)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise LineCountError(f"could not read policy {path.relative_to(root).as_posix()}: {error}") from error

    unknown = sorted(set(raw) - POLICY_FIELDS)
    if unknown:
        raise LineCountError(f"policy contains unknown fields: {', '.join(unknown)}")
    missing = sorted(POLICY_FIELDS - set(raw))
    if missing:
        raise LineCountError(f"policy is missing fields: {', '.join(missing)}")
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        raise LineCountError("policy schema_version must be 1")
    if type(raw["max_lines"]) is not int or raw["max_lines"] <= 0:
        raise LineCountError("policy max_lines must be a positive integer")

    roots = tuple(
        _repository_path(value, "roots") for value in _string_list(raw["roots"], "roots")
    )
    if len(set(roots)) != len(roots):
        raise LineCountError("policy roots must not contain duplicates")
    for policy_root in roots:
        if not (root / policy_root).is_dir():
            raise LineCountError(f"policy root does not exist: {policy_root.as_posix()}")

    extensions = tuple(_string_list(raw["extensions"], "extensions"))
    if len(set(extensions)) != len(extensions):
        raise LineCountError("policy extensions must not contain duplicates")
    for extension in extensions:
        if (
            not extension.startswith(".")
            or len(extension) == 1
            or "/" in extension
            or "\\" in extension
        ):
            raise LineCountError(f"invalid policy extension: {extension}")

    excluded = tuple(
        _repository_path(value, "exclude")
        for value in _string_list(raw["exclude"], "exclude")
    )
    if len(set(excluded)) != len(excluded):
        raise LineCountError("policy exclude entries must not contain duplicates")
    unfiltered = LineCountPolicy(
        max_lines=raw["max_lines"],
        roots=roots,
        extensions=extensions,
        exclude=frozenset(),
    )
    for excluded_path in excluded:
        if not unfiltered.includes(excluded_path):
            raise LineCountError(
                f"policy exclusion is outside the configured scope: {excluded_path.as_posix()}"
            )
        absolute = root / excluded_path
        if absolute.is_symlink() or not absolute.is_file():
            raise LineCountError(
                f"policy exclusion is not a regular file: {excluded_path.as_posix()}"
            )

    return LineCountPolicy(
        max_lines=raw["max_lines"],
        roots=roots,
        extensions=extensions,
        exclude=frozenset(excluded),
    )


def count_physical_lines(contents: bytes) -> int:
    """Count LF, CRLF, and CR terminated lines plus an unterminated final line."""
    if not contents:
        return 0
    count = len(NEWLINE_PATTERN.findall(contents))
    if not contents.endswith((b"\r", b"\n")):
        count += 1
    return count


def tracked_paths(root: Path, policy: LineCountPolicy) -> list[PurePosixPath]:
    """Return tracked repository paths in deterministic policy order."""
    command = [
        "git",
        "-C",
        os.fspath(root),
        "ls-files",
        "-z",
        "--",
        *(path.as_posix() for path in policy.roots),
    ]
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.decode(errors="replace").strip()
        raise LineCountError(f"git ls-files failed: {detail or f'exit {result.returncode}'}")
    paths = {
        PurePosixPath(os.fsdecode(raw_path))
        for raw_path in result.stdout.split(b"\0")
        if raw_path
    }
    return sorted(path for path in paths if policy.includes(path))


def explicit_paths(
    root: Path, policy: LineCountPolicy, values: Sequence[str]
) -> list[PurePosixPath]:
    """Normalize explicit repository paths, ignoring entries outside policy scope."""
    paths: set[PurePosixPath] = set()
    root = root.resolve()
    for value in values:
        configured = Path(value)
        if configured.is_absolute():
            absolute = configured.resolve()
            try:
                relative = absolute.relative_to(root)
            except ValueError as error:
                raise LineCountError(f"explicit path is outside the repository: {value}") from error
            path = PurePosixPath(relative.as_posix())
        else:
            path = _repository_path(value, "file")
        if policy.includes(path):
            paths.add(path)
    return sorted(paths)


def check_paths(
    root: Path, paths: Sequence[PurePosixPath], policy: LineCountPolicy
) -> list[Violation]:
    """Read scoped paths and return sorted violations."""
    violations: list[Violation] = []
    root = root.resolve()
    for path in paths:
        absolute = root / path
        if absolute.is_symlink() or not absolute.is_file():
            raise LineCountError(f"scoped path is not a regular file: {path.as_posix()}")
        try:
            contents = absolute.read_bytes()
        except OSError as error:
            raise LineCountError(f"could not read {path.as_posix()}: {error}") from error
        lines = count_physical_lines(contents)
        if lines > policy.max_lines:
            violations.append(
                Violation(path=path, line_count=lines, max_lines=policy.max_lines)
            )
    return violations


def _annotation_property(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _annotation_message(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def violation_message(violation: Violation, github_annotations: bool) -> str:
    """Render one deterministic local or GitHub Actions diagnostic."""
    path = violation.path.as_posix()
    message = (
        f"{path} has {violation.line_count} physical lines "
        f"(maximum {violation.max_lines})"
    )
    if not github_annotations:
        return message
    return (
        "::error "
        f"file={_annotation_property(path)},"
        f"line={violation.max_lines + 1},"
        f"title={_annotation_property('Code file exceeds line limit')}::"
        f"{_annotation_message(message)}"
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Enforce the maintained-code physical line-count policy."
    )
    parser.add_argument(
        "--policy",
        default=DEFAULT_POLICY,
        help=f"policy path relative to the repository root (default: {DEFAULT_POLICY})",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--files",
        nargs="+",
        metavar="PATH",
        help="check only the listed in-scope repository-relative paths",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="emit GitHub Actions error annotations",
    )
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the line-count check."""
    parsed = _parser().parse_args(arguments)
    root = parsed.root.resolve()
    try:
        policy = load_policy(root, parsed.policy)
        paths = (
            explicit_paths(root, policy, parsed.files)
            if parsed.files is not None
            else tracked_paths(root, policy)
        )
        violations = check_paths(root, paths, policy)
    except LineCountError as error:
        print(f"line-count policy error: {error}", file=sys.stderr)
        return 2

    annotations = parsed.github_annotations or os.environ.get("GITHUB_ACTIONS") == "true"
    for violation in violations:
        print(violation_message(violation, annotations), file=sys.stderr)
    if violations:
        return 1
    print(f"checked {len(paths)} maintained code file(s); maximum {policy.max_lines} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
