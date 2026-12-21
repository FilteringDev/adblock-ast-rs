#!/usr/bin/env python3
"""Inventory cached Git references and compare them with admitted manifests."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

if __package__:
    from .reference_check_common import ManifestError, SourceSpec, OracleSourceSpec
    from .reference_check_manifest import load_manifest, load_oracle_manifest
else:
    from reference_check_common import ManifestError, SourceSpec, OracleSourceSpec
    from reference_check_manifest import load_manifest, load_oracle_manifest


SCHEMA_VERSION = 1
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_REPOSITORIES = 256
MAX_TRAVERSAL_ENTRIES = 1_000_000
MAX_GIT_OUTPUT_BYTES = 256 * 1024
DEFAULT_GIT_TIMEOUT = 30.0
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
DEFAULT_MANIFESTS = (
    Path("tools/reference-sources.toml"),
    Path("tools/regex-oracle-sources.toml"),
    Path("tools/extended-css-oracle-sources.toml"),
)


class ReferenceAuditError(Exception):
    """An invalid input or bounded audit failure."""


@dataclass(frozen=True)
class AuditSubmodule:
    path: str
    repository: str
    checkout: str
    commit: str


@dataclass(frozen=True)
class AuditBlob:
    path: str
    sha: str


@dataclass(frozen=True)
class AuditSource:
    manifest: str
    key: str
    repository: str
    checkout: str
    commit: str
    blobs: tuple[AuditBlob, ...]
    submodules: tuple[AuditSubmodule, ...]


@dataclass(frozen=True)
class _GitResult:
    returncode: int
    stdout: bytes
    reason: str | None


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as error:
        raise ReferenceAuditError("git process could not be stopped") from error


def _bounded_git(
    root: Path,
    arguments: Sequence[str],
    *,
    timeout: float = DEFAULT_GIT_TIMEOUT,
) -> _GitResult:
    try:
        process = subprocess.Popen(
            ["git", "-C", os.fspath(root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, ValueError) as error:
        raise ReferenceAuditError("git command could not be started") from error
    assert process.stdout is not None
    selector = selectors.DefaultSelector()
    output = bytearray()
    reason: str | None = None
    deadline = time.monotonic() + timeout
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = "timeout"
                break
            events = selector.select(min(remaining, 0.2))
            if events:
                chunk = process.stdout.read1(4096)
                if chunk:
                    output.extend(chunk)
                    if len(output) > MAX_GIT_OUTPUT_BYTES:
                        del output[MAX_GIT_OUTPUT_BYTES:]
                        reason = "output_limit"
                        break
                elif process.poll() is not None:
                    break
            elif process.poll() is not None:
                break
        if reason is not None:
            _stop_process(process)
        else:
            try:
                process.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                reason = "timeout"
                _stop_process(process)
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            _stop_process(process)
    return _GitResult(process.returncode or 0, bytes(output), reason)


def _decode(result: _GitResult) -> str | None:
    if result.reason is not None or result.returncode != 0:
        return None
    try:
        value = result.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        return None
    return value


def _git_text(root: Path, *arguments: str) -> str | None:
    return _decode(_bounded_git(root, arguments))


def _normalize_checkout(value: str) -> str | None:
    raw = value.strip()
    if raw.startswith("git@") and ":" in raw:
        host, path = raw[4:].split(":", 1)
    else:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https", "ssh"} or not parsed.hostname:
            return None
        host = parsed.hostname
        path = parsed.path.lstrip("/")
    path = path.removesuffix(".git").strip("/")
    if not host or not path or any(part in {"", ".", ".."} for part in path.split("/")):
        return None
    if any(
        ord(character) < 0x20
        or ord(character) == 0x7F
        or character in "\\?#[ ]"
        for character in f"{host}/{path}"
    ):
        return None
    return f"{host.casefold()}/{path.casefold()}"


def _manifest_label(path: Path, project_root: Path) -> str:
    try:
        return path.resolve().relative_to(project_root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return path.name


def _standard_source(manifest: str, source: SourceSpec) -> AuditSource:
    return AuditSource(
        manifest=manifest,
        key=source.key,
        repository=source.repository,
        checkout=source.url,
        commit=source.commit,
        blobs=tuple(AuditBlob(blob.path, blob.sha) for blob in source.blobs),
        submodules=(),
    )


def _oracle_source(manifest: str, source: OracleSourceSpec) -> AuditSource:
    return AuditSource(
        manifest=manifest,
        key=source.key,
        repository=source.repository,
        checkout=source.checkout,
        commit=source.commit,
        blobs=tuple(AuditBlob(blob.path, blob.sha) for blob in source.blobs),
        submodules=tuple(
            AuditSubmodule(
                path=item.path,
                repository=item.repository,
                checkout=item.checkout,
                commit=item.commit,
            )
            for item in source.submodules
        ),
    )


def _load_sources(
    manifest_paths: Sequence[Path],
    project_root: Path,
) -> tuple[AuditSource, ...]:
    sources: list[AuditSource] = []
    for path in manifest_paths:
        resolved = path if path.is_absolute() else project_root / path
        label = _manifest_label(resolved, project_root)
        try:
            standard = load_manifest(resolved)
        except ManifestError:
            try:
                oracle = load_oracle_manifest(resolved)
            except ManifestError as error:
                raise ReferenceAuditError(f"{label}: invalid manifest") from error
            sources.extend(_oracle_source(label, source) for source in oracle)
        else:
            sources.extend(_standard_source(label, source) for source in standard)
    if len(manifest_paths) != len(set(map(os.fspath, manifest_paths))):
        raise ReferenceAuditError("manifest paths must be unique")
    return tuple(sources)


def _resolved_external_root(value: Path, project_root: Path) -> Path:
    try:
        root = value.expanduser().resolve()
        project = project_root.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise ReferenceAuditError("audit root could not be resolved") from error
    if (
        root == project
        or project in root.parents
        or root in project.parents
        or not root.exists()
        or not root.is_dir()
    ):
        raise ReferenceAuditError("audit root must exist outside the project")
    return root


def _discover_repositories(root: Path) -> tuple[tuple[str, Path], ...]:
    discovered: list[tuple[str, Path]] = []
    traversed = 0

    def onerror(error: OSError) -> None:
        raise ReferenceAuditError("repository traversal could not be completed") from error

    for current, directories, files in os.walk(root, followlinks=False, onerror=onerror):
        traversed += len(directories) + len(files)
        if traversed > MAX_TRAVERSAL_ENTRIES:
            raise ReferenceAuditError("repository traversal exceeded the entry bound")
        directories[:] = [
            name
            for name in directories
            if name != ".git"
            and not (Path(current) / name).is_symlink()
        ]
        git_entry = Path(current) / ".git"
        if git_entry.is_dir() or git_entry.is_file():
            if git_entry.is_symlink():
                raise ReferenceAuditError("nested .git symlink is not allowed")
            relative = Path(current).resolve().relative_to(root).as_posix()
            if relative == ".":
                relative = ""
            discovered.append((relative, Path(current)))
            if len(discovered) > MAX_REPOSITORIES:
                raise ReferenceAuditError("repository count exceeded the bound")
    return tuple(sorted(discovered))


def _blob_state(root: Path, revision: str, blobs: Sequence[AuditBlob]) -> dict[str, Any]:
    exact = 0
    drifted = 0
    unavailable = 0
    items: list[dict[str, Any]] = []
    for blob in blobs:
        actual = _git_text(root, "rev-parse", "--verify", f"{revision}:{blob.path}")
        if actual is None:
            unavailable += 1
            status = "unavailable"
        elif actual == blob.sha:
            exact += 1
            status = "matched"
        else:
            drifted += 1
            status = "drifted"
        items.append(
            {
                "path": blob.path,
                "expected": blob.sha,
                "actual": actual if actual is not None and SHA_PATTERN.fullmatch(actual) else None,
                "status": status,
            }
        )
    return {
        "status": (
            "matched"
            if exact == len(blobs) and not drifted and not unavailable
            else "drifted"
            if drifted
            else "unavailable"
        ),
        "matched": exact,
        "drifted": drifted,
        "unavailable": unavailable,
        "items": items,
    }


def _pin_relation(root: Path, pin: str, head: str) -> str:
    if pin == head:
        return "exact"
    pin_commit = _bounded_git(root, ["cat-file", "-e", f"{pin}^{{commit}}"])
    if pin_commit.reason is not None or pin_commit.returncode != 0:
        return "pin_unavailable"
    pin_to_head = _bounded_git(root, ["merge-base", "--is-ancestor", pin, head])
    if pin_to_head.reason is None and pin_to_head.returncode == 0:
        return "pin_is_ancestor"
    head_to_pin = _bounded_git(root, ["merge-base", "--is-ancestor", head, pin])
    if head_to_pin.reason is None and head_to_pin.returncode == 0:
        return "head_is_ancestor"
    if (
        pin_to_head.reason is None
        and head_to_pin.reason is None
        and pin_to_head.returncode == 1
        and head_to_pin.returncode == 1
    ):
        return "unrelated"
    return "unavailable"


def _direct_matches(
    root: Path,
    identity: str | None,
    head: str | None,
    sources: Sequence[AuditSource],
) -> tuple[dict[str, Any], ...]:
    matches: list[dict[str, Any]] = []
    for source in sources:
        if identity != _normalize_checkout(source.checkout):
            continue
        item: dict[str, Any] = {
            "kind": "source",
            "manifest": source.manifest,
            "key": source.key,
            "pin": source.commit,
            "head_relation": (
                _pin_relation(root, source.commit, head)
                if head is not None
                else "head_unavailable"
            ),
            "selected_blobs_at_pin": _blob_state(root, source.commit, source.blobs),
            "selected_blobs_at_head": (
                _blob_state(root, head, source.blobs)
                if head is not None
                else None
            ),
        }
        matches.append(item)
    return tuple(matches)


def _submodule_matches(
    root: Path,
    head: str | None,
    sources_by_checkout: dict[str, tuple[AuditSource, ...]],
) -> tuple[dict[str, Any], ...]:
    superproject_text = _git_text(root, "rev-parse", "--show-superproject-working-tree")
    if not superproject_text:
        return ()
    try:
        superproject = Path(superproject_text).resolve()
        relative = root.resolve().relative_to(superproject)
    except (OSError, RuntimeError, ValueError):
        return ()
    parent_remote = _git_text(superproject, "remote", "get-url", "origin")
    parent_identity = _normalize_checkout(parent_remote) if parent_remote else None
    if parent_identity not in sources_by_checkout:
        return ()
    relative_posix = relative.as_posix()
    matches: list[dict[str, Any]] = []
    for source in sources_by_checkout[parent_identity]:
        for submodule in source.submodules:
            if submodule.path != relative_posix:
                continue
            matches.append(
                {
                    "kind": "submodule",
                    "manifest": source.manifest,
                    "key": f"{source.key}/{submodule.path}",
                    "pin": submodule.commit,
                    "head_relation": (
                        _pin_relation(root, submodule.commit, head)
                        if head is not None
                        else "head_unavailable"
                    ),
                    "selected_blobs_at_pin": {
                        "status": "not_declared",
                        "matched": 0,
                        "drifted": 0,
                        "unavailable": 0,
                        "items": [],
                    },
                    "selected_blobs_at_head": None,
                }
            )
    return tuple(matches)


def _repository_record(
    root: Path,
    relative: str,
    sources_by_checkout: dict[str, tuple[AuditSource, ...]],
) -> dict[str, Any]:
    top = _git_text(root, "rev-parse", "--show-toplevel")
    try:
        is_top = top is not None and Path(top).resolve() == root.resolve()
    except (OSError, RuntimeError, ValueError):
        is_top = False
    head = _git_text(root, "rev-parse", "--verify", "HEAD^{commit}")
    if head is not None and not SHA_PATTERN.fullmatch(head):
        head = None
    remote_value = _git_text(root, "remote", "get-url", "origin")
    identity = _normalize_checkout(remote_value) if remote_value else None
    status = _bounded_git(root, ["status", "--porcelain=v1", "--untracked-files=all"])
    self_status = _bounded_git(
        root,
        ["status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=all"],
    )
    shallow = _git_text(root, "rev-parse", "--is-shallow-repository")
    sources = (
        sources_by_checkout.get(identity, ())
        if identity is not None
        else ()
    )
    submodules = _submodule_matches(root, head, sources_by_checkout)
    direct = (
        ()
        if submodules
        else _direct_matches(root, identity, head, sources)
    )
    return {
        "path": relative,
        "status": (
            "available"
            if is_top and head is not None and status.reason is None
            else "unavailable"
        ),
        "head": head,
        "remote_repository": identity,
        "dirty": None if status.reason is not None else bool(status.stdout.strip()),
        "self_dirty": (
            None if self_status.reason is not None else bool(self_status.stdout.strip())
        ),
        "shallow": None if shallow not in {"true", "false"} else shallow == "true",
        "manifest_matches": [*direct, *submodules],
    }


def audit(
    root_value: Path,
    manifest_paths: Sequence[Path],
    *,
    project_root: Path,
    label: str = "reference-cache",
) -> dict[str, Any]:
    """Build a bounded aggregate inventory without reading file contents."""

    if (
        not isinstance(label, str)
        or not label
        or len(label.encode("utf-8")) > 128
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in label)
    ):
        raise ReferenceAuditError("label must be bounded printable text")
    root = _resolved_external_root(root_value, project_root)
    sources = _load_sources(manifest_paths, project_root)
    by_checkout: dict[str, list[AuditSource]] = {}
    for source in sources:
        checkout = _normalize_checkout(source.checkout)
        if checkout is None:
            raise ReferenceAuditError(f"{source.manifest}: invalid checkout URL")
        by_checkout.setdefault(checkout, []).append(source)
    sources_by_checkout = {
        checkout: tuple(items) for checkout, items in by_checkout.items()
    }
    records = [
        _repository_record(repo, relative, sources_by_checkout)
        for relative, repo in _discover_repositories(root)
    ]
    matched = sum(bool(record["manifest_matches"]) for record in records)
    dirty = sum(record["dirty"] is True for record in records)
    drifted = sum(
        1
        for record in records
        if any(
            match["head_relation"] != "exact"
            or (
                match["selected_blobs_at_head"] is not None
                and match["selected_blobs_at_head"]["status"] != "matched"
            )
            for match in record["manifest_matches"]
        )
    )
    return {
        "schema": SCHEMA_VERSION,
        "label": label,
        "manifests": sorted({source.manifest for source in sources}),
        "summary": {
            "repositories": len(records),
            "manifest_matched": matched,
            "unmatched": len(records) - matched,
            "dirty": dirty,
            "pin_or_head_drifted": drifted,
        },
        "repositories": records,
    }


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit cached Git references against admitted manifests."
    )
    parser.add_argument("root", type=Path, help="external root containing Git worktrees")
    parser.add_argument(
        "--manifest",
        action="append",
        type=Path,
        default=[],
        help="manifest to include; repeat to select multiple manifests",
    )
    parser.add_argument(
        "--label",
        default="reference-cache",
        help="non-path identifier included in the report",
    )
    parser.add_argument("--report", type=Path, help="write the bounded JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    project_root = _project_root()
    manifest_paths = arguments.manifest or list(DEFAULT_MANIFESTS)
    try:
        report = audit(
            arguments.root,
            manifest_paths,
            project_root=project_root,
            label=arguments.label,
        )
        encoded = (
            json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode("utf-8")
        if len(encoded) > MAX_REPORT_BYTES:
            raise ReferenceAuditError("serialized report exceeded the byte bound")
        if arguments.report is not None:
            report_path = arguments.report
            if report_path.is_symlink():
                raise ReferenceAuditError("report path must not be a symlink")
            try:
                report_path.parent.mkdir(parents=True, exist_ok=True)
                temporary = report_path.with_name(f".{report_path.name}.tmp")
                if temporary.exists() or temporary.is_symlink():
                    raise ReferenceAuditError("temporary report path already exists")
                temporary.write_bytes(encoded)
                os.replace(temporary, report_path)
            except OSError as error:
                raise ReferenceAuditError("report could not be written") from error
        else:
            sys.stdout.buffer.write(encoded)
    except (ManifestError, ReferenceAuditError) as error:
        print(f"reference-audit: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
