#!/usr/bin/env python3
"""Inventory cached Git references and compare them with admitted manifests."""
from __future__ import annotations
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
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
MAX_GIT_TREE_OUTPUT_BYTES = 128 * 1024 * 1024
MAX_GIT_TREE_ENTRIES = 1_000_000
MAX_GITLINKS = 16_384
MAX_ALTERNATES_BYTES = 256 * 1024
MAX_METADATA_ENTRIES = 250_000
DEFAULT_GIT_TIMEOUT = 30.0
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
DEFAULT_MANIFESTS = (
    Path("tools/reference-sources.toml"),
    Path("tools/regex-oracle-sources.toml"),
    Path("tools/extended-css-oracle-sources.toml"),
)
class ReferenceAuditError(Exception): """An invalid input or bounded audit failure."""
@dataclass(frozen=True)
class AuditSubmodule: path: str; repository: str; checkout: str; commit: str
@dataclass(frozen=True)
class AuditBlob: path: str; sha: str
@dataclass(frozen=True)
class AuditSource:
    manifest: str; key: str; repository: str; checkout: str; commit: str
    blobs: tuple[AuditBlob, ...]; submodules: tuple[AuditSubmodule, ...]
@dataclass(frozen=True)
class _GitResult: returncode: int; stdout: bytes; reason: str | None
@dataclass(frozen=True)
class _Repository: relative: str; root: Path
@dataclass
class _GitInventory: output_bytes: int = 0; entries: int = 0; gitlinks: int = 0
@dataclass(frozen=True)
class _Gitlink:
    parent_relative: str; parent_sources: tuple[AuditSource, ...]
    path: str; commit: str; repository: str | None
def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as error:
        raise ReferenceAuditError("git process could not be stopped") from error
def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for name in tuple(environment):
        if name.startswith("GIT_"):
            environment.pop(name)
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_GRAFT_FILE=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
                       GIT_TERMINAL_PROMPT="0")
    return environment
def _git_process(root: Path, arguments: Sequence[str]) -> subprocess.Popen[bytes]:
    command = ["git", "-c", "safe.bareRepository=all",
               "-c", "core.fsmonitor=false", "-C", os.fspath(root), *arguments]
    return subprocess.Popen(command, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=_git_environment())
def _bounded_git(
    root: Path,
    arguments: Sequence[str],
    *,
    timeout: float = DEFAULT_GIT_TIMEOUT,
) -> _GitResult:
    try:
        process = _git_process(root, arguments)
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
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return None
    return value
def _git_text(root: Path, *arguments: str) -> str | None: return _decode(_bounded_git(root, arguments))
def _gitlinks(
    root: Path, inventory: _GitInventory,
) -> tuple[tuple[tuple[str, str], ...], bool]:
    try:
        process = _git_process(
            root,
            ["ls-tree", "-r", "-z", "--full-tree", "HEAD"],
        )
    except (OSError, ValueError) as error:
        raise ReferenceAuditError("git command could not be started") from error
    assert process.stdout is not None
    selector = selectors.DefaultSelector()
    pending = bytearray()
    links: list[tuple[str, str]] = []
    reason: str | None = None
    deadline = time.monotonic() + DEFAULT_GIT_TIMEOUT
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
                    inventory.output_bytes += len(chunk)
                    pending.extend(chunk)
                    if inventory.output_bytes > MAX_GIT_TREE_OUTPUT_BYTES:
                        reason = "output_limit"
                        break
                    while b"\0" in pending:
                        raw, _, remainder = pending.partition(b"\0")
                        pending = bytearray(remainder)
                        inventory.entries += 1
                        if inventory.entries > MAX_GIT_TREE_ENTRIES:
                            reason = "entry_limit"
                            break
                        if not raw.startswith(b"160000 commit "):
                            continue
                        metadata, separator, path_bytes = raw.partition(b"\t")
                        fields = metadata.split(b" ")
                        if separator != b"\t" or len(fields) != 3:
                            raise ReferenceAuditError("git returned an invalid tree record")
                        try:
                            commit = fields[2].decode("ascii", errors="strict")
                            path = path_bytes.decode("utf-8", errors="strict")
                        except UnicodeDecodeError as error:
                            raise ReferenceAuditError(
                                "git returned a non-UTF-8 Gitlink"
                            ) from error
                        if not SHA_PATTERN.fullmatch(commit):
                            raise ReferenceAuditError("git returned an invalid Gitlink")
                        inventory.gitlinks += 1
                        if inventory.gitlinks > MAX_GITLINKS:
                            raise ReferenceAuditError(
                                "Gitlink inventory exceeded the aggregate link bound"
                            )
                        links.append((path, commit))
                    if reason is not None:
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
    if reason is not None:
        raise ReferenceAuditError("Gitlink inventory exceeded a bound")
    if pending:
        raise ReferenceAuditError("git returned an unterminated tree record")
    return tuple(links), process.returncode == 0
def _committed_gitmodules(root: Path) -> dict[str, str]:
    result = _bounded_git(
        root,
        [
            "config",
            "-z",
            "--blob",
            "HEAD:.gitmodules",
            "--get-regexp",
            r"^submodule\..*\.(path|url)$",
        ],
    )
    if result.returncode == 1 and result.stdout == b"":
        return {}
    if result.reason is not None or result.returncode != 0:
        return {}
    entries: dict[str, dict[str, str]] = {}
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        key_bytes, separator, value_bytes = raw.partition(b"\n")
        if not separator:
            continue
        try:
            key = key_bytes.decode("utf-8", errors="strict")
            value = value_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        if key.endswith(".path"):
            entries.setdefault(key.removesuffix(".path"), {})["path"] = value
        elif key.endswith(".url"):
            entries.setdefault(key.removesuffix(".url"), {})["url"] = value
    repositories: dict[str, str] = {}
    for values in entries.values():
        path = values.get("path")
        url = values.get("url")
        if path is not None and url is not None:
            checkout = _normalize_checkout(url)
            if checkout is not None:
                repositories[path] = checkout
    return repositories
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
def _contained(path: Path, root: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ReferenceAuditError("Git metadata could not be resolved") from error
    if resolved != root and root not in resolved.parents:
        raise ReferenceAuditError("Git metadata must remain inside the audit root")
    return resolved
def _git_path_file(path: Path, root: Path) -> Path:
    try:
        value = _contained(path, root).read_bytes()
        text = value.decode("utf-8", errors="strict").removesuffix("\n")
    except (OSError, UnicodeDecodeError) as error:
        raise ReferenceAuditError("Git path metadata could not be read") from error
    if len(value) > 4096 or not text or any(c in text for c in "\n\r\0"):
        raise ReferenceAuditError("Git path metadata is invalid")
    return Path(text)
def _validate_tree(path: Path, root: Path, seen: set[Path], counter: list[int]) -> None:
    pending = [_contained(path, root)]
    while pending:
        current = _contained(pending.pop(), root)
        if current in seen:
            continue
        seen.add(current)
        counter[0] += 1
        if counter[0] > MAX_METADATA_ENTRIES:
            raise ReferenceAuditError("Git metadata exceeded the entry bound")
        if not current.is_dir():
            continue
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    counter[0] += 1
                    if counter[0] > MAX_METADATA_ENTRIES:
                        raise ReferenceAuditError("Git metadata exceeded the entry bound")
                    pending.append(_contained(Path(entry.path), root))
        except OSError as error:
            raise ReferenceAuditError("Git metadata could not be traversed") from error
def _config_paths(config: Path, base: Path, root: Path) -> None:
    if not config.exists() and not config.is_symlink(): return
    try:
        value = _contained(config, root).read_bytes()
        text = value.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as error:
        raise ReferenceAuditError("Git config could not be validated") from error
    if len(value) > MAX_GIT_OUTPUT_BYTES:
        raise ReferenceAuditError("Git config exceeded its byte bound")
    if any(
        line.lstrip().startswith(("#", ";"))
        or line.rstrip().endswith("\\")
        or "#" in line
        or ";" in line
        for line in text.splitlines()
    ):
        raise ReferenceAuditError("Git config contains unsupported syntax")
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            match = re.match(r"\[\s*([A-Za-z0-9_.-]+)", stripped)
            section = match.group(1).casefold() if match else ""
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:=\s*(.*))?", stripped)
        if not match:
            continue
        key, raw = match.group(1).casefold(), (match.group(2) or "").strip()
        if section.startswith("include"):
            raise ReferenceAuditError("Git config includes are not allowed")
        if section != "core" or key != "worktree":
            continue
        if raw.startswith('"'):
            try:
                decoded = json.loads(raw)
            except (json.JSONDecodeError, ValueError) as error:
                raise ReferenceAuditError("Git core.worktree is invalid") from error
            raw = decoded if isinstance(decoded, str) else ""
        if not raw or "\0" in raw:
            raise ReferenceAuditError("Git core.worktree is invalid")
        if raw.startswith("~") or "%(" in raw or "\\" in raw:
            raise ReferenceAuditError("Git core.worktree expansion is not supported")
        _contained(Path(raw) if Path(raw).is_absolute() else base / raw, root)
def _validate_repository_layout(
    repository: Path, root: Path,
    *,
    bare: bool,
    seen: set[Path],
    counter: list[int],
) -> None:
    if bare:
        git_directory = repository
    else:
        dot_git = repository / ".git"
        if dot_git.is_dir():
            git_directory = dot_git
        else:
            git_file = _git_path_file(dot_git, root).as_posix()
            if not git_file.startswith("gitdir: "):
                raise ReferenceAuditError("Git file is invalid")
            git_directory = repository / git_file.removeprefix("gitdir: ")
    git_directory = _contained(git_directory, root)
    common_file = git_directory / "commondir"
    common = (
        git_directory / _git_path_file(common_file, root)
        if common_file.exists() or common_file.is_symlink()
        else git_directory
    )
    common = _contained(common, root)
    _contained(repository, root)
    for path in (git_directory, common, common / "objects"):
        _validate_tree(path, root, seen, counter)
    for config in (common / "config", git_directory / "config.worktree"):
        _config_paths(config, git_directory, root)
    worktrees = common / "worktrees"
    if worktrees.exists():
        for entry in worktrees.iterdir():
            pointer = entry / "gitdir"
            if pointer.exists() or pointer.is_symlink():
                gitfile = _git_path_file(pointer, root)
                _contained(gitfile if gitfile.is_absolute() else entry / gitfile, root)
    pending = [_contained(common / "objects", root)]
    alternate_seen: set[Path] = set()
    alternate_bytes = 0
    while pending:
        objects = pending.pop()
        if objects in alternate_seen:
            continue
        alternate_seen.add(objects)
        alternate_file = objects / "info" / "alternates"
        if not alternate_file.exists() and not alternate_file.is_symlink():
            continue
        alternate_file = _contained(alternate_file, root)
        try:
            data = alternate_file.read_bytes()
            lines = data.decode("utf-8", errors="strict").splitlines()
        except (OSError, UnicodeDecodeError) as error:
            raise ReferenceAuditError("Git alternates could not be read") from error
        alternate_bytes += len(data)
        if alternate_bytes > MAX_ALTERNATES_BYTES:
            raise ReferenceAuditError("Git alternates exceeded their bound")
        for line in lines:
            if not line or "\0" in line:
                raise ReferenceAuditError("Git alternates are invalid")
            alternate = objects / line
            alternate = _contained(alternate, root)
            _validate_tree(alternate, root, seen, counter)
            pending.append(alternate)
def _discover_repositories(root: Path) -> tuple[_Repository, ...]:
    discovered: list[_Repository] = []
    traversed = 0
    metadata_seen: set[Path] = set()
    metadata_counter = [0]
    def onerror(error: OSError) -> None:
        raise ReferenceAuditError("repository traversal could not be completed") from error
    for current, directories, files in os.walk(root, followlinks=False, onerror=onerror):
        traversed += len(directories) + len(files)
        if traversed > MAX_TRAVERSAL_ENTRIES:
            raise ReferenceAuditError("repository traversal exceeded the entry bound")
        directories[:] = [
            name for name in directories
            if name != ".git" and not (Path(current) / name).is_symlink()
        ]
        git_entry = Path(current) / ".git"
        current_path = Path(current)
        is_bare_candidate = ((current_path / "HEAD").is_file()
                             and (current_path / "objects").exists()
                             and ((current_path / "refs").is_dir()
                                  or (current_path / "packed-refs").is_file()))
        is_repository = git_entry.is_dir() or git_entry.is_file()
        if is_repository and git_entry.is_symlink():
            raise ReferenceAuditError("nested .git symlink is not allowed")
        if is_bare_candidate:
            directories[:] = []
        if is_repository or is_bare_candidate:
            relative = Path(current).resolve().relative_to(root).as_posix()
            if relative == ".":
                relative = ""
            _validate_repository_layout(
                Path(current),
                root,
                bare=is_bare_candidate and not is_repository,
                seen=metadata_seen,
                counter=metadata_counter,
            )
            discovered.append(_Repository(relative, Path(current)))
            if len(discovered) > MAX_REPOSITORIES:
                raise ReferenceAuditError("repository count exceeded the bound")
    return tuple(sorted(discovered, key=lambda item: item.relative))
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
def _matching_sources(
    root: Path, identity: str | None,
    sources: Sequence[AuditSource],
) -> tuple[AuditSource, ...]:
    matching: list[AuditSource] = []
    for source in sources:
        object_result = None
        if identity != _normalize_checkout(source.checkout):
            object_result = _bounded_git(
                root,
                ["cat-file", "-e", f"{source.commit}^{{commit}}"],
            )
        if identity == _normalize_checkout(source.checkout) or (
            object_result is not None
            and object_result.reason is None
            and object_result.returncode == 0
        ):
            matching.append(source)
    return tuple(matching)
def _direct_matches(
    root: Path | None, head: str | None,
    sources: Sequence[AuditSource],
) -> tuple[dict[str, Any], ...]:
    matches: list[dict[str, Any]] = []
    for source in sources:
        item: dict[str, Any] = {
            "kind": "source",
            "manifest": source.manifest,
            "key": source.key,
            "pin": source.commit,
            "head_relation": (
                _pin_relation(root, source.commit, head)
                if root is not None and head is not None
                else "head_unavailable"
            ),
            "selected_blobs_at_pin": (
                _blob_state(root, source.commit, source.blobs)
                if root is not None
                else {
                    "status": "unavailable",
                    "matched": 0,
                    "drifted": 0,
                    "unavailable": len(source.blobs),
                    "items": [
                        {
                            "path": blob.path,
                            "expected": blob.sha,
                            "actual": None,
                            "status": "unavailable",
                        }
                        for blob in source.blobs
                    ],
                }
            ),
            "selected_blobs_at_head": (
                _blob_state(root, head, source.blobs)
                if root is not None and head is not None
                else None
            ),
        }
        matches.append(item)
    return tuple(matches)
def _submodule_matches(
    root: Path | None, head: str | None,
    gitlink: _Gitlink,
) -> tuple[dict[str, Any], ...]:
    matches: list[dict[str, Any]] = []
    for source in gitlink.parent_sources:
        for submodule in source.submodules:
            if submodule.path != gitlink.path:
                continue
            matches.append(
                {
                    "kind": "submodule",
                    "manifest": source.manifest,
                    "key": f"{source.key}/{submodule.path}",
                    "pin": submodule.commit,
                    "head_relation": (
                        _pin_relation(root, submodule.commit, head)
                        if root is not None and head is not None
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
    all_sources: Sequence[AuditSource],
    gitlink: _Gitlink | None,
) -> dict[str, Any]:
    bare = _git_text(root, "rev-parse", "--is-bare-repository") == "true"
    bare_gitlink = bare and gitlink is not None
    top = _git_text(root, "rev-parse", "--show-toplevel")
    try:
        is_top = bare or (
            top is not None and Path(top).resolve() == root.resolve()
        )
    except (OSError, RuntimeError, ValueError):
        is_top = False
    head = _git_text(root, "rev-parse", "--verify", "HEAD^{commit}")
    if head is not None and not SHA_PATTERN.fullmatch(head):
        head = None
    remote_value = _git_text(root, "remote", "get-url", "origin")
    identity = _normalize_checkout(remote_value) if remote_value else None
    status = (
        None
        if bare
        else _bounded_git(
            root,
            ["status", "--porcelain=v1", "--untracked-files=all"],
        )
    )
    self_status = (
        None
        if bare
        else _bounded_git(
            root,
            [
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--ignore-submodules=all",
            ],
        )
    )
    status_ok = status is not None and status.reason is None and status.returncode == 0
    self_status_ok = (
        self_status is not None
        and self_status.reason is None
        and self_status.returncode == 0
    )
    shallow = _git_text(root, "rev-parse", "--is-shallow-repository")
    sources = _matching_sources(root, identity, all_sources)
    submodules = (
        _submodule_matches(None if bare_gitlink else root, head, gitlink)
        if gitlink
        else ()
    )
    direct = () if submodules else _direct_matches(root, head, sources)
    gitlink_record = (
        {
            "parent": gitlink.parent_relative,
            "path": gitlink.path,
            "commit": gitlink.commit,
            "repository": gitlink.repository,
            "checkout_relation": (
                _pin_relation(root, gitlink.commit, head)
                if not bare_gitlink and head is not None
                else "checkout_unavailable"
            ),
        }
        if gitlink
        else None
    )
    return {
        "path": relative,
        "kind": (
            "gitlink_bare"
            if bare_gitlink
            else "gitlink"
            if gitlink
            else "bare"
            if bare
            else "worktree"
        ),
        "status": (
            "available"
            if not bare_gitlink
            and is_top
            and head is not None
            and (bare or status_ok)
            else "unavailable"
        ),
        "head": head,
        "remote_repository": identity,
        "dirty": (
            None
            if not status_ok
            else bool(status.stdout.strip())
        ),
        "self_dirty": (
            None
            if not self_status_ok
            else bool(self_status.stdout.strip())
        ),
        "shallow": None if shallow not in {"true", "false"} else shallow == "true",
        "manifest_matches": [*direct, *submodules],
        "gitlink": gitlink_record,
    }
def _declared_gitlink_record(relative: str, gitlink: _Gitlink) -> dict[str, Any]:
    matches = _submodule_matches(None, None, gitlink)
    return {
        "path": relative,
        "kind": "gitlink",
        "status": "unavailable",
        "head": None,
        "remote_repository": gitlink.repository,
        "dirty": None,
        "self_dirty": None,
        "shallow": None,
        "manifest_matches": list(matches),
        "gitlinks_complete": False,
        "gitlink": {
            "parent": gitlink.parent_relative,
            "path": gitlink.path,
            "commit": gitlink.commit,
            "repository": gitlink.repository,
            "checkout_relation": "checkout_unavailable",
        },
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
    for source in sources:
        checkout = _normalize_checkout(source.checkout)
        if checkout is None:
            raise ReferenceAuditError(f"{source.manifest}: invalid checkout URL")
    repositories = _discover_repositories(root)
    repositories_by_path = {item.relative: item for item in repositories}
    gitlinks: dict[str, _Gitlink] = {}
    gitlink_inventory: dict[str, bool] = {}
    inventory = _GitInventory()
    for repository in repositories:
        remote = _git_text(repository.root, "remote", "get-url", "origin")
        identity = _normalize_checkout(remote) if remote else None
        parent_sources = _matching_sources(repository.root, identity, sources)
        module_repositories = _committed_gitmodules(repository.root)
        head = _git_text(
            repository.root,
            "rev-parse",
            "--verify",
            "HEAD^{commit}",
        )
        if head is None:
            committed_links = ()
            gitlink_inventory[repository.relative] = False
        else:
            committed_links, complete = _gitlinks(repository.root, inventory)
            gitlink_inventory[repository.relative] = complete
        for path, commit in committed_links:
            pure = PurePosixPath(path)
            if (
                pure.is_absolute()
                or ".." in pure.parts
                or not pure.parts
                or "\\" in path
                or any(ord(character) < 0x20 or ord(character) == 0x7F for character in path)
            ):
                raise ReferenceAuditError("Gitlink path is not repository-relative")
            relative = (
                pure
                if not repository.relative
                else PurePosixPath(repository.relative) / pure
            ).as_posix()
            if relative in gitlinks:
                raise ReferenceAuditError("multiple repositories declare the same Gitlink")
            gitlinks[relative] = _Gitlink(
                parent_relative=repository.relative,
                parent_sources=parent_sources,
                path=path,
                commit=commit,
                repository=module_repositories.get(path),
            )
    records = [
        _repository_record(
            repository.root,
            repository.relative,
            sources,
            gitlinks.get(repository.relative),
        )
        for repository in repositories
    ]
    for record in records:
        record["gitlinks_complete"] = gitlink_inventory.get(
            record["path"],
            record["gitlink"] is not None,
        )
    records.extend(
        _declared_gitlink_record(relative, gitlink)
        for relative, gitlink in gitlinks.items()
        if relative not in repositories_by_path
    )
    records.sort(key=lambda item: item["path"])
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
            "gitlinks": len(gitlinks),
            "gitlink_checkouts": sum(
                record["kind"] == "gitlink" and record["head"] is not None
                for record in records
            ),
            "gitlink_inventory_incomplete": sum(
                not complete for complete in gitlink_inventory.values()
            ),
        },
        "repositories": records,
    }
def _project_root() -> Path: return Path(__file__).resolve().parents[1]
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
