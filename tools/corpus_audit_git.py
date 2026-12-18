"""Bounded, read-only Git helpers for local corpus audits."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import selectors
import subprocess
import time
from typing import Sequence

from corpus_audit_common import CorpusAuditError, SHA_PATTERN, Source, Limits, safe_relative


DEFAULT_GIT_TIMEOUT = 30
MAX_GIT_OUTPUT_BYTES = 64 * 1024


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)


def _read_bounded(
    process: subprocess.Popen[bytes], timeout: int, output_limit: int
) -> tuple[bytes, str | None]:
    assert process.stdout is not None
    deadline = time.monotonic() + timeout
    output = bytearray()
    selector = selectors.DefaultSelector()
    reason: str | None = None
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
                    if len(output) > output_limit:
                        del output[output_limit:]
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
    return bytes(output), reason


def _completed(
    command: Sequence[str],
    cwd: Path,
    timeout: int = DEFAULT_GIT_TIMEOUT,
    output_limit: int = MAX_GIT_OUTPUT_BYTES,
) -> tuple[subprocess.CompletedProcess[bytes], str | None]:
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, ValueError) as error:
        raise CorpusAuditError("git command could not be started") from error
    output, reason = _read_bounded(process, timeout, output_limit)
    return subprocess.CompletedProcess(command, process.returncode or 0, output), reason


def git(
    root: Path,
    *arguments: str,
    timeout: int = DEFAULT_GIT_TIMEOUT,
) -> tuple[subprocess.CompletedProcess[bytes], str | None]:
    return _completed(["git", "-C", os.fspath(root), *arguments], root, timeout)


def _decode(output: bytes) -> str | None:
    try:
        value = output.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return None
    return value


def _root_failure(source: Source, diagnostic: str) -> dict[str, object]:
    return {
        "status": "unavailable",
        "diagnostic": diagnostic,
        "head": None,
        "pin": source.pin,
        "selected_path_drift": None,
        "drift_status": "unavailable",
        "root": None,
    }


def _pin_drift(root: Path, source: Source, head: str) -> tuple[bool | None, str]:
    if source.pin is None:
        return None, "not_configured"
    pin_type, reason = git(root, "cat-file", "-e", f"{source.pin}^{{commit}}")
    pin_head, head_reason = git(
        root, "rev-parse", "--verify", f"{source.pin}^{{commit}}"
    )
    if (
        reason is not None
        or head_reason is not None
        or pin_type.returncode != 0
        or pin_head.returncode != 0
        or _decode(pin_head.stdout) != source.pin
    ):
        return None, "pin_unavailable"
    result, diff_reason = git(
        root,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--quiet",
        source.pin,
        head,
        "--",
        *source.paths,
    )
    if diff_reason is not None:
        return None, "diff_unavailable"
    if result.returncode == 0:
        return False, "matched"
    if result.returncode == 1:
        return True, "drifted"
    return None, "diff_unavailable"


def inspect_root(source: Source, value: str | None, project_root: Path) -> dict[str, object]:
    if not value:
        return _root_failure(source, "missing_root")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return _root_failure(source, "invalid_root")
    try:
        root = Path(value).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return _root_failure(source, "invalid_root")
    project = project_root.resolve()
    if (
        not root.exists()
        or not root.is_dir()
        or root == project
        or project in root.parents
        or root in project.parents
    ):
        return _root_failure(source, "invalid_root")
    top, reason = git(root, "rev-parse", "--show-toplevel")
    top_value = _decode(top.stdout)
    if reason is not None or top.returncode != 0 or not top_value:
        return _root_failure(source, "not_git")
    try:
        if Path(top_value).resolve() != root:
            return _root_failure(source, "not_git_root")
    except (OSError, RuntimeError, ValueError):
        return _root_failure(source, "not_git_root")
    inside, reason = git(root, "rev-parse", "--is-inside-work-tree")
    if reason is not None or inside.returncode != 0 or _decode(inside.stdout) != "true":
        return _root_failure(source, "not_git_root")
    sparse = False
    for name in ("core.sparseCheckout", "index.sparse"):
        result, reason = git(root, "config", "--bool", name)
        value = _decode(result.stdout)
        if reason is not None:
            return _root_failure(source, "git_config_unavailable")
        if reason is None and result.returncode == 0 and value == "true":
            sparse = True
    if sparse:
        return _root_failure(source, "sparse_checkout")
    status, reason = git(
        root, "status", "--porcelain=v1", "--untracked-files=all"
    )
    if reason is not None:
        return _root_failure(source, f"git_status_{reason}")
    if status.returncode != 0:
        return _root_failure(source, "git_status_unavailable")
    if status.stdout.strip():
        return _root_failure(source, "root_dirty")
    head_result, head_reason = git(root, "rev-parse", "--verify", "HEAD^{commit}")
    head = _decode(head_result.stdout)
    cat, cat_reason = git(root, "cat-file", "-e", "HEAD^{commit}")
    if (
        head_reason is not None
        or cat_reason is not None
        or head_result.returncode != 0
        or cat.returncode != 0
        or head is None
        or not SHA_PATTERN.fullmatch(head)
    ):
        return _root_failure(source, "head_unavailable")
    drift, drift_status = _pin_drift(root, source, head)
    return {
        "status": "available",
        "diagnostic": None,
        "head": head,
        "pin": source.pin,
        "selected_path_drift": drift,
        "drift_status": drift_status,
        "root": root,
    }


def _stream_paths(
    root: Path, selector: str, limits: Limits
) -> tuple[list[tuple[str, str]], int, bool, dict[str, int]]:
    if limits.max_work_entries <= 0:
        return [], 0, True, {"work_limit": 1}
    try:
        process = subprocess.Popen(
            [
                "git",
                "-C",
                os.fspath(root),
                "ls-files",
                "-v",
                "-z",
                "--cached",
                "--",
                selector,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, ValueError) as error:
        raise CorpusAuditError("git could not enumerate selected paths") from error
    assert process.stdout is not None
    selector_events = selectors.DefaultSelector()
    deadline = time.monotonic() + limits.worker_timeout
    buffer = bytearray()
    records: list[tuple[str, str]] = []
    diagnostics: dict[str, int] = {}
    consumed = 0
    truncated = False
    try:
        selector_events.register(process.stdout, selectors.EVENT_READ)
        while consumed < limits.max_work_entries:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                diagnostics["stream_timeout"] = 1
                truncated = True
                break
            events = selector_events.select(min(remaining, 0.2))
            if not events:
                if process.poll() is not None:
                    break
                continue
            chunk = process.stdout.read1(4096)
            if not chunk and process.poll() is not None:
                break
            buffer.extend(chunk)
            if len(buffer) > 16 * 1024:
                diagnostics["stream_buffer_limit"] = 1
                truncated = True
                break
            while b"\0" in buffer:
                raw, _, remainder = buffer.partition(b"\0")
                buffer = bytearray(remainder)
                consumed += 1
                if len(raw) < 3 or raw[1:2] != b" ":
                    diagnostics["invalid_path"] = diagnostics.get("invalid_path", 0) + 1
                    continue
                tag_bytes, raw_path = raw[:1], raw[2:]
                try:
                    tag = tag_bytes.decode("ascii")
                    value = raw_path.decode("utf-8", errors="strict")
                    relative = safe_relative(value, "selected path")
                except (UnicodeDecodeError, CorpusAuditError):
                    diagnostics["invalid_path"] = diagnostics.get("invalid_path", 0) + 1
                    continue
                records.append((tag, relative))
                if consumed >= limits.max_work_entries:
                    diagnostics["work_limit"] = 1
                    truncated = True
                    break
        if buffer and not truncated:
            diagnostics["unterminated_path"] = 1
            truncated = True
        if process.poll() is None and truncated:
            _stop_process(process)
        elif process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                diagnostics["stream_timeout"] = 1
                truncated = True
                _stop_process(process)
            else:
                try:
                    process.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    diagnostics["stream_timeout"] = 1
                    truncated = True
                    _stop_process(process)
        if process.returncode not in (0, None):
            diagnostics["git_listing_failed"] = 1
            truncated = True
    finally:
        selector_events.close()
        process.stdout.close()
        if process.poll() is None:
            _stop_process(process)
    return records, consumed, truncated, diagnostics


def select_files(
    root: Path, source: Source, limits: Limits
) -> tuple[list[str], int, bool, dict[str, int]]:
    if limits.max_files <= 0:
        return [], 0, True, {"file_limit": 1}
    if limits.max_work_entries <= 0:
        return [], 0, True, {"work_limit": 1}
    seen: set[str] = set()
    diagnostics: dict[str, int] = {}
    work = 0
    truncated = False
    buckets: list[list[str]] = []
    selector_count = len(source.paths)
    base_work = limits.max_work_entries // selector_count
    extra_work = limits.max_work_entries % selector_count
    for selector_index, selector_path in enumerate(source.paths):
        selector_work = min(
            base_work + int(selector_index < extra_work),
            limits.max_work_entries - work,
        )
        if selector_work <= 0:
            buckets.append([])
            diagnostics["selector_work_limit"] = (
                diagnostics.get("selector_work_limit", 0) + 1
            )
            truncated = True
            continue
        records, consumed, selector_truncated, stream_diagnostics = _stream_paths(
            root,
            selector_path,
            replace_limit(limits, selector_work),
        )
        work += consumed
        truncated |= selector_truncated
        merge_diagnostics(diagnostics, stream_diagnostics)
        bucket: list[str] = []
        for tag, relative in records:
            if relative in seen:
                continue
            suffix = PurePosixPath(relative).suffix
            if suffix not in source.suffixes:
                continue
            if tag == "S" or tag.islower():
                key = "skip_worktree" if tag == "S" else "assume_unchanged"
                diagnostics[key] = diagnostics.get(key, 0) + 1
                truncated = True
                continue
            path = root.joinpath(*PurePosixPath(relative).parts)
            try:
                resolved = path.resolve()
            except (OSError, RuntimeError, ValueError):
                diagnostics["invalid_candidate"] = diagnostics.get("invalid_candidate", 0) + 1
                truncated = True
                continue
            if root not in resolved.parents:
                diagnostics["candidate_escape"] = diagnostics.get("candidate_escape", 0) + 1
                truncated = True
                continue
            if path.is_symlink():
                diagnostics["symlink_candidate"] = diagnostics.get("symlink_candidate", 0) + 1
                truncated = True
                continue
            if not resolved.is_file():
                diagnostics["missing_candidate"] = diagnostics.get("missing_candidate", 0) + 1
                truncated = True
                continue
            seen.add(relative)
            bucket.append(relative)
        buckets.append(bucket)
    selected: list[str] = []
    offsets = [0] * selector_count
    while len(selected) < limits.max_files:
        advanced = False
        for selector_index, bucket in enumerate(buckets):
            offset = offsets[selector_index]
            if offset >= len(bucket):
                continue
            selected.append(bucket[offset])
            offsets[selector_index] += 1
            advanced = True
            if len(selected) >= limits.max_files:
                diagnostics["file_limit"] = 1
                truncated = True
                break
        if not advanced:
            break
    if any(offset < len(bucket) for offset, bucket in zip(offsets, buckets)):
        diagnostics["file_limit"] = 1
        truncated = True
    return selected, work, truncated, diagnostics


def replace_limit(limits: Limits, max_work_entries: int) -> Limits:
    return Limits(
        max_files=limits.max_files,
        max_file_bytes=limits.max_file_bytes,
        max_total_bytes=limits.max_total_bytes,
        max_file_lines=limits.max_file_lines,
        max_total_lines=limits.max_total_lines,
        max_work_entries=max_work_entries,
        worker_timeout=limits.worker_timeout,
        max_report_bytes=limits.max_report_bytes,
    )


def merge_diagnostics(target: dict[str, int], source: dict[str, int]) -> None:
    for key, value in source.items():
        target[key] = target.get(key, 0) + value
