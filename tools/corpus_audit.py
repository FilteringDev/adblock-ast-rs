#!/usr/bin/env python3
"""Bounded, local-only conformance audit for optional filter-list corpora."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Mapping, Sequence

from corpus_audit_git import inspect_root as _inspect_root, select_files
from corpus_audit_common import (
    CorpusAuditError,
    DEFAULT_MANIFEST,
    Limits,
    Source,
    load_manifest,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKER_MANIFEST = Path("tools/corpus-audit-worker/Cargo.toml")
WORKER_TARGET = PROJECT_ROOT / "target" / "corpus-audit-worker"
ROOT_OPTIONS = {
    "adguard-filters": "adguard_filters_root",
    "uassets": "uassets_root",
    "easylist": "easylist_root",
    "brave-lists": "brave_lists_root",
}




def inspect_root(source: Source, value: str | None) -> dict[str, object]:
    return _inspect_root(source, value, PROJECT_ROOT)


class Worker:
    def __init__(self) -> None:
        self.executable: Path | None = None
        self.available = True

    def build(self, timeout: int) -> Path | None:
        if self.executable is not None:
            return self.executable
        if not self.available:
            return None
        environment = os.environ.copy()
        environment["CARGO_TARGET_DIR"] = os.fspath(WORKER_TARGET)
        try:
            result = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--quiet",
                    "--locked",
                    "--manifest-path",
                    os.fspath(PROJECT_ROOT / WORKER_MANIFEST),
                ],
                cwd=PROJECT_ROOT,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=timeout,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.available = False
            return None
        executable = WORKER_TARGET / "debug" / (
            "adblock-ast-corpus-audit-worker.exe"
            if os.name == "nt"
            else "adblock-ast-corpus-audit-worker"
        )
        if result.returncode != 0 or not executable.is_file():
            self.available = False
            return None
        self.executable = executable
        return executable

    def run(
        self,
        file_path: Path,
        source: Source,
        mode: str,
        limits: Limits,
        remaining_lines: int,
    ) -> dict[str, object]:
        executable = self.build(limits.worker_timeout)
        if executable is None:
            return _worker_failure("worker_build_failed", mode)
        try:
            result = subprocess.run(
                [
                    os.fspath(executable),
                    "--file",
                    os.fspath(file_path),
                    "--mode",
                    mode,
                    "--platform",
                    source.platform,
                    "--max-bytes",
                    str(limits.max_file_bytes),
                    "--max-lines",
                    str(min(limits.max_file_lines, remaining_lines)),
                ],
                cwd=PROJECT_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=limits.worker_timeout,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return _worker_failure("worker_unavailable", mode)
        if result.returncode != 0 or len(result.stdout) > 64 * 1024:
            return _worker_failure("worker_failed", mode)
        try:
            report = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _worker_failure("worker_output_invalid", mode)
        if not _valid_worker_report(report):
            return _worker_failure("worker_output_invalid", mode)
        return report


def _worker_failure(diagnostic: str, mode: str = "tolerant") -> dict[str, object]:
    return {
        "category": "unsupported",
        "parser_mode": mode,
        "round_trip_exact": None,
        "line_endings": {"crlf": 0, "lf": 0, "cr": 0},
        "counts": {
            "rules": 0,
            "empty": 0,
            "invalid": 0,
            "raw": 0,
            "cosmetic": 0,
            "comment": 0,
            "network": 0,
            "validation_errors": 0,
            "validation_warnings": 0,
        },
        "diagnostics": {diagnostic: 1},
        "panic_count": 0,
        "work": {"bytes": 0, "lines": 0},
    }


def _valid_worker_report(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    fields = {
        "category",
        "parser_mode",
        "round_trip_exact",
        "line_endings",
        "counts",
        "diagnostics",
        "panic_count",
        "work",
    }
    if set(value) != fields or value["category"] not in {
        "accepted",
        "rejected",
        "unsupported",
    }:
        return False
    if value["parser_mode"] not in {"strict", "tolerant"}:
        return False
    if value["round_trip_exact"] not in {None, True, False}:
        return False
    for mapping_name in ("line_endings", "counts", "work"):
        mapping = value[mapping_name]
        if not isinstance(mapping, dict) or not all(
            type(item) is int and item >= 0 for item in mapping.values()
        ):
            return False
    diagnostics = value["diagnostics"]
    if not isinstance(diagnostics, dict) or len(diagnostics) > 32:
        return False
    if not all(
        isinstance(key, str)
        and 1 <= len(key) <= 80
        and re.fullmatch(r"[A-Za-z0-9_.-]+", key)
        and type(count) is int
        and 0 <= count <= 1_000_000
        for key, count in diagnostics.items()
    ):
        return False
    return type(value["panic_count"]) is int and 0 <= value["panic_count"] <= 1


def _root_value(
    source: Source,
    roots: Mapping[str, str | Path] | None,
    environment: Mapping[str, str],
) -> str | None:
    explicit = None if roots is None else roots.get(source.key)
    if explicit is not None:
        return os.fspath(explicit)
    return environment.get(source.environment)


def _aggregate_file_reports(files: list[dict[str, object]]) -> dict[str, object]:
    summary: dict[str, object] = {
        "files_completed": len(files),
        "accepted": 0,
        "rejected": 0,
        "unsupported": 0,
        "panic_count": 0,
        "round_trip_exact": 0,
        "bytes": 0,
        "lines": 0,
        "rules": 0,
        "invalid_rules": 0,
    }
    diagnostics: dict[str, int] = {}
    for record in files:
        category = str(record["category"])
        summary[category] = int(summary[category]) + 1
        summary["panic_count"] = int(summary["panic_count"]) + int(record["panic_count"])
        if record["round_trip_exact"] is True:
            summary["round_trip_exact"] = int(summary["round_trip_exact"]) + 1
        work = record["work"]
        counts = record["counts"]
        assert isinstance(work, dict) and isinstance(counts, dict)
        summary["bytes"] = int(summary["bytes"]) + int(work["bytes"])
        summary["lines"] = int(summary["lines"]) + int(work["lines"])
        summary["rules"] = int(summary["rules"]) + int(counts["rules"])
        summary["invalid_rules"] = (
            int(summary["invalid_rules"]) + int(counts["invalid"])
        )
        for key, count in record["diagnostics"].items():
            diagnostics[key] = diagnostics.get(key, 0) + int(count)
    summary["diagnostics"] = diagnostics
    return summary


def audit_report(
    sources: Sequence[Source],
    *,
    roots: Mapping[str, str | Path] | None = None,
    environment: Mapping[str, str] | None = None,
    mode: str = "tolerant",
    limits: Limits = Limits(),
) -> dict[str, object]:
    env = os.environ if environment is None else environment
    worker = Worker()
    reports: list[dict[str, object]] = []
    source_count = len(sources)
    global_limits = {
        "max_files": limits.max_files * source_count,
        "max_total_bytes": limits.max_total_bytes * source_count,
        "max_total_lines": limits.max_total_lines * source_count,
        "max_work_entries": limits.max_work_entries * source_count,
    }
    global_files = 0
    global_bytes = 0
    global_lines = 0
    global_work_entries = 0
    for source in sources:
        inspection = inspect_root(source, _root_value(source, roots, env))
        base: dict[str, object] = {
            "corpus": source.key,
            "repository": source.repository,
            "environment": source.environment,
            "head": inspection["head"],
            "pin": inspection["pin"],
            "selected_path_drift": inspection["selected_path_drift"],
            "drift_status": inspection["drift_status"],
            "status": inspection["status"],
            "diagnostic": inspection["diagnostic"],
            "selected_files": [],
        }
        if inspection["status"] != "available":
            base["summary"] = _aggregate_file_reports([])
            reports.append(base)
            continue
        root = inspection["root"]
        assert isinstance(root, Path)
        selection_limits = replace(
            limits,
            max_files=min(
                limits.max_files,
                global_limits["max_files"] - global_files,
            ),
            max_work_entries=min(
                limits.max_work_entries,
                global_limits["max_work_entries"] - global_work_entries,
            ),
        )
        selected, work_entries, selection_truncated, selection_diagnostics = select_files(
            root, source, selection_limits
        )
        global_work_entries += work_entries
        if not selected:
            base["diagnostic"] = (
                "global_quota_exhausted"
                if selection_limits.max_files <= 0
                or selection_limits.max_work_entries <= 0
                else "no_selected_files"
            )
            base["summary"] = _aggregate_file_reports([])
            base["summary"]["selection_entries"] = work_entries
            base["summary"]["selection_truncated"] = selection_truncated
            base["summary"]["selection_diagnostics"] = selection_diagnostics
            reports.append(base)
            continue
        file_reports: list[dict[str, object]] = []
        work_limit_hit = False
        source_bytes = 0
        source_lines = 0
        for relative in selected:
            path = root.joinpath(*PurePosixPath(relative).parts)
            try:
                size = path.stat().st_size
            except OSError:
                result = _worker_failure("worker_io", mode)
            else:
                charge = min(size, limits.max_file_bytes + 1)
                if global_files >= global_limits["max_files"]:
                    result = _worker_failure("global_file_limit", mode)
                    work_limit_hit = True
                elif source_bytes + charge > limits.max_total_bytes:
                    result = _worker_failure("source_byte_limit", mode)
                    work_limit_hit = True
                elif global_bytes + charge > global_limits["max_total_bytes"]:
                    result = _worker_failure("global_byte_limit", mode)
                    work_limit_hit = True
                elif source_lines >= limits.max_total_lines:
                    result = _worker_failure("source_line_limit", mode)
                    work_limit_hit = True
                elif global_lines >= global_limits["max_total_lines"]:
                    result = _worker_failure("global_line_limit", mode)
                    work_limit_hit = True
                else:
                    remaining_lines = min(
                        limits.max_total_lines - source_lines,
                        global_limits["max_total_lines"] - global_lines,
                    )
                    worker_limits = replace(
                        limits,
                        max_file_bytes=max(
                            1,
                            min(
                                limits.max_file_bytes,
                                limits.max_total_bytes - source_bytes,
                                global_limits["max_total_bytes"] - global_bytes,
                            ),
                        ),
                    )
                    result = worker.run(
                        path, source, mode, worker_limits, remaining_lines
                    )
                    measured_bytes = min(
                        int(result["work"]["bytes"]),
                        limits.max_total_bytes - source_bytes,
                        global_limits["max_total_bytes"] - global_bytes,
                    )
                    measured_lines = min(
                        int(result["work"]["lines"]),
                        limits.max_total_lines - source_lines,
                        global_limits["max_total_lines"] - global_lines,
                    )
                    source_bytes += measured_bytes
                    source_lines += measured_lines
                    global_bytes += measured_bytes
                    global_lines += measured_lines
                    if (
                        source_lines >= limits.max_total_lines
                        or global_lines >= global_limits["max_total_lines"]
                    ):
                        work_limit_hit = True
            result = dict(result)
            result["file"] = relative
            file_reports.append(result)
            global_files += 1
            if work_limit_hit:
                break
        base["selected_files"] = file_reports
        summary = _aggregate_file_reports(file_reports)
        summary["selection_entries"] = work_entries
        summary["selection_diagnostics"] = selection_diagnostics
        summary["selection_truncated"] = (
            selection_truncated or len(file_reports) < len(selected)
        )
        base["summary"] = summary
        reports.append(base)
    report = {
        "schema_version": 1,
        "command": "audit",
        "parser_mode": mode,
        "limits": {
            "max_files": global_limits["max_files"],
            "max_file_bytes": limits.max_file_bytes,
            "max_total_bytes": global_limits["max_total_bytes"],
            "max_file_lines": limits.max_file_lines,
            "max_total_lines": global_limits["max_total_lines"],
            "max_work_entries": global_limits["max_work_entries"],
            "worker_timeout": limits.worker_timeout,
            "max_report_bytes": limits.max_report_bytes,
            "per_source": {
                "max_files": limits.max_files,
                "max_total_bytes": limits.max_total_bytes,
                "max_total_lines": limits.max_total_lines,
                "max_work_entries": limits.max_work_entries,
            },
        },
        "sources": reports,
        "summary": _aggregate_sources(
            reports,
            work={
                "files": global_files,
                "bytes": global_bytes,
                "lines": global_lines,
                "selection_entries": global_work_entries,
            },
        ),
    }
    _validate_report_size(report, limits.max_report_bytes)
    return report


def _aggregate_sources(
    reports: Sequence[Mapping[str, object]],
    *,
    work: Mapping[str, int] | None = None,
) -> dict[str, object]:
    total: dict[str, object] = {
        "sources": len(reports),
        "available": 0,
        "unavailable": 0,
        "files": 0,
        "accepted": 0,
        "rejected": 0,
        "unsupported": 0,
        "panic_count": 0,
    }
    for report in reports:
        total[str(report["status"])] = int(total[str(report["status"])]) + 1
        summary = report["summary"]
        assert isinstance(summary, dict)
        for field in ("accepted", "rejected", "unsupported", "panic_count"):
            total[field] = int(total[field]) + int(summary.get(field, 0))
        total["files"] = int(total["files"]) + int(summary.get("files_completed", 0))
    if work is not None:
        total["work"] = dict(work)
    return total


def drift_report(
    sources: Sequence[Source],
    *,
    roots: Mapping[str, str | Path] | None = None,
    environment: Mapping[str, str] | None = None,
    max_report_bytes: int = 512 * 1024,
) -> dict[str, object]:
    env = os.environ if environment is None else environment
    records = []
    for source in sources:
        inspection = inspect_root(source, _root_value(source, roots, env))
        records.append(
            {
                "corpus": source.key,
                "repository": source.repository,
                "environment": source.environment,
                "head": inspection["head"],
                "pin": inspection["pin"],
                "selected_path_drift": inspection["selected_path_drift"],
                "drift_status": inspection["drift_status"],
                "status": inspection["status"],
                "diagnostic": inspection["diagnostic"],
                "selected_paths": list(source.paths),
            }
        )
    report = {
        "schema_version": 1,
        "command": "drift",
        "limits": {"max_report_bytes": max_report_bytes},
        "sources": records,
        "summary": {
            "sources": len(records),
            "available": sum(record["status"] == "available" for record in records),
            "unavailable": sum(
                record["status"] == "unavailable" for record in records
            ),
            "drifted": sum(
                record["selected_path_drift"] is True for record in records
            ),
        },
    }
    _validate_report_size(report, max_report_bytes)
    return report


def _validate_report_size(report: dict[str, object], maximum: int) -> None:
    encoded = json.dumps(report, separators=(",", ":"), sort_keys=True).encode()
    if len(encoded) > maximum:
        raise CorpusAuditError("bounded report limit was exceeded")


def _limits(arguments: argparse.Namespace) -> Limits:
    return Limits(
        max_files=arguments.max_files,
        max_file_bytes=arguments.max_file_bytes,
        max_total_bytes=arguments.max_total_bytes,
        max_file_lines=arguments.max_file_lines,
        max_total_lines=arguments.max_total_lines,
        max_work_entries=arguments.max_work_entries,
        worker_timeout=arguments.worker_timeout,
        max_report_bytes=arguments.max_report_bytes,
    )


def _root_arguments(arguments: argparse.Namespace) -> dict[str, str]:
    roots = {}
    for key, option in ROOT_OPTIONS.items():
        value = getattr(arguments, option, None)
        if value is not None:
            roots[key] = os.fspath(value)
    for item in arguments.root or []:
        if "=" not in item:
            raise CorpusAuditError("--root must be KEY=PATH")
        key, value = item.split("=", 1)
        if (
            not key
            or not value
            or len(value.encode("utf-8")) > 4096
            or any(ord(character) < 32 or ord(character) == 127 for character in key + value)
        ):
            raise CorpusAuditError("--root must be KEY=PATH")
        roots[key] = value
    return roots


def _bounded(value: str, name: str, maximum: int, minimum: int = 1) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{name} must be an integer") from error
    if not minimum <= parsed <= maximum:
        raise argparse.ArgumentTypeError(
            f"{name} must be between {minimum} and {maximum}"
        )
    return parsed


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Audit optional local filter-list Git corpora with bounded JSON."
    )
    subparsers = result.add_subparsers(dest="command", required=True)
    for command in ("audit", "drift"):
        child = subparsers.add_parser(command)
        child.add_argument(
            "--manifest",
            type=Path,
            default=None,
            help="corpus source manifest (default: tools/corpus-sources.toml)",
        )
        child.add_argument("--adguard-filters-root", type=Path)
        child.add_argument("--uassets-root", type=Path)
        child.add_argument("--easylist-root", type=Path)
        child.add_argument("--brave-lists-root", type=Path)
        child.add_argument(
            "--root", action="append", help="explicit KEY=PATH override"
        )
        child.add_argument(
            "--max-report-bytes",
            default=512 * 1024,
            type=lambda value: _bounded(
                value, "--max-report-bytes", 1024 * 1024, 4096
            ),
        )
        if command == "audit":
            child.add_argument("--mode", choices=("strict", "tolerant"), default="tolerant")
            child.add_argument(
                "--max-files",
                default=32,
                type=lambda value: _bounded(value, "--max-files", 512),
            )
            child.add_argument(
                "--max-file-bytes",
                default=1024 * 1024,
                type=lambda value: _bounded(
                    value, "--max-file-bytes", 4 * 1024 * 1024
                ),
            )
            child.add_argument(
                "--max-total-bytes",
                default=16 * 1024 * 1024,
                type=lambda value: _bounded(
                    value, "--max-total-bytes", 64 * 1024 * 1024
                ),
            )
            child.add_argument(
                "--max-file-lines",
                default=100_000,
                type=lambda value: _bounded(
                    value, "--max-file-lines", 1_000_000
                ),
            )
            child.add_argument(
                "--max-total-lines",
                default=1_000_000,
                type=lambda value: _bounded(
                    value, "--max-total-lines", 10_000_000
                ),
            )
            child.add_argument(
                "--max-work-entries",
                default=100_000,
                type=lambda value: _bounded(
                    value, "--max-work-entries", 1_000_000
                ),
            )
            child.add_argument(
                "--worker-timeout",
                default=120,
                type=lambda value: _bounded(value, "--worker-timeout", 600),
            )
    return result


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    manifest = arguments.manifest or PROJECT_ROOT / DEFAULT_MANIFEST
    try:
        sources = load_manifest(manifest)
        roots = _root_arguments(arguments)
        known_sources = {source.key for source in sources}
        if any(key not in known_sources for key in roots):
            raise CorpusAuditError("--root key is not present in the manifest")
        if arguments.command == "audit":
            report = audit_report(
                sources,
                roots=roots,
                mode=arguments.mode,
                limits=_limits(arguments),
            )
        else:
            report = drift_report(
                sources,
                roots=roots,
                max_report_bytes=arguments.max_report_bytes,
            )
        encoded = json.dumps(report, sort_keys=True, separators=(",", ":"))
        sys.stdout.write(encoded + "\n")
        return 0
    except CorpusAuditError as error:
        failure = {
            "schema_version": 1,
            "command": "error",
            "status": "unavailable",
            "diagnostic": str(error),
            "sources": [],
            "summary": {},
        }
        sys.stdout.write(
            json.dumps(failure, sort_keys=True, separators=(",", ":")) + "\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
