#!/usr/bin/env python3
"""Static contract checker for isolated extended-CSS oracle workflows."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
from typing import Sequence

import reference_check


CHECKOUT_PATTERN = re.compile(
    r"actions/checkout@(?P<sha>[0-9a-f]{40})(?:\s+#.*)?\Z"
)
NODE_SETUP_PATTERN = re.compile(
    r"actions/setup-node@(?P<sha>[0-9a-f]{40})(?:\s+#.*)?\Z"
)
SWIFT_SETUP_PATTERN = re.compile(
    r"swift-actions/setup-swift@(?P<sha>[0-9a-f]{40})(?:\s+#.*)?\Z"
)
PULL_REQUEST_PATHS = {
    "tools/**",
    ".github/workflows/extended-css-oracle-conformance.yml",
    "README.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/architecture.md",
    "docs/reference-audit.md",
    "src/lib.rs",
    "tests/committed_head_conformance.rs",
}


class ExtendedCssWorkflowError(Exception):
    """A static extended-CSS source-isolation contract failure."""


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ExtendedCssWorkflowError(
            f"workflow could not be read: {path}"
        ) from error


def _scalar(value: str) -> str:
    value = value.strip()
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    return value


def _section_fields(lines: list[str], section: str) -> set[str]:
    fields: set[str] = set()
    for index, line in enumerate(lines):
        if line.rstrip() != f"{section}:":
            continue
        for candidate in lines[index + 1 :]:
            match = re.fullmatch(
                r"  (?P<name>[A-Za-z0-9_-]+)\s*:\s*(?P<value>.*)",
                candidate,
            )
            if match is not None:
                fields.add(match.group("name"))
                continue
            if candidate and not candidate.startswith(" "):
                break
        break
    return fields


def _steps(lines: list[str]) -> list[dict[str, str]]:
    steps: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in lines:
        name_match = re.fullmatch(r"      - name:\s*(?P<name>.+)", line)
        if name_match is not None:
            current = {"name": _scalar(name_match.group("name"))}
            steps.append(current)
            continue
        if current is None:
            continue
        field_match = re.fullmatch(
            r"\s+(?P<field>[A-Za-z0-9_-]+):\s*(?P<value>.*)",
            line,
        )
        if field_match is not None:
            current[field_match.group("field")] = _scalar(
                field_match.group("value")
            )
    return steps


def check_workflow(manifest_path: Path, workflow_path: Path) -> list[object]:
    sources = reference_check.load_oracle_manifest(manifest_path)
    workflow = _read(workflow_path)
    lines = workflow.splitlines()

    if _section_fields(lines, "on") != {
        "workflow_dispatch",
        "pull_request",
        "schedule",
    }:
        raise ExtendedCssWorkflowError(
            "workflow must expose smoke, scheduled, and manual events"
        )
    paths: set[str] = set()
    inside = False
    for line in lines:
        if line == "    paths:":
            inside = True
            continue
        if inside:
            match = re.fullmatch(r"      - (?P<value>.+)", line)
            if match is None:
                inside = False
                continue
            paths.add(_scalar(match.group("value")))
    if paths != PULL_REQUEST_PATHS:
        raise ExtendedCssWorkflowError(
            "pull-request paths do not match the extended-CSS contract"
        )
    if _section_fields(lines, "permissions") != {"contents"}:
        raise ExtendedCssWorkflowError("workflow must grant only contents")
    if "  contents: read" not in lines:
        raise ExtendedCssWorkflowError("contents permission must be read-only")
    if any("upload-artifact" in line for line in lines):
        raise ExtendedCssWorkflowError("oracle source/work products must not be uploaded")

    steps = _steps(lines)
    checkouts: list[dict[str, str]] = []
    node_versions: set[str] = set()
    swift_versions: set[str] = set()
    for step in steps:
        uses = step.get("uses", "")
        if uses.startswith("actions/checkout@"):
            if CHECKOUT_PATTERN.fullmatch(uses) is None:
                raise ExtendedCssWorkflowError(
                    "actions/checkout is not pinned to a 40-character SHA"
                )
            if step.get("persist-credentials") != "false":
                raise ExtendedCssWorkflowError(
                    "checkout credentials must not persist"
                )
            checkouts.append(step)
        elif uses.startswith("actions/setup-node@"):
            if NODE_SETUP_PATTERN.fullmatch(uses) is None:
                raise ExtendedCssWorkflowError(
                    "actions/setup-node is not pinned to a 40-character SHA"
                )
            version = step.get("node-version")
            if version:
                node_versions.add(version)
        elif uses.startswith("swift-actions/setup-swift@"):
            if SWIFT_SETUP_PATTERN.fullmatch(uses) is None:
                raise ExtendedCssWorkflowError(
                    "swift-actions/setup-swift is not pinned to a 40-character SHA"
                )
            version = step.get("swift-version")
            if version:
                swift_versions.add(version)
    github_sources = [source for source in sources if source.provider == "github"]
    gitlab_sources = [source for source in sources if source.provider == "gitlab"]
    if len(checkouts) != 2 + len(github_sources):
        raise ExtendedCssWorkflowError(
            "workflow must contain two project and one checkout per source"
        )
    project_steps = [step for step in checkouts if "repository" not in step]
    if len(project_steps) != 2 or any(
        step.get("path") != "project" for step in project_steps
    ):
        raise ExtendedCssWorkflowError(
            "workflow must check project into two isolated 'project' paths"
        )
    expected_by_repository = {
        source.repository: source for source in github_sources
    }
    seen: set[str] = set()
    for step in checkouts:
        repository = step.get("repository")
        if repository is None:
            continue
        source = expected_by_repository.get(repository)
        if source is None or repository in seen:
            raise ExtendedCssWorkflowError(
                f"checkout repository {repository!r} is not admitted exactly once"
            )
        seen.add(repository)
        if (
            step.get("ref") != source.commit
            or step.get("path") != f"reference-stage/{source.key}"
            or step.get("submodules") != "false"
        ):
            raise ExtendedCssWorkflowError(
                f"checkout for {repository!r} does not match exact source staging"
            )
    if seen != set(expected_by_repository):
        raise ExtendedCssWorkflowError("one or more admitted sources are not checked out")
    stripped = {line.strip() for line in lines}
    for source in gitlab_sources:
        clone = (
            f'git clone --no-checkout --filter=blob:none '
            f'"{source.checkout}" "reference-stage/{source.key}"'
        )
        checkout = (
            f'git -C "reference-stage/{source.key}" '
            f'checkout --detach {source.commit}'
        )
        if clone not in stripped or checkout not in stripped:
            raise ExtendedCssWorkflowError(
                f"GitLab source {source.repository!r} lacks exact materialization"
            )

    manifest_node_versions = {
        version
        for source in sources
        for runtime, version in [
            (source.runtime, source.runtime_version),
            *[(item.name, item.version) for item in source.additional_runtimes],
        ]
        if runtime == "node" and version is not None
    }
    if node_versions != manifest_node_versions:
        raise ExtendedCssWorkflowError(
            "setup-node versions do not match the source manifest"
        )
    manifest_swift_versions = {
        source.runtime_version
        for source in sources
        if source.runtime == "swift" and source.runtime_version is not None
    }
    if swift_versions != manifest_swift_versions:
        raise ExtendedCssWorkflowError(
            "Swift setup versions do not match the source manifest"
        )
    manifest_rust_versions = {
        source.runtime_version
        for source in sources
        if source.runtime == "rust" and source.runtime_version is not None
    }
    for version in manifest_rust_versions:
        if (
            f"rustup toolchain install {version} "
            "--profile minimal --no-self-update"
            not in workflow
        ):
            raise ExtendedCssWorkflowError(
                f"workflow is missing exact Rust {version} toolchain setup"
            )

    required_text = {
        'destination="$RUNNER_TEMP/adblock-ast-extended-css-oracles"',
        "python3 tools/reference_check.py verify-oracle-sources --manifest tools/extended-css-oracle-sources.toml",
        "python3 tools/reference_check.py check-oracle-sources --manifest tools/extended-css-oracle-sources.toml",
        "python3 tools/reference_check.py check-oracle-adapters "
        "--manifest tools/extended-css-oracle-sources.toml "
        "--adapters-dir tools/extended-css-oracle-adapters",
        "python3 tools/extended_css_reference.py check-workflow --manifest tools/extended-css-oracle-sources.toml --workflow .github/workflows/extended-css-oracle-conformance.yml",
        'python3 -m unittest discover -s tools/tests -p "test_*.py"',
        (
            "python3 tools/extended_css_oracle.py "
            "--fixtures tools/fixtures/extended-css-oracles.jsonl "
            "--adapter fixture-self=tools/tests/fakes/extended_css_oracle_adapter.py"
        ),
        (
            "python3 tools/extended_css_matrix.py "
            '--report "$RUNNER_TEMP/extended-css-oracle-smoke.jsonl" '
            '--output "$RUNNER_TEMP/extended-css-matrix-smoke.json"'
        ),
        (
            "python3 tools/extended_css_matrix.py "
            '--report "$RUNNER_TEMP/extended-css-oracle-fake.jsonl" '
            '--report "$RUNNER_TEMP/extended-css-oracle-adguard.jsonl" '
            '--report "$RUNNER_TEMP/extended-css-oracle-ubo.jsonl" '
            '--report "$RUNNER_TEMP/extended-css-oracle-abp-brave.jsonl" '
            '--report "$RUNNER_TEMP/extended-css-oracle-wblock-safari.jsonl" '
            '--output "$RUNNER_TEMP/extended-css-matrix-full.json"'
        ),
    }
    for required in required_text:
        if required not in workflow:
            raise ExtendedCssWorkflowError(f"workflow is missing required text: {required}")
    if "git checkout --detach" in workflow and not gitlab_sources:
        raise ExtendedCssWorkflowError(
            "non-GitLab materialization must use actions/checkout"
        )
    source_loop = "for source in " + " ".join(source.key for source in sources) + "; do"
    if (
        source_loop not in workflow
        or 'mv "reference-stage/$source" "$destination/$source"' not in workflow
    ):
        raise ExtendedCssWorkflowError(
            "workflow does not move all admitted sources with the exact staging loop"
        )
    for source in sources:
        export = (
            f'echo "{source.environment}=$destination/{source.key}" >> "$GITHUB_ENV"'
        )
        if export not in workflow:
            raise ExtendedCssWorkflowError(
                f"workflow does not isolate source {source.key!r} into runner temp"
            )
    for source in sources:
        for submodule in source.submodules:
            materialize = (
                f'git -C "$RUNNER_TEMP/adblock-ast-extended-css-oracles/'
                f'{source.key}" submodule update --init -- "{submodule.path}"'
            )
            if materialize not in workflow:
                raise ExtendedCssWorkflowError(
                    f"workflow does not materialize {source.key}/{submodule.path}"
                )
    return sources


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate extended-CSS oracle checkout isolation."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    workflow = subparsers.add_parser("check-workflow")
    workflow.add_argument("--manifest", type=Path, required=True)
    workflow.add_argument("--workflow", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        sources = check_workflow(arguments.manifest, arguments.workflow)
    except (
        ExtendedCssWorkflowError,
        reference_check.ManifestError,
    ) as error:
        print(f"extended-CSS workflow error: {error}", file=__import__("sys").stderr)
        return 1
    print(f"extended-CSS oracle workflow: verified ({len(sources)} sources)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
