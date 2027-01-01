"""Checks for pinned reference and oracle workflow contracts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

if __package__:
    from .reference_check_common import (
        DEFAULT_ORACLE_MANIFEST,
        OracleSourceSpec,
        SourceSpec,
        WorkflowCheckError,
    )
    from .reference_check_manifest import load_manifest, load_oracle_manifest
else:
    from reference_check_common import (
        DEFAULT_ORACLE_MANIFEST,
        OracleSourceSpec,
        SourceSpec,
        WorkflowCheckError,
    )
    from reference_check_manifest import load_manifest, load_oracle_manifest



_LIST_ITEM_PATTERN = re.compile(r"^(?P<indent> *)-\s+(?P<body>.*)$")
_FIELD_PATTERN = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_-]*)\s*:\s*(?P<value>.*)$")
_CHECKOUT_PATTERN = re.compile(
    r"actions/checkout@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_NODE_PATTERN = re.compile(
    r"actions/setup-node@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_GO_PATTERN = re.compile(
    r"actions/setup-go@(?P<sha>[0-9a-f]{40})\Z"
)
_SETUP_SWIFT_PATTERN = re.compile(
    r"swift-actions/setup-swift@(?P<sha>[0-9a-f]{40})\Z"
)
_UPLOAD_ARTIFACT_PATTERN = re.compile(
    r"actions/upload-artifact@(?P<sha>[0-9a-f]{40})\Z"
)
ORACLE_PULL_REQUEST_PATHS = frozenset(
    {
        "tools/**",
        ".github/workflows/regex-oracle-conformance.yml",
        "README.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "docs/architecture.md",
        "docs/reference-audit.md",
        "src/lib.rs",
        "tests/committed_head_conformance.rs",
    }
)
_STAGING_DESTINATION_PATTERN = re.compile(
    r"""destination\s*=\s*["']?\$RUNNER_TEMP/adblock-ast-references["']?"""
)
_STAGING_MOVE_PATTERN = re.compile(
    r"""^\s*mv\s+["']?reference-stage/.*["']?\s+["']?\$destination/"""
)
_SOURCE_LOOP_PATTERN = re.compile(r"^\s*for\s+source\s+in\s+(?P<keys>.+?)\s*;\s*do\s*$")


def _yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] in {"'", '"'}:
        quote = value[0]
        end = 1
        while end < len(value):
            if value[end] == quote and (
                end + 1 == len(value) or value[end + 1].isspace()
            ):
                tail = value[end + 1 :].strip()
                if not tail or tail.startswith("#"):
                    return value[1:end]
            end += 1
        raise ValueError("unterminated quoted scalar")
    return value.split(" #", 1)[0].rstrip()


def _action_steps(workflow: str) -> list[dict[str, str]]:
    lines = workflow.splitlines()
    steps: list[dict[str, str]] = []
    for steps_index, steps_line in enumerate(lines):
        steps_match = re.fullmatch(r"(?P<indent> *)steps:\s*(?:#.*)?", steps_line)
        if steps_match is None:
            continue
        scope_indent = len(steps_match.group("indent"))
        scope_end = len(lines)
        for later_index in range(steps_index + 1, len(lines)):
            line = lines[later_index]
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(line) - len(stripped) <= scope_indent:
                scope_end = later_index
                break

        list_starts = [
            (index, match)
            for index in range(steps_index + 1, scope_end)
            if (match := _LIST_ITEM_PATTERN.fullmatch(lines[index]))
        ]
        if not list_starts:
            continue
        list_indent = min(len(match.group("indent")) for _, match in list_starts)
        blocks = [
            (index, match)
            for index, match in list_starts
            if len(match.group("indent")) == list_indent
        ]
        for block_position, (start, match) in enumerate(blocks):
            end = blocks[block_position + 1][0] if block_position + 1 < len(blocks) else scope_end
            entries = [match.group("body"), *lines[start + 1 : end]]
            fields: dict[str, str] = {}
            for entry in entries:
                field = _FIELD_PATTERN.fullmatch(entry.lstrip())
                if field:
                    field_name = field.group("name")
                    if field_name in fields:
                        raise WorkflowCheckError(
                            f"workflow checkout block repeats field {field_name!r}"
                        )
                    try:
                        fields[field_name] = _yaml_scalar(field.group("value"))
                    except ValueError as error:
                        raise WorkflowCheckError(
                            "workflow contains an invalid quoted scalar"
                        ) from error
            if fields.get("uses") is not None:
                steps.append(fields)
    return steps


def _checkout_steps(workflow: str) -> list[dict[str, str]]:
    """Extract actions/checkout steps from a workflow."""

    return [
        fields
        for fields in _action_steps(workflow)
        if (
            fields.get("uses") == "actions/checkout"
            or fields.get("uses", "").startswith("actions/checkout@")
        )
    ]


def workflow_checkout_pairs(workflow: str) -> list[tuple[str, str]]:
    """Extract repository/ref pairs from actions/checkout steps."""

    pairs: list[tuple[str, str]] = []
    for fields in _checkout_steps(workflow):
        repository = fields.get("repository")
        reference = fields.get("ref")
        if repository is None:
            continue
        if reference is None:
            raise WorkflowCheckError(
                f"workflow checkout for {repository}: repository/ref pair is incomplete"
            )
        pairs.append((repository, reference))
    return pairs


def _check_workflow_staging(workflow: str, sources: Sequence[SourceSpec]) -> None:
    lines = workflow.splitlines()
    if not any(_STAGING_DESTINATION_PATTERN.search(line) for line in lines):
        raise WorkflowCheckError(
            "workflow is missing the RUNNER_TEMP reference staging destination"
        )
    if not any(_STAGING_MOVE_PATTERN.search(line) for line in lines):
        raise WorkflowCheckError(
            "workflow does not move reference-stage entries into RUNNER_TEMP"
        )

    moved_keys: set[str] = set()
    for line in lines:
        match = _SOURCE_LOOP_PATTERN.fullmatch(line)
        if match:
            moved_keys.update(match.group("keys").split())
    if not all(source.key in moved_keys for source in sources):
        raise WorkflowCheckError(
            "workflow staging loop does not move every manifest source"
        )
    if "$GITHUB_ENV" not in workflow:
        raise WorkflowCheckError(
            "workflow does not export reference environment variables"
        )
    for source in sources:
        if not any(
            f"{source.environment}=$destination/{source.key}" in line
            and "echo" in line
            for line in lines
        ):
            raise WorkflowCheckError(
                f"workflow does not export environment {source.environment}"
            )


def check_workflow(manifest_path: Path, workflow_path: Path) -> list[SourceSpec]:
    """Verify checkout repository/ref pairs exactly match the manifest."""

    sources = load_manifest(manifest_path)
    public_surface_manifest = manifest_path.with_name(
        "agtree-public-surface-sources.toml"
    )
    public_surface_sources = (
        load_manifest(public_surface_manifest)
        if public_surface_manifest.is_file()
        else []
    )
    all_sources = [*sources, *public_surface_sources]
    try:
        workflow = workflow_path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise WorkflowCheckError("reference workflow does not exist") from error
    except (OSError, UnicodeError) as error:
        raise WorkflowCheckError("reference workflow could not be read") from error

    checkout_steps = _checkout_steps(workflow)
    if not checkout_steps:
        raise WorkflowCheckError("workflow contains no actions/checkout steps")

    expected_paths = {
        f"reference-stage/{source.key}": source for source in all_sources
    }
    project_steps: list[dict[str, str]] = []
    reference_steps: dict[str, dict[str, str]] = {}
    for step_number, fields in enumerate(checkout_steps, start=1):
        checkout_match = _CHECKOUT_PATTERN.fullmatch(fields.get("uses", ""))
        if checkout_match is None:
            raise WorkflowCheckError(
                f"workflow checkout {step_number}: action is not pinned to a "
                "40-character lowercase SHA"
            )
        if fields.get("persist-credentials") != "false":
            raise WorkflowCheckError(
                f"workflow checkout {step_number}: persist-credentials must be false"
            )
        if "repository" not in fields:
            project_steps.append(fields)
            continue

        repository = fields["repository"]
        path = fields.get("path")
        source = expected_paths.get(path or "")
        if source is None:
            if any(source.repository == repository for source in all_sources):
                raise WorkflowCheckError(
                    f"workflow checkout for {repository!r}: path does not match the manifest"
                )
            raise WorkflowCheckError(
                f"workflow checkout path {path!r} is not in the manifest"
            )
        if repository != source.repository:
            raise WorkflowCheckError(
                f"workflow checkout for {source.key!r}: repository does not match the manifest"
            )
        if path in reference_steps:
            raise WorkflowCheckError(f"workflow checkout path {path!r} is duplicated")
        reference_steps[path] = fields

    if len(project_steps) != 1:
        raise WorkflowCheckError(
            "workflow must contain exactly one project checkout"
        )
    if project_steps[0].get("path") != "project":
        raise WorkflowCheckError(
            "project checkout path must be 'project'"
        )

    for source in all_sources:
        fields = reference_steps.get(f"reference-stage/{source.key}")
        if fields is None:
            raise WorkflowCheckError(
                f"workflow checkout for {source.key!r} is missing"
            )
        if fields.get("ref") != source.commit:
            raise WorkflowCheckError(
                f"workflow checkout for {source.key!r}: "
                "ref does not match the manifest"
            )
        if fields.get("path") != f"reference-stage/{source.key}":
            raise WorkflowCheckError(
                f"workflow checkout for {source.key!r}: "
                "path does not match the manifest key"
            )
        if source.history and fields.get("fetch-depth") != "0":
            raise WorkflowCheckError(
                f"workflow checkout for {source.repository!r}: "
                "history source requires fetch-depth: 0"
            )

    _check_workflow_staging(workflow, all_sources)
    generated_check = "python3 tools/generate_compatibility_tables.py --check"
    if generated_check not in workflow:
        raise WorkflowCheckError(
            "reference workflow is missing generated compatibility verification"
        )
    return sources


def _read_workflow(path: Path, failure: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise WorkflowCheckError(failure) from error
    except (OSError, UnicodeError) as error:
        raise WorkflowCheckError(failure) from error


def _yaml_section_fields(workflow: str, section: str) -> set[str]:
    lines = workflow.splitlines()
    fields: set[str] = set()
    for index, line in enumerate(lines):
        if line.rstrip() != f"{section}:":
            continue
        section_end = len(lines)
        for later_index in range(index + 1, len(lines)):
            candidate = lines[later_index]
            stripped = candidate.lstrip()
            if stripped and not stripped.startswith("#") and candidate == stripped:
                section_end = later_index
                break
        for candidate in lines[index + 1 : section_end]:
            match = re.fullmatch(r"  (?P<name>[A-Za-z0-9_-]+)\s*:\s*(?P<value>.*)", candidate)
            if match is not None:
                fields.add(match.group("name"))
        return fields
    return fields


def _check_oracle_workflow_events(workflow: str) -> None:
    events = _yaml_section_fields(workflow, "on")
    if events != {"workflow_dispatch", "pull_request", "schedule"}:
        raise WorkflowCheckError(
            "oracle workflow must expose pull-request smoke plus scheduled/manual jobs"
        )
    if not re.search(r"^\s{4}-\s+cron:\s+\S+", workflow, re.MULTILINE):
        raise WorkflowCheckError("oracle workflow schedule is missing a cron trigger")
    lines = workflow.splitlines()
    paths: set[str] = set()
    inside_paths = False
    for line in lines:
        if line == "    paths:":
            inside_paths = True
            continue
        if inside_paths:
            match = re.fullmatch(r'      - (?P<value>.+)', line)
            if match is None:
                inside_paths = False
                continue
            try:
                paths.add(_yaml_scalar(match.group("value")))
            except ValueError as error:
                raise WorkflowCheckError(
                    "oracle workflow contains an invalid path scalar"
                ) from error
    if paths != ORACLE_PULL_REQUEST_PATHS:
        raise WorkflowCheckError(
            "oracle workflow pull-request paths do not match the oracle contract"
        )


def _check_oracle_workflow_permissions(workflow: str) -> None:
    lines = workflow.splitlines()
    if "permissions:" not in lines:
        raise WorkflowCheckError("oracle workflow permissions are missing")
    if _yaml_section_fields(workflow, "permissions") != {"contents"}:
        raise WorkflowCheckError(
            "oracle workflow must declare only read-only contents permission"
        )
    if not any(line == "  contents: read" for line in lines):
        raise WorkflowCheckError("oracle workflow must use read-only contents permission")
    for line in lines:
        permission = re.fullmatch(
            r"\s{2}(?:contents|actions|checks|issues|id-token|packages|"
            r"pull-requests|statuses):\s*(?P<value>.+)",
            line,
        )
        if permission is not None and permission.group("value") != "read":
            raise WorkflowCheckError("oracle workflow grants a non-read permission")


def _check_oracle_staging(
    workflow: str,
    sources: Sequence[OracleSourceSpec],
) -> None:
    lines = workflow.splitlines()
    destination = '$RUNNER_TEMP/adblock-ast-regex-oracles'
    if not any(
        line.strip() == f'destination="{destination}"'
        for line in lines
    ):
        raise WorkflowCheckError(
            "oracle workflow is missing the RUNNER_TEMP staging destination"
        )

    loops = list(
        match.group("keys").split()
        for match in (
            _SOURCE_LOOP_PATTERN.fullmatch(line)
            for line in lines
        )
        if match is not None
    )
    if len(loops) != 1:
        raise WorkflowCheckError(
            "oracle workflow must contain exactly one source staging loop"
        )
    expected_keys = {source.key for source in sources}
    if set(loops[0]) != expected_keys or len(loops[0]) != len(expected_keys):
        raise WorkflowCheckError(
            "oracle workflow staging loop does not contain exactly the top-level sources"
        )
    move_line = 'mv "reference-stage/$source" "$destination/$source"'
    if not any(line.strip() == move_line for line in lines):
        raise WorkflowCheckError(
            "oracle workflow does not move reference-stage entries into RUNNER_TEMP"
        )
    if not any(line.strip() == 'rmdir reference-stage' for line in lines):
        raise WorkflowCheckError(
            "oracle workflow does not remove the staging directory"
        )
    if "$GITHUB_ENV" not in workflow:
        raise WorkflowCheckError(
            "oracle workflow does not export source environments"
        )
    for source in sources:
        expected = (
            f'echo "{source.environment}=$destination/{source.key}"'
        )
        if not any(line.strip() == expected for line in lines):
            raise WorkflowCheckError(
                f"oracle workflow does not export environment {source.environment}"
            )

    for source in sources:
        for submodule in source.submodules:
            expected = (
                f'git -C "$destination/{source.key}" '
                f'submodule update --init -- "{submodule.path}"'
            )
            if not any(line.strip() == expected for line in lines):
                raise WorkflowCheckError(
                    f"oracle workflow does not materialize submodule "
                    f"{source.key}/{submodule.path}"
                )


def check_oracle_workflow(
    manifest_path: Path,
    workflow_path: Path,
) -> list[OracleSourceSpec]:
    """Statically verify the scheduled regex oracle source workflow."""

    sources = load_oracle_manifest(manifest_path)
    workflow = _read_workflow(
        workflow_path,
        "regex oracle workflow does not exist",
    )
    _check_oracle_workflow_events(workflow)
    _check_oracle_workflow_permissions(workflow)

    action_steps = _action_steps(workflow)
    checkout_steps = _checkout_steps(workflow)
    if not checkout_steps:
        raise WorkflowCheckError(
            "oracle workflow contains no actions/checkout steps"
        )
    use_lines = [
        _yaml_scalar(match.group("value"))
        for line in workflow.splitlines()
        if (match := re.fullmatch(r"\s+uses:\s*(?P<value>.+)", line)) is not None
    ]
    if len(use_lines) != len(action_steps):
        raise WorkflowCheckError(
            "oracle workflow contains an action outside a steps block"
        )
    runtime_actions = {
        "node": (_SETUP_NODE_PATTERN, "node-version"),
        "go": (_SETUP_GO_PATTERN, "go-version"),
        "swift": (_SETUP_SWIFT_PATTERN, "swift-version"),
    }
    scripted_runtimes = {"rust"}
    setup_steps: dict[str, list[dict[str, str]]] = {
        runtime: [] for runtime in runtime_actions
    }
    upload_steps: list[dict[str, str]] = []
    for fields in action_steps:
        uses = fields.get("uses", "")
        if uses == "actions/checkout" or uses.startswith("actions/checkout@"):
            continue
        if _UPLOAD_ARTIFACT_PATTERN.fullmatch(uses):
            upload_steps.append(fields)
            continue
        matched_runtime = next(
            (
                runtime
                for runtime, (pattern, _field) in runtime_actions.items()
                if pattern.fullmatch(uses)
            ),
            None,
        )
        if matched_runtime is None:
            raise WorkflowCheckError(
                f"oracle workflow uses unsupported action {uses!r}"
            )
        setup_steps[matched_runtime].append(fields)
    if len(upload_steps) != 1:
        raise WorkflowCheckError(
            "oracle workflow must contain one failure artifact upload"
        )
    upload = upload_steps[0]
    if (
        upload.get("if") != "failure()"
        or upload.get("name") != "regex-oracle-observations"
        or upload.get("path") != "$RUNNER_TEMP/regex-oracle-*.jsonl"
        or upload.get("if-no-files-found") != "ignore"
        or upload.get("retention-days") != "7"
    ):
        raise WorkflowCheckError(
            "oracle workflow failure artifact contract is invalid"
        )
    manifest_runtimes = {
        runtime
        for source in sources
        for runtime in [
            source.runtime,
            *[item.name for item in source.additional_runtimes],
        ]
        if runtime is not None
    }
    if manifest_runtimes - runtime_actions.keys() - scripted_runtimes:
        raise WorkflowCheckError(
            "oracle workflow has no action mapping for a manifest runtime"
        )
    for runtime, (_pattern, version_field) in runtime_actions.items():
        versions = {
            version
            for source in sources
            for item_runtime, version in [
                (source.runtime, source.runtime_version),
                *[
                    (item.name, item.version)
                    for item in source.additional_runtimes
                ],
            ]
            if item_runtime == runtime and version is not None
        }
        configured_versions = [
            step.get(version_field)
            for step in setup_steps[runtime]
        ]
        if (
            not versions
            or set(configured_versions) != versions
            or len(configured_versions) != len(versions)
        ):
            raise WorkflowCheckError(
                f"oracle workflow {runtime} versions do not match the source manifest"
            )

    github_sources = {
        source.repository: source
        for source in sources
        if source.provider == "github"
    }
    gitlab_sources = [
        source for source in sources if source.provider == "gitlab"
    ]
    project_steps: list[dict[str, str]] = []
    source_steps: dict[str, dict[str, str]] = {}
    for step_number, fields in enumerate(checkout_steps, start=1):
        checkout_match = _CHECKOUT_PATTERN.fullmatch(fields.get("uses", ""))
        if checkout_match is None:
            raise WorkflowCheckError(
                f"oracle workflow checkout {step_number}: action is not pinned "
                "to a 40-character lowercase SHA"
            )
        if fields.get("persist-credentials") != "false":
            raise WorkflowCheckError(
                f"oracle workflow checkout {step_number}: "
                "persist-credentials must be false"
            )
        repository = fields.get("repository")
        if repository is None:
            project_steps.append(fields)
            continue
        source = github_sources.get(repository)
        if source is None:
            if any(item.repository == repository for item in gitlab_sources):
                raise WorkflowCheckError(
                    f"GitLab source {repository!r} must be materialized "
                    "without actions/checkout"
                )
            raise WorkflowCheckError(
                f"oracle workflow checkout repository {repository!r} "
                "is not a GitHub source in the manifest"
            )
        if repository in source_steps:
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r} is duplicated"
            )
        if fields.get("ref") != source.commit:
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "ref does not match the manifest"
            )
        if fields.get("path") != f"reference-stage/{source.key}":
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "path does not match the manifest key"
            )
        if fields.get("submodules") != "false":
            raise WorkflowCheckError(
                f"oracle workflow checkout for {repository!r}: "
                "submodules must be materialized separately"
            )
        source_steps[repository] = fields

    if (
        len(project_steps) != 2
        or any(step.get("path") != "project" for step in project_steps)
    ):
        raise WorkflowCheckError(
            "oracle workflow must contain smoke/full project checkouts at path 'project'"
        )
    missing_checkout = github_sources.keys() - source_steps.keys()
    if missing_checkout:
        raise WorkflowCheckError(
            f"oracle workflow checkout for {min(missing_checkout)!r} is missing"
        )

    stripped_lines = {line.strip() for line in workflow.splitlines()}
    for source in gitlab_sources:
        clone = (
            f'git clone --no-checkout --filter=blob:none '
            f'"{source.checkout}" "reference-stage/{source.key}"'
        )
        checkout = (
            f'git -C "reference-stage/{source.key}" '
            f'checkout --detach {source.commit}'
        )
        if clone not in stripped_lines:
            raise WorkflowCheckError(
                f"oracle workflow is missing exact GitLab materialization "
                f"for {source.repository!r}"
            )
        if checkout not in stripped_lines:
            raise WorkflowCheckError(
                f"oracle workflow GitLab ref for {source.repository!r} "
                "does not match the manifest"
            )

    _check_oracle_staging(workflow, sources)

    required_commands = {
        "python3 tools/reference_check.py check-oracle-sources",
        "python3 tools/reference_check.py verify-oracle-sources",
        "python3 tools/reference_check.py check-oracle-workflow",
        'python3 -m unittest discover -s tools/tests -p "test_*.py"',
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles.jsonl "
            "--adapter "
            "fixture-self=tools/tests/fakes/regex_oracle_adapter.py "
            '--report "$RUNNER_TEMP/regex-oracle-smoke.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles.jsonl "
            "--adapter "
            "fixture-self=tools/tests/fakes/regex_oracle_adapter.py "
            '--report "$RUNNER_TEMP/regex-oracle-fake.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-ubo.jsonl "
            "--adapter ubo=tools/regex-oracle-adapters/ubo.mjs "
            "--adapter ubol=tools/regex-oracle-adapters/ubol.mjs "
            '--report "$RUNNER_TEMP/regex-oracle-ubo.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-adguard.jsonl "
            "--startup-timeout 180 --case-timeout 10 "
            "--adapter tsurlfilter=tools/regex-oracle-adapters/tsurlfilter.mjs "
            "--adapter urlfilter=tools/regex-oracle-adapters/urlfilter.py "
            '--report "$RUNNER_TEMP/regex-oracle-adguard.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-safari.jsonl "
            "--startup-timeout 600 --case-timeout 30 "
            "--adapter "
            "safari-converter=tools/regex-oracle-adapters/safari_converter.py "
            '--report "$RUNNER_TEMP/regex-oracle-safari.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-brave.jsonl "
            "--startup-timeout 300 --case-timeout 20 "
            "--adapter brave=tools/regex-oracle-adapters/brave.py "
            '--report "$RUNNER_TEMP/regex-oracle-brave.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-firefox.jsonl "
            "--startup-timeout 300 --case-timeout 20 "
            "--adapter firefox=tools/regex-oracle-adapters/firefox.py "
            '--report "$RUNNER_TEMP/regex-oracle-firefox.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-abp.jsonl "
            "--adapter "
            "abp-extensions=tools/regex-oracle-adapters/abp_extensions.mjs "
            "--adapter abp2dnr=tools/regex-oracle-adapters/abp2dnr.mjs "
            '--report "$RUNNER_TEMP/regex-oracle-abp.jsonl"'
        ),
        (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles-wblock.jsonl "
            "--startup-timeout 300 --case-timeout 20 "
            "--adapter wblock=tools/regex-oracle-adapters/wblock.py "
            '--report "$RUNNER_TEMP/regex-oracle-wblock.jsonl"'
        ),
    }
    command_lines = {
        line.removeprefix("run: ").strip()
        for line in stripped_lines
    }
    if any(command not in command_lines for command in required_commands):
        raise WorkflowCheckError(
            "oracle workflow is missing required source, protocol, or fake checks"
        )
    adapter_lines = [
        line
        for line in workflow.splitlines()
        if "tools/regex_oracle.py" in line and "--adapter" in line
    ]
    expected_adapter_lines = {
        f"run: {command}"
        for command in required_commands
        if "tools/regex_oracle.py run" in command
    }
    if len(adapter_lines) != 9 or {
        line.strip() for line in adapter_lines
    } != expected_adapter_lines:
        raise WorkflowCheckError(
            "oracle workflow adapters do not match the pinned product contract"
        )
    required_build_lines = {
        'npm exec --yes --package=pnpm@10.33.4 -- pnpm --dir '
        '"$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT" install --frozen-lockfile',
        'node "$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT/scripts/'
        'inject-package-versions.mjs"',
        'npm exec --yes --package=pnpm@10.33.4 -- pnpm --dir '
        '"$ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT" exec lerna run build '
        '--scope=@adguard/tsurlfilter --scope=@adguard/dnr-converter '
        '--include-dependencies',
    }
    if any(line not in stripped_lines for line in required_build_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned tsurlfilter build contract"
        )
    required_abp_build_lines = {
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" ci',
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" run rebuild',
        'npm --prefix "$ADBLOCK_AST_ABP2DNR_ROOT" test',
    }
    if any(line not in stripped_lines for line in required_abp_build_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned ABP2DNR build contract"
        )
    rust_versions = {
        version
        for source in sources
        for item_runtime, version in [
            (source.runtime, source.runtime_version),
            *[
                (item.name, item.version)
                for item in source.additional_runtimes
            ],
        ]
        if item_runtime == "rust" and version is not None
    }
    if not rust_versions:
        raise WorkflowCheckError(
            "oracle workflow must declare exact rust runtime pins"
        )
    required_rust_lines = {
        f"rustup toolchain install {version} --profile minimal --no-self-update"
        for version in rust_versions
    }
    if any(
        line not in stripped_lines and f"run: {line}" not in stripped_lines
        for line in required_rust_lines
    ):
        raise WorkflowCheckError(
            "oracle workflow is missing an exact rust runtime installation"
        )
    wblock_source = next(source for source in sources if source.key == "wblock")
    rust_version = wblock_source.runtime_version
    if rust_version is None:
        raise WorkflowCheckError("oracle workflow wBlock rust pin is missing")
    required_wblock_lines = {
        f"rustup toolchain install {rust_version} "
        "--profile minimal --no-self-update",
        'npm --prefix "$ADBLOCK_AST_WBLOCK_ROOT/'
        'Packages/wblock-engine/harness" ci',
    }
    if any(
        line not in stripped_lines
        and f"run: {line}" not in stripped_lines
        for line in required_wblock_lines
    ):
        raise WorkflowCheckError(
            "oracle workflow is missing the pinned wBlock build contract"
        )
    required_job_guards = {
        "if: github.event_name == 'pull_request'",
        "if: github.event_name != 'pull_request'",
    }
    if any(line not in stripped_lines for line in required_job_guards):
        raise WorkflowCheckError(
            "oracle workflow is missing smoke/full job event guards"
        )
    required_smoke_lines = {
        "python3 tools/reference_check.py check-repository",
        "python3 tools/reference_check.py check-oracle-sources",
        "python3 tools/reference_check.py check-oracle-adapters "
        "--manifest tools/regex-oracle-sources.toml "
        "--adapters-dir tools/regex-oracle-adapters",
        "python3 tools/reference_check.py check-oracle-workflow",
        "python3 tools/reference_check.py check-package",
        'python3 -m unittest discover -s tools/tests -p "test_*.py"',
    }
    if any(line not in stripped_lines for line in required_smoke_lines):
        raise WorkflowCheckError(
            "oracle workflow is missing the pull-request smoke contract"
        )
    return sources
