"""Workflow pin and isolation tests for reference tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock

from reference_check_test_support import GitFixture, reference_check


class WorkflowCheckTests(GitFixture):
    CHECKOUT_SHA = "a" * 40

    def write_workflow(
        self,
        commit: str,
        *,
        action_sha: str | None = None,
        persist_credentials: str = "false",
        source_path: str = "reference-stage/fixture",
        fetch_depth: str | None = None,
        project_path: str = "project",
        staging_destination: str = "$RUNNER_TEMP/adblock-ast-references",
        move_line: str = 'mv "reference-stage/$source" "$destination/$source"',
        environment_name: str = "ADBLOCK_AST_FIXTURE_ROOT",
    ) -> Path:
        action = action_sha if action_sha is not None else self.CHECKOUT_SHA
        history_lines = (
            [f"      fetch-depth: {fetch_depth}"]
            if fetch_depth is not None
            else []
        )
        workflow = self.base / "workflow.yml"
        workflow.write_text(
            "\n".join(
                [
                    "steps:",
                    f"  - uses: actions/checkout@{action}",
                    "    with:",
                    f"      path: {project_path}",
                    f"      persist-credentials: {persist_credentials}",
                    f"  - uses: actions/checkout@{action}",
                    "    with:",
                    "      repository: example/reference",
                    f"      ref: {commit}",
                    f"      path: {source_path}",
                    f"      persist-credentials: {persist_credentials}",
                    *history_lines,
                    "  - name: Isolate references",
                    "    shell: bash",
                    "    run: |",
                    f'      destination="{staging_destination}"',
                    "      for source in fixture; do",
                    f"        {move_line}",
                    "      done",
                    "      rmdir reference-stage",
                    "      {",
                    f'        echo "{environment_name}=$destination/fixture"',
                    '      } >> "$GITHUB_ENV"',
                    "  - name: Verify generated compatibility tables",
                    '    run: python3 tools/generate_compatibility_tables.py '
                    '--agtree-root "$ADBLOCK_AST_AGTREE_ROOT" --check',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        return workflow
    def test_workflow_checkout_matches_manifest(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit)

        sources = reference_check.check_workflow(manifest, workflow)

        self.assertEqual([source.key for source in sources], ["fixture"])
    def test_workflow_checkout_rejects_ref_mismatch(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit)
        workflow.write_text(
            workflow.read_text(encoding="utf-8").replace(
                f"ref: {commit}", f"ref: {'1' * 40}"
            ),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "ref does not match"
        ):
            reference_check.check_workflow(manifest, workflow)

    def test_workflow_requires_generated_compatibility_verification(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit)
        workflow.write_text(
            workflow.read_text(encoding="utf-8").replace(
                'run: python3 tools/generate_compatibility_tables.py '
                '--agtree-root "$ADBLOCK_AST_AGTREE_ROOT" --check',
                "run: true",
            ),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "generated compatibility verification",
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_checkout_rejects_missing_source(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit)
        contents = workflow.read_text(encoding="utf-8")
        checkout_text = f"  - uses: actions/checkout@{self.CHECKOUT_SHA}"
        first_checkout = contents.index(checkout_text)
        source_start = contents.index(checkout_text, first_checkout + 1)
        staging_start = contents.index("  - name: Isolate references")
        workflow.write_text(
            contents[:source_start] + contents[staging_start:],
            encoding="utf-8",
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "checkout.*is missing"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_checkout_rejects_unpinned_action(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit, action_sha="v4")

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "not pinned"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_checkout_rejects_saved_credentials(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit, persist_credentials="true")

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "persist-credentials"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_checkout_rejects_wrong_source_path(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(
            commit, source_path="references/fixture"
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "path does not match"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_checkout_rejects_wrong_project_path(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(commit, project_path="checkout")

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "project checkout path"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_history_checkout_requires_full_depth(self) -> None:
        self.initialize_repository(self.reference)
        commit, blob = self.commit_file(
            self.reference, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(
            commit=commit,
            blob=blob,
            history=True,
        )
        workflow = self.write_workflow(commit)

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "fetch-depth: 0"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_rejects_bad_staging_destination(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(
            commit, staging_destination="$RUNNER_TEMP/other-references"
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "staging destination"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_rejects_missing_reference_move(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(
            commit, move_line='mv "staging/$source" "$destination/$source"'
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "does not move reference-stage"
        ):
            reference_check.check_workflow(manifest, workflow)
    def test_workflow_rejects_missing_environment_export(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        workflow = self.write_workflow(
            commit, environment_name="ADBLOCK_AST_OTHER_ROOT"
        )

        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError, "does not export environment"
        ):
            reference_check.check_workflow(manifest, workflow)


class OracleWorkflowCheckTests(GitFixture):
    def setUp(self) -> None:
        super().setUp()
        self.manifest = (
            Path(__file__).resolve().parents[1] / "regex-oracle-sources.toml"
        )
        self.checked_in_workflow = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "regex-oracle-conformance.yml"
        )
        self.original = self.checked_in_workflow.read_text(encoding="utf-8")
    def mutate_workflow(self, before: str, after: str) -> Path:
        if before not in self.original:
            self.fail(f"workflow mutation needle is missing: {before}")
        workflow = self.base / "oracle-workflow.yml"
        workflow.write_text(
            self.original.replace(before, after),
            encoding="utf-8",
        )
        return workflow
    def check(self, workflow: Path | None = None) -> list[object]:
        return reference_check.check_oracle_workflow(
            self.manifest,
            workflow if workflow is not None else self.checked_in_workflow,
        )
    def test_oracle_workflow_matches_manifest(self) -> None:
        sources = self.check()
        self.assertEqual(len(sources), 12)
    def test_oracle_workflow_rejects_non_scheduled_or_write_events(self) -> None:
        push = self.mutate_workflow(
            "  workflow_dispatch:\n",
            "  workflow_dispatch:\n  push:\n",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "pull-request smoke",
        ):
            self.check(push)

        writable = self.mutate_workflow(
            "  contents: read\n",
            "  contents: write\n",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "read-only",
        ):
            self.check(writable)
    def test_oracle_workflow_rejects_path_and_artifact_drift(self) -> None:
        paths = self.mutate_workflow(
            '      - "README.md"\n',
            "",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "pull-request paths",
        ):
            self.check(paths)

        artifact = self.mutate_workflow(
            '        if-no-files-found: ignore\n',
            '        if-no-files-found: warn\n',
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "artifact contract",
        ):
            self.check(artifact)
    def test_oracle_workflow_rejects_unpinned_or_credentialed_checkout(
        self,
    ) -> None:
        action = self.mutate_workflow(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/checkout@v7",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "not pinned",
        ):
            self.check(action)

        credentials = self.mutate_workflow(
            "          persist-credentials: false\n",
            "          persist-credentials: true\n",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "persist-credentials",
        ):
            self.check(credentials)
    def test_oracle_workflow_rejects_runtime_or_action_drift(self) -> None:
        for before, after, runtime in (
            ("node-version: 26.14.0", "node-version: 26.0.0", "node"),
            ("node-version: 24.24.0", "node-version: 24.0.0", "node"),
            ("go-version: 1.26.5", "go-version: 1.25.0", "go"),
            ("swift-version: 6.4.3", "swift-version: 6.3.0", "swift"),
        ):
            with self.subTest(runtime=runtime):
                workflow = self.mutate_workflow(before, after)
                with self.assertRaisesRegex(
                    reference_check.WorkflowCheckError,
                    f"{runtime} version",
                ):
                    self.check(workflow)

        action = self.mutate_workflow(
            "actions/setup-node@2028fbc5c25fe9cf00d9f06a71cc4710d4507903",
            "actions/setup-node@v6",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "unsupported action",
        ):
            self.check(action)

        rust = self.mutate_workflow(
            "rustup toolchain install 1.100.1 "
            "--profile minimal --no-self-update",
            "rustup toolchain install stable "
            "--profile minimal --no-self-update",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "rust runtime",
        ):
            self.check(rust)
    def test_oracle_workflow_rejects_ref_path_or_recursive_submodule(
        self,
    ) -> None:
        cases = [
            (
                "ref: 092e026a64b2e35afddd4c44bb02c65800e242b7",
                "ref: 1d68bab052e417af44d656f99a4aff862efcf91b",
                "ref does not match",
            ),
            (
                "path: reference-stage/ubo",
                "path: reference-stage/not-ubo",
                "path does not match",
            ),
            (
                "          submodules: false\n",
                "          submodules: recursive\n",
                "materialized separately",
            ),
        ]
        for index, (before, after, message) in enumerate(cases):
            with self.subTest(index=index):
                workflow = self.mutate_workflow(before, after)
                with self.assertRaisesRegex(
                    reference_check.WorkflowCheckError,
                    message,
                ):
                    self.check(workflow)
    def test_oracle_workflow_rejects_gitlab_materialization_drift(self) -> None:
        workflow = self.mutate_workflow(
            'git clone --no-checkout --filter=blob:none '
            '"https://gitlab.com/eyeo/adblockplus/abc/abp2dnr"',
            'git clone --no-checkout --filter=blob:none '
            '"https://gitlab.com/eyeo/other/abp2dnr"',
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "GitLab materialization",
        ):
            self.check(workflow)
    def test_oracle_workflow_rejects_staging_or_submodule_drift(self) -> None:
        extra_source = self.mutate_workflow(
            "for source in ubo ubol",
            "for source in uBlock ubo ubol",
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "exactly the top-level",
        ):
            self.check(extra_source)

        missing_submodule = self.mutate_workflow(
            'git -C "$destination/ubol" submodule update --init -- "uBlock"',
            'git -C "$destination/ubol" rev-parse HEAD',
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "materialize submodule",
        ):
            self.check(missing_submodule)
    def test_oracle_workflow_rejects_missing_environment_export(self) -> None:
        workflow = self.mutate_workflow(
            'echo "ADBLOCK_AST_WBLOCK_ROOT=$destination/wblock"',
            'echo "ADBLOCK_AST_OTHER_ROOT=$destination/wblock"',
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "ADBLOCK_AST_WBLOCK_ROOT",
        ):
            self.check(workflow)
    def test_oracle_workflow_rejects_product_adapter_execution(self) -> None:
        fake_command = (
            "python3 tools/regex_oracle.py run "
            "--fixtures tools/fixtures/regex-oracles.jsonl "
            "--adapter fixture-self=tools/tests/fakes/regex_oracle_adapter.py "
            '--report "$RUNNER_TEMP/regex-oracle-smoke.jsonl"'
        )
        workflow = self.mutate_workflow(
            f"        run: {fake_command}",
            (
                f"        run: {fake_command}\n"
                "      - name: Forbidden product adapter\n"
                "        run: python3 tools/regex_oracle.py run "
                "--fixtures tools/fixtures/regex-oracles.jsonl "
                "--adapter ubo=unavailable\n"
            ),
        )
        with self.assertRaisesRegex(
            reference_check.WorkflowCheckError,
            "pinned product contract",
        ):
            self.check(workflow)
