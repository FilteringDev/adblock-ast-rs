"""Tests for the external reference verification utility."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import reference_check  # noqa: E402


class GitFixture(unittest.TestCase):
    """Create isolated project and reference repositories without /tmp."""

    def setUp(self) -> None:
        test_directory = Path(__file__).resolve().parent
        self.temporary_directory = tempfile.TemporaryDirectory(
            prefix="reference-check-test-", dir=test_directory
        )
        self.base = Path(self.temporary_directory.name)
        self.project = self.base / "project"
        self.reference = self.base / "reference"
        self.project.mkdir()
        self.reference.mkdir()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def git(self, repository: Path, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", os.fspath(repository), *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=f"git command failed: {' '.join(arguments)}\n{result.stderr}",
        )
        return result.stdout.strip()

    def initialize_repository(self, repository: Path) -> None:
        self.git(repository, "init", "-q")
        self.git(repository, "config", "user.email", "tests@example.invalid")
        self.git(repository, "config", "user.name", "Reference Check Tests")

    def commit_file(self, repository: Path, name: str, contents: bytes) -> tuple[str, str]:
        (repository / name).write_bytes(contents)
        self.git(repository, "add", name)
        self.git(repository, "commit", "-q", "-m", "fixture")
        commit = self.git(repository, "rev-parse", "HEAD")
        blob = self.git(repository, "rev-parse", f"HEAD:{name}")
        return commit, blob

    def write_manifest(
        self,
        *,
        commit: str,
        blob: str,
        environment: str = "ADBLOCK_AST_FIXTURE_ROOT",
        blob_path: str = "reference.txt",
        snapshot: str = "2026-12-09",
        key: str = "fixture",
        repository: str = "example/reference",
        admitted_use: str = "behavior-only",
        history: bool = False,
    ) -> Path:
        manifest = self.base / "reference-sources.toml"
        manifest.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    '[[source]]',
                    f'key = "{key}"',
                    f'environment = "{environment}"',
                    f'repository = "{repository}"',
                    'url = "https://example.invalid/reference.git"',
                    f'commit = "{commit}"',
                    f'snapshot = "{snapshot}"',
                    'license = "MIT"',
                    f'admitted_use = "{admitted_use}"',
                    'authority = "test fixture"',
                    f"history = {str(history).lower()}",
                    "blobs = [",
                    f'  {{ path = "{blob_path}", sha = "{blob}" }},',
                    "]",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        return manifest

    def prepare_reference(self) -> tuple[Path, str, str]:
        self.initialize_repository(self.reference)
        commit, blob = self.commit_file(self.reference, "reference.txt", b"verified\n")
        return self.write_manifest(commit=commit, blob=blob), commit, blob


class VerifyTests(GitFixture):
    def test_verify_valid_checkout(self) -> None:
        manifest, _, _ = self.prepare_reference()

        sources = reference_check.verify_references(
            manifest,
            project_root=self.project,
            environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
        )

        self.assertEqual([source.key for source in sources], ["fixture"])
        self.assertEqual(sources[0].snapshot, "2026-12-09")

    def test_manifest_rejects_invalid_snapshot(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        manifest = self.write_manifest(
            commit=commit,
            blob=blob,
            snapshot="2026-02-30",
        )

        with self.assertRaisesRegex(reference_check.ManifestError, "snapshot"):
            reference_check.load_manifest(manifest)

    def test_manifest_rejects_duplicate_source_environment(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        first = manifest.read_text(encoding="utf-8")
        second = first.removeprefix("schema_version = 1\n")
        second = second.replace('key = "fixture"', 'key = "second"', 1)
        second = second.replace(
            'repository = "example/reference"',
            'repository = "example/second"',
            1,
        )
        manifest.write_text(first + second, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "environments"):
            reference_check.load_manifest(manifest)

    def test_manifest_rejects_duplicate_source_repository(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        first = manifest.read_text(encoding="utf-8")
        second = first.removeprefix("schema_version = 1\n")
        second = second.replace('key = "fixture"', 'key = "second"', 1)
        second = second.replace(
            'environment = "ADBLOCK_AST_FIXTURE_ROOT"',
            'environment = "ADBLOCK_AST_SECOND_ROOT"',
            1,
        )
        manifest.write_text(first + second, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "repositories"):
            reference_check.load_manifest(manifest)

    def test_manifest_rejects_duplicate_blob_path(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        contents = manifest.read_text(encoding="utf-8")
        contents = contents.replace(
            f'  {{ path = "reference.txt", sha = "{blob}" }},',
            "\n".join(
                [
                    f'  {{ path = "reference.txt", sha = "{blob}" }},',
                    f'  {{ path = "reference.txt", sha = "{blob}" }},',
                ]
            ),
        )
        manifest.write_text(contents, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "duplicate blob"):
            reference_check.load_manifest(manifest)

    def test_manifest_rejects_nonconforming_environment(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        self.write_manifest(
            commit=commit,
            blob=blob,
            environment="TEST_REFERENCE_ROOT",
        )

        with self.assertRaisesRegex(reference_check.ManifestError, "environment"):
            reference_check.load_manifest(manifest)

    def test_manifest_requires_admitted_use(self) -> None:
        manifest, _, _ = self.prepare_reference()
        contents = manifest.read_text(encoding="utf-8").replace(
            'admitted_use = "behavior-only"\n', ""
        )
        manifest.write_text(contents, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "admitted_use"):
            reference_check.load_manifest(manifest)

    def test_manifest_rejects_unknown_license_use_pair(self) -> None:
        manifest, commit, blob = self.prepare_reference()
        self.write_manifest(
            commit=commit,
            blob=blob,
            admitted_use="implementation-copying",
        )

        with self.assertRaisesRegex(
            reference_check.ManifestError, "license/admitted_use"
        ):
            reference_check.load_manifest(manifest)

    def test_manifest_distinguishes_mit_compatibility_data_blob(self) -> None:
        manifest, _, blob = self.prepare_reference()
        contents = manifest.read_text(encoding="utf-8")
        contents = contents.replace(
            'admitted_use = "behavior-only"',
            'admitted_use = "behavior-and-compatibility-data"',
            1,
        )
        contents = contents.replace(
            f'sha = "{blob}"',
            f'sha = "{blob}", admitted_use = "compatibility-data"',
            1,
        )
        manifest.write_text(contents, encoding="utf-8")

        source = reference_check.load_manifest(manifest)[0]

        self.assertEqual(source.blobs[0].admitted_use, "compatibility-data")

    def test_manifest_rejects_compatibility_data_without_explicit_blob_use(self) -> None:
        manifest, _, _ = self.prepare_reference()
        contents = manifest.read_text(encoding="utf-8").replace(
            'admitted_use = "behavior-only"',
            'admitted_use = "behavior-and-compatibility-data"',
            1,
        )
        manifest.write_text(contents, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "blob admitted_use"):
            reference_check.load_manifest(manifest)

    def test_verify_rejects_missing_environment(self) -> None:
        manifest, _, _ = self.prepare_reference()

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "is not set"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={},
            )

    def test_verify_rejects_checkout_inside_project(self) -> None:
        self.initialize_repository(self.project)
        commit, blob = self.commit_file(self.project, "reference.txt", b"inside\n")
        manifest = self.write_manifest(commit=commit, blob=blob)

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "inside the project"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.project)},
            )

    def test_verify_rejects_symlink_into_project(self) -> None:
        self.initialize_repository(self.project)
        commit, blob = self.commit_file(self.project, "reference.txt", b"inside\n")
        manifest = self.write_manifest(commit=commit, blob=blob)
        symlink = self.base / "reference-link"
        symlink.symlink_to(self.project, target_is_directory=True)

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "inside the project"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(symlink)},
            )

    def test_verify_rejects_dirty_reference(self) -> None:
        manifest, _, _ = self.prepare_reference()
        (self.reference / "untracked.txt").write_text("dirty\n", encoding="utf-8")

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "dirty worktree"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
            )

    def test_verify_rejects_wrong_commit(self) -> None:
        manifest, _, _ = self.prepare_reference()
        self.commit_file(self.reference, "later.txt", b"later\n")

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "HEAD does not match"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
            )

    def test_verify_rejects_wrong_blob_sha(self) -> None:
        self.initialize_repository(self.reference)
        commit, _ = self.commit_file(self.reference, "reference.txt", b"verified\n")
        wrong_blob = "0" * 40
        manifest = self.write_manifest(commit=commit, blob=wrong_blob)

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "blob 1 SHA"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
            )

    def test_verify_rejects_shallow_history_checkout(self) -> None:
        self.initialize_repository(self.reference)
        commit, blob = self.commit_file(
            self.reference, "reference.txt", b"history\n"
        )
        manifest = self.write_manifest(
            commit=commit,
            blob=blob,
            history=True,
        )
        (self.reference / ".git" / "shallow").write_text(
            f"{commit}\n", encoding="utf-8"
        )

        with self.assertRaisesRegex(
            reference_check.ReferenceVerificationError, "history checkout is shallow"
        ):
            reference_check.verify_references(
                manifest,
                project_root=self.project,
                environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
            )


class RepositoryHygieneTests(GitFixture):
    def prepare_project(self) -> None:
        manifest_directory = self.project / "tools"
        manifest_directory.mkdir(parents=True)
        (manifest_directory / "reference-sources.toml").write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    "[[source]]",
                    'key = "fixture"',
                    'environment = "ADBLOCK_AST_FIXTURE_ROOT"',
                    'repository = "example/reference"',
                    'url = "https://example.invalid/reference.git"',
                    'commit = "' + ("1" * 40) + '"',
                    'snapshot = "2026-12-09"',
                    'license = "MIT"',
                    'admitted_use = "behavior-only"',
                    'authority = "fixture"',
                    "history = false",
                    "blobs = [",
                    '  { path = "source.txt", sha = "' + ("0" * 40) + '" },',
                    "]",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        self.initialize_repository(self.project)
        self.git(self.project, "add", ".")
        self.git(
            self.project,
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Reference Check Tests",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "fixture",
        )

    def test_repository_hygiene_accepts_textual_references(self) -> None:
        self.prepare_project()
        (self.project / "README.txt").write_text(
            "agtree tsurlfilter uBlock .references\n", encoding="utf-8"
        )
        self.git(self.project, "add", "README.txt")
        self.git(self.project, "commit", "-q", "-m", "text only")

        reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_tracked_reference_root(self) -> None:
        self.prepare_project()
        reference_directory = self.project / "vendor" / "agtree"
        reference_directory.mkdir(parents=True)
        (reference_directory / "source.ts").write_text("copy\n", encoding="utf-8")
        self.git(self.project, "add", "vendor/agtree/source.ts")
        self.git(self.project, "commit", "-q", "-m", "reference")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"vendor/agtree/source\.ts"
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_gitmodules(self) -> None:
        self.prepare_project()
        (self.project / ".gitmodules").write_text(
            "[submodule]\n", encoding="utf-8"
        )

        with self.assertRaisesRegex(reference_check.RepositoryHygieneError, ".gitmodules"):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_nested_git_directory(self) -> None:
        self.prepare_project()
        nested = self.project / "vendor" / "nested"
        nested.mkdir(parents=True)
        self.initialize_repository(nested)

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"vendor/nested/\.git"
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_nested_git_file(self) -> None:
        self.prepare_project()
        nested = self.project / "vendor" / "nested"
        nested.mkdir(parents=True)
        (nested / ".git").write_text("gitdir: elsewhere\n", encoding="utf-8")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"vendor/nested/\.git"
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_symlink_escape(self) -> None:
        self.prepare_project()
        outside = self.base / "outside"
        outside.mkdir()
        (self.project / "escaped").symlink_to(outside, target_is_directory=True)

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"symlink escapes project: escaped"
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_tracked_symlink_escape(self) -> None:
        self.prepare_project()
        outside = self.base / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        (self.project / "escaped.txt").symlink_to(outside)
        self.git(self.project, "add", "escaped.txt")
        self.git(self.project, "commit", "-q", "-m", "escaped symlink")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError,
            r"symlink escapes project: escaped\.txt",
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_exact_reference_blob_copy(self) -> None:
        self.prepare_project()
        contents = b"exact external blob contents\n"
        copied = self.project / "renamed-copy.txt"
        copied.write_bytes(contents)
        manifest_path = self.project / "tools" / "reference-sources.toml"
        manifest = manifest_path.read_text(encoding="utf-8").replace(
            "0" * 40,
            reference_check.git_blob_sha(contents),
        )
        manifest_path.write_text(manifest, encoding="utf-8")
        self.git(self.project, "add", "renamed-copy.txt", "tools/reference-sources.toml")
        self.git(self.project, "commit", "-q", "-m", "copied blob")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError,
            r"matches reference blob: renamed-copy\.txt",
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_untracked_reference_directory(self) -> None:
        self.prepare_project()
        reference_directory = self.project / "vendor" / "Scriptlets"
        reference_directory.mkdir(parents=True)

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"vendor/Scriptlets"
        ):
            reference_check.check_repository(self.project)

    def test_repository_hygiene_rejects_ignored_reference_directory(self) -> None:
        self.prepare_project()
        (self.project / ".gitignore").write_text("ignored/*\n", encoding="utf-8")
        reference_directory = self.project / "ignored" / "uBlock.wiki"
        reference_directory.mkdir(parents=True)

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError, r"ignored/uBlock\.wiki"
        ):
            reference_check.check_repository(self.project)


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


class PinFreshnessTests(GitFixture):
    def test_pin_freshness_matches_current_head(self) -> None:
        manifest, commit, _ = self.prepare_reference()
        completed = subprocess.CompletedProcess(
            ["git"], 0, stdout=f"{commit}\tHEAD\n", stderr=""
        )

        with mock.patch.object(reference_check, "_run", return_value=completed) as run:
            results = reference_check.pin_freshness(manifest)

        self.assertEqual(results[0].current, commit)
        command = run.call_args.args[0]
        self.assertEqual(
            command,
            ["git", "ls-remote", "https://example.invalid/reference.git", "HEAD"],
        )

    def test_pin_freshness_subcommand_fails_for_stale_pin(self) -> None:
        manifest, _, _ = self.prepare_reference()
        current = "1" * 40
        completed = subprocess.CompletedProcess(
            ["git"], 0, stdout=f"{current}\tHEAD\n", stderr=""
        )
        stdout = StringIO()

        with (
            mock.patch.object(reference_check, "_run", return_value=completed),
            redirect_stdout(stdout),
        ):
            status = reference_check.main(
                ["pin-freshness", "--manifest", os.fspath(manifest)]
            )

        self.assertEqual(status, 1)
        fields = stdout.getvalue().split()
        self.assertEqual(fields[0], "fixture")
        self.assertEqual(fields[2], current)
        self.assertEqual(len(fields), 3)

    def test_pin_freshness_sanitizes_network_failure(self) -> None:
        manifest, _, _ = self.prepare_reference()
        completed = subprocess.CompletedProcess(
            ["git"],
            128,
            stdout="",
            stderr="/private/host/path: network secret\n",
        )
        stderr = StringIO()

        with (
            mock.patch.object(reference_check, "_run", return_value=completed),
            redirect_stderr(stderr),
        ):
            status = reference_check.main(
                ["pin-freshness", "--manifest", os.fspath(manifest)]
            )

        self.assertEqual(status, 1)
        self.assertIn("remote HEAD could not be queried", stderr.getvalue())
        self.assertNotIn("/private/host/path", stderr.getvalue())


class PackageContentTests(unittest.TestCase):
    def test_package_filter_accepts_normal_files(self) -> None:
        reference_check.check_package_list("Cargo.toml\nsrc/lib.rs\nLICENSE\n")

    def test_package_filter_rejects_forbidden_components(self) -> None:
        for path in (
            "tools/reference_check.py",
            ".github/workflows/check.yml",
            ".gitmodules",
            "vendor/agtree/source.ts",
            "uBlock.wiki/Home.md",
        ):
            with self.subTest(path=path), self.assertRaisesRegex(
                reference_check.PackageContentError, path.replace(".", r"\.")
            ):
                reference_check.check_package_list(path + "\n")

    def test_check_package_does_not_print_raw_subprocess_output(self) -> None:
        completed = subprocess.CompletedProcess(
            ["cargo"], 0, stdout="tools/private-output.txt\n", stderr="/host/secret\n"
        )
        with mock.patch.object(reference_check, "_run", return_value=completed):
            with self.assertRaises(reference_check.PackageContentError) as caught:
                reference_check.check_package(Path("project"))

        self.assertIn("tools/private-output.txt", str(caught.exception))
        self.assertNotIn("/host/secret", str(caught.exception))


class PackageProvenanceTests(GitFixture):
    def test_package_filter_skips_virtual_generated_entry(self) -> None:
        manifest, _, _ = self.prepare_reference()
        sources = reference_check.load_manifest(manifest)

        reference_check.check_package_provenance(
            "Cargo.toml.orig\n",
            self.project,
            sources,
        )

    def test_package_filter_rejects_exact_reference_blob_copy(self) -> None:
        manifest, _, blob = self.prepare_reference()
        copied = self.project / "renamed-copy.txt"
        copied.write_bytes(b"verified\n")
        sources = reference_check.load_manifest(manifest)

        with self.assertRaisesRegex(
            reference_check.PackageContentError,
            r"matches reference blob: renamed-copy\.txt",
        ):
            reference_check.check_package_provenance(
                "renamed-copy.txt\n",
                self.project,
                sources,
            )

    def test_package_filter_does_not_ignore_other_missing_files(self) -> None:
        manifest, _, _ = self.prepare_reference()
        sources = reference_check.load_manifest(manifest)

        with self.assertRaisesRegex(
            reference_check.PackageContentError,
            r"package file could not be inspected: missing\.rs",
        ):
            reference_check.check_package_provenance(
                "missing.rs\n",
                self.project,
                sources,
            )


if __name__ == "__main__":
    unittest.main()
