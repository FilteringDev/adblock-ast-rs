"""Checkout verification tests for reference tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock

from reference_check_test_support import GitFixture, reference_check


class VerificationTests(GitFixture):
    def test_verify_valid_checkout(self) -> None:
        manifest, _, _ = self.prepare_reference()

        sources = reference_check.verify_references(
            manifest,
            project_root=self.project,
            environment={"ADBLOCK_AST_FIXTURE_ROOT": os.fspath(self.reference)},
        )

        self.assertEqual([source.key for source in sources], ["fixture"])
        self.assertEqual(sources[0].snapshot, "2026-12-09")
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


class OracleVerificationTests(GitFixture):
    def test_verify_valid_oracle_checkout_and_submodule(self) -> None:
        manifest, _, submodule_root = self.prepare_oracle_reference(
            with_submodule=True
        )
        self.assertIsNotNone(submodule_root)

        sources = reference_check.verify_oracle_references(
            manifest,
            project_root=self.project,
            environment={
                "ADBLOCK_AST_ORACLE_FIXTURE_ROOT": os.fspath(self.reference)
            },
        )

        self.assertEqual(sources[0].submodules[0].path, "nested-oracle")
    def test_verify_oracle_rejects_missing_inside_dirty_wrong_head_and_blob(
        self,
    ) -> None:
        manifest, commit, _ = self.prepare_oracle_reference()
        environment = {
            "ADBLOCK_AST_ORACLE_FIXTURE_ROOT": os.fspath(self.reference)
        }
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError, "is not set"
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment={},
            )

        self.initialize_repository(self.project)
        self.commit_file(self.project, "inside.txt", b"inside\n")
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError, "inside the project"
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment={
                    "ADBLOCK_AST_ORACLE_FIXTURE_ROOT": os.fspath(self.project)
                },
            )

        (self.reference / "dirty.txt").write_text("dirty\n", encoding="utf-8")
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError, "dirty worktree"
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment=environment,
            )
        (self.reference / "dirty.txt").unlink()

        self.commit_file(self.reference, "later.txt", b"later\n")
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError, "HEAD does not match"
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment=environment,
            )

        original = manifest.read_text(encoding="utf-8")
        self.git(self.reference, "reset", "--hard", commit)
        license_blob = self.git(
            self.reference,
            "rev-parse",
            f"{commit}:LICENSE",
        )
        manifest.write_text(
            original.replace(license_blob, "f" * 40),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError, "blob 1 SHA"
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment=environment,
            )
    def test_verify_oracle_rejects_wrong_or_dirty_submodule(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference(with_submodule=True)
        environment = {
            "ADBLOCK_AST_ORACLE_FIXTURE_ROOT": os.fspath(self.reference)
        }
        nested = self.reference / "nested-oracle"
        self.git(nested, "config", "user.email", "tests@example.invalid")
        self.git(nested, "config", "user.name", "Reference Check Tests")
        self.commit_file(nested, "later.txt", b"later\n")
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError,
            "submodule HEAD does not match",
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment=environment,
            )

        self.git(nested, "reset", "--hard", "HEAD~1")
        (nested / "dirty.txt").write_text("dirty\n", encoding="utf-8")
        with self.assertRaisesRegex(
            reference_check.OracleVerificationError,
            "submodule has a dirty worktree",
        ):
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment=environment,
            )
    def test_verify_oracle_sanitizes_checkout_failures(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        with self.assertRaises(reference_check.OracleVerificationError) as caught:
            reference_check.verify_oracle_references(
                manifest,
                project_root=self.project,
                environment={
                    "ADBLOCK_AST_ORACLE_FIXTURE_ROOT": os.fspath(
                        self.reference / "missing-private-path"
                    )
                },
            )

        self.assertNotIn(
            "missing-private-path",
            str(caught.exception),
        )
