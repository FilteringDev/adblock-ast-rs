"""Repository hygiene tests for reference tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock

from reference_check_test_support import GitFixture, reference_check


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
        (manifest_directory / "diff-update-sources.toml").write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    "[[source]]",
                    'key = "diff-fixture"',
                    'environment = "ADBLOCK_AST_DIFF_FIXTURE_ROOT"',
                    'repository = "example/diff-fixture"',
                    'url = "https://example.invalid/diff-fixture.git"',
                    'commit = "' + ("9" * 40) + '"',
                    'snapshot = "2026-12-09"',
                    'license = "MIT"',
                    'admitted_use = "behavior-only"',
                    'authority = "diff fixture"',
                    "history = false",
                    "blobs = [",
                    '  { path = "diff.txt", sha = "' + ("a" * 40) + '" },',
                    "]",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        oracle_manifest = self.write_oracle_manifest()
        (manifest_directory / "regex-oracle-sources.toml").write_text(
            oracle_manifest.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        extended_manifest = self.write_oracle_manifest(
            key="extended-css-fixture",
            repository="example/extended-css-fixture",
            environment="ADBLOCK_AST_EXTENDED_CSS_FIXTURE_ROOT",
        ).read_text(encoding="utf-8")
        for old, new in (("3" * 40, "6" * 40), ("4" * 40, "7" * 40), ("5" * 40, "8" * 40)):
            extended_manifest = extended_manifest.replace(old, new)
        (manifest_directory / "extended-css-oracle-sources.toml").write_text(
            extended_manifest,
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
    def test_repository_hygiene_rejects_exact_oracle_blob_copy(self) -> None:
        self.prepare_project()
        contents = b"exact oracle blob contents\n"
        copied = self.project / "oracle-copy.txt"
        copied.write_bytes(contents)
        manifest_path = self.project / "tools" / "regex-oracle-sources.toml"
        manifest = manifest_path.read_text(encoding="utf-8").replace(
            "5" * 40,
            reference_check.git_blob_sha(contents),
        )
        manifest_path.write_text(manifest, encoding="utf-8")
        self.git(
            self.project,
            "add",
            "oracle-copy.txt",
            "tools/regex-oracle-sources.toml",
        )
        self.git(self.project, "commit", "-q", "-m", "copied oracle blob")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError,
            r"matches reference blob: oracle-copy\.txt",
        ):
            reference_check.check_repository(self.project)
    def test_repository_hygiene_rejects_exact_extended_css_blob_copy(self) -> None:
        self.prepare_project()
        contents = b"exact extended CSS blob contents\n"
        copied = self.project / "extended-css-copy.txt"
        copied.write_bytes(contents)
        manifest_path = (
            self.project / "tools" / "extended-css-oracle-sources.toml"
        )
        manifest = manifest_path.read_text(encoding="utf-8").replace(
            "8" * 40,
            reference_check.git_blob_sha(contents),
        )
        manifest_path.write_text(manifest, encoding="utf-8")
        self.git(
            self.project,
            "add",
            "extended-css-copy.txt",
            "tools/extended-css-oracle-sources.toml",
        )
        self.git(self.project, "commit", "-q", "-m", "copied extended CSS blob")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError,
            r"matches reference blob: extended-css-copy\.txt",
        ):
            reference_check.check_repository(self.project)
    def test_repository_hygiene_rejects_exact_diff_update_blob_copy(self) -> None:
        self.prepare_project()
        contents = b"exact diff update blob contents\n"
        copied = self.project / "diff-update-copy.txt"
        copied.write_bytes(contents)
        manifest_path = self.project / "tools" / "diff-update-sources.toml"
        manifest = manifest_path.read_text(encoding="utf-8").replace(
            "a" * 40,
            reference_check.git_blob_sha(contents),
        )
        manifest_path.write_text(manifest, encoding="utf-8")
        self.git(
            self.project,
            "add",
            "diff-update-copy.txt",
            "tools/diff-update-sources.toml",
        )
        self.git(self.project, "commit", "-q", "-m", "copied diff update blob")

        with self.assertRaisesRegex(
            reference_check.RepositoryHygieneError,
            r"matches reference blob: diff-update-copy\.txt",
        ):
            reference_check.check_repository(self.project)
    def test_package_provenance_rejects_exact_extended_css_blob_copy(self) -> None:
        self.prepare_project()
        contents = b"exact packaged extended CSS blob contents\n"
        (self.project / "extended-css-package-copy.txt").write_bytes(contents)
        manifest_path = (
            self.project / "tools" / "extended-css-oracle-sources.toml"
        )
        manifest = manifest_path.read_text(encoding="utf-8").replace(
            "8" * 40,
            reference_check.git_blob_sha(contents),
        )
        manifest_path.write_text(manifest, encoding="utf-8")
        completed = subprocess.CompletedProcess(
            ["cargo"],
            0,
            stdout="extended-css-package-copy.txt\n",
            stderr="",
        )

        with mock.patch.object(reference_check, "_run", return_value=completed):
            with self.assertRaisesRegex(
                reference_check.PackageContentError,
                r"matches reference blob: extended-css-package-copy\.txt",
            ):
                reference_check.check_package(self.project)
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
