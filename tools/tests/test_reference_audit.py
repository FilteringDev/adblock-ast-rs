"""Tests for bounded cached-reference inventory tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import reference_audit  # noqa: E402


class ReferenceAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        test_directory = Path(__file__).resolve().parent
        self.temporary_directory = tempfile.TemporaryDirectory(
            prefix="reference-audit-test-", dir=test_directory
        )
        self.base = Path(self.temporary_directory.name)
        self.project = self.base / "project"
        self.cache = self.base / "cache"
        self.project.mkdir()
        self.cache.mkdir()
        self.repository = self.cache / "example"
        self.repository.mkdir()
        self.initialize_repository(self.repository)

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
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def initialize_repository(self, repository: Path) -> None:
        self.git(repository, "init", "-q")
        self.git(repository, "config", "user.email", "tests@example.invalid")
        self.git(repository, "config", "user.name", "Reference Audit Tests")

    def commit_file(
        self,
        repository: Path,
        name: str,
        contents: bytes,
    ) -> tuple[str, str]:
        (repository / name).write_bytes(contents)
        self.git(repository, "add", name)
        self.git(repository, "commit", "-q", "-m", name)
        return (
            self.git(repository, "rev-parse", "HEAD"),
            self.git(repository, "rev-parse", f"HEAD:{name}"),
        )

    def commit_oracle_parent(self, contents: bytes) -> tuple[str, str]:
        for name in ("LICENSE", "package.json", "reference.txt"):
            (self.repository / name).write_bytes(contents)
        self.git(self.repository, "add", ".")
        self.git(self.repository, "commit", "-q", "-m", "oracle-parent")
        return (
            self.git(self.repository, "rev-parse", "HEAD"),
            self.git(self.repository, "rev-parse", "HEAD:LICENSE"),
        )

    def write_manifest(
        self,
        *,
        commit: str,
        blob: str,
        oracle: bool = False,
        submodule: tuple[str, str] | None = None,
    ) -> Path:
        manifest = self.project / "reference-sources.toml"
        if oracle:
            lines = [
                "schema_version = 1",
                "[[source]]",
                'key = "fixture-oracle"',
                'provider = "github"',
                'repository = "example/reference"',
                'checkout = "https://github.com/example/reference"',
                'environment = "ADBLOCK_AST_FIXTURE_ORACLE_ROOT"',
                'adapter = "fixture-oracle"',
                f'commit = "{commit}"',
                'snapshot = "2026-12-10"',
                'license = "GPL-3.0"',
                'admitted_use = "behavior-only"',
                'authority = "fixture oracle"',
                "blobs = [",
                f'  {{ kind = "license", path = "LICENSE", sha = "{blob}" }},',
                f'  {{ kind = "manifest", path = "package.json", sha = "{blob}" }},',
                f'  {{ kind = "code-entry", path = "reference.txt", sha = "{blob}" }},',
                "]",
            ]
        else:
            lines = [
                "schema_version = 1",
                "[[source]]",
                'key = "fixture"',
                'environment = "ADBLOCK_AST_FIXTURE_ROOT"',
                'repository = "example/reference"',
                'url = "https://github.com/example/reference.git"',
                f'commit = "{commit}"',
                'snapshot = "2026-12-10"',
                'license = "MIT"',
                'admitted_use = "behavior-only"',
                'authority = "fixture reference"',
                "history = false",
                "blobs = [",
                f'  {{ path = "reference.txt", sha = "{blob}" }},',
                "]",
            ]
        if submodule is not None:
            path, child_commit = submodule
            lines.extend(
                [
                    "submodules = [",
                    f'  {{ path = "{path}", provider = "github", '
                    'repository = "example/child", '
                    'checkout = "https://github.com/example/child", '
                    f'commit = "{child_commit}" }},',
                    "]",
                ]
            )
        lines.append("")
        manifest.write_text("\n".join(lines), encoding="utf-8")
        return manifest

    def test_exact_pin_and_blob_are_reported(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        self.git(
            self.repository,
            "remote",
            "add",
            "origin",
            "https://github.com/example/reference.git",
        )
        manifest = self.write_manifest(commit=commit, blob=blob)

        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )

        self.assertEqual(report["summary"]["repositories"], 1)
        self.assertEqual(report["summary"]["manifest_matched"], 1)
        item = report["repositories"][0]
        self.assertEqual(item["head"], commit)
        self.assertFalse(item["dirty"])
        self.assertEqual(item["manifest_matches"][0]["head_relation"], "exact")
        self.assertEqual(
            item["manifest_matches"][0]["selected_blobs_at_pin"]["status"],
            "matched",
        )

    def test_cached_head_drift_keeps_pin_comparison_separate(self) -> None:
        pin, blob = self.commit_file(
            self.repository, "reference.txt", b"pinned\n"
        )
        self.git(
            self.repository,
            "remote",
            "add",
            "origin",
            "https://github.com/example/reference.git",
        )
        head, _ = self.commit_file(self.repository, "reference.txt", b"current\n")
        manifest = self.write_manifest(commit=pin, blob=blob)

        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )

        match = report["repositories"][0]["manifest_matches"][0]
        self.assertEqual(match["head_relation"], "pin_is_ancestor")
        self.assertEqual(match["selected_blobs_at_pin"]["status"], "matched")
        self.assertEqual(match["selected_blobs_at_head"]["status"], "drifted")
        self.assertEqual(report["summary"]["pin_or_head_drifted"], 1)
        self.assertEqual(head, report["repositories"][0]["head"])

    def test_discovers_nested_clean_submodule_by_parent_manifest(self) -> None:
        _, blob = self.commit_oracle_parent(b"parent\n")
        self.git(
            self.repository,
            "remote",
            "add",
            "origin",
            "https://github.com/example/reference.git",
        )
        child = self.base / "child"
        child.mkdir()
        self.initialize_repository(child)
        child_commit, _ = self.commit_file(child, "child.txt", b"child\n")
        subprocess.run(
            [
                "git",
                "-C",
                os.fspath(self.repository),
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                os.fspath(child),
                "nested",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        self.git(self.repository, "config", "-f", ".gitmodules",
                 "submodule.nested.url", "https://github.com/example/child")
        self.git(self.repository, "add", ".gitmodules", "nested")
        self.git(self.repository, "commit", "-q", "-m", "nested")
        parent_head = self.git(self.repository, "rev-parse", "HEAD")
        self.write_manifest(
            commit=parent_head,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )

        report = reference_audit.audit(
            self.cache,
            [self.project / "reference-sources.toml"],
            project_root=self.project,
        )

        nested = next(item for item in report["repositories"] if item["path"].endswith("nested"))
        match = nested["manifest_matches"][0]
        self.assertEqual(match["kind"], "submodule")
        self.assertEqual(match["head_relation"], "exact")

    def test_submodule_match_excludes_conflicting_standalone_pin(self) -> None:
        _, blob = self.commit_oracle_parent(b"parent\n")
        self.git(
            self.repository,
            "remote",
            "add",
            "origin",
            "https://github.com/example/reference.git",
        )
        child = self.base / "child"
        child.mkdir()
        self.initialize_repository(child)
        standalone_pin, _ = self.commit_file(child, "first.txt", b"first\n")
        child_commit, _ = self.commit_file(child, "second.txt", b"second\n")
        subprocess.run(
            [
                "git",
                "-C",
                os.fspath(self.repository),
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                os.fspath(child),
                "nested",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        self.git(self.repository, "config", "-f", ".gitmodules",
                 "submodule.nested.url", "https://github.com/example/child")
        self.git(self.repository, "add", ".gitmodules", "nested")
        self.git(self.repository, "commit", "-q", "-m", "nested")
        parent_head = self.git(self.repository, "rev-parse", "HEAD")
        parent_manifest = self.write_manifest(
            commit=parent_head,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )
        direct_manifest = self.base / "direct-child.toml"
        direct_blob = self.git(
            child,
            "rev-parse",
            f"{standalone_pin}:first.txt",
        )
        direct_manifest.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    "[[source]]",
                    'key = "direct-child"',
                    'environment = "ADBLOCK_AST_DIRECT_CHILD_ROOT"',
                    'repository = "example/child"',
                    'url = "https://github.com/example/child"',
                    f'commit = "{standalone_pin}"',
                    'snapshot = "2026-12-10"',
                    'license = "MIT"',
                    'admitted_use = "behavior-only"',
                    'authority = "standalone child fixture"',
                    "history = false",
                    "blobs = [",
                    f'  {{ path = "first.txt", sha = "{direct_blob}" }},',
                    "]",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        report = reference_audit.audit(
            self.cache,
            [parent_manifest, direct_manifest],
            project_root=self.project,
        )

        nested = next(
            item for item in report["repositories"]
            if item["path"] == "example/nested"
        )
        self.assertEqual(len(nested["manifest_matches"]), 1)
        self.assertEqual(nested["manifest_matches"][0]["kind"], "submodule")
        self.assertEqual(nested["manifest_matches"][0]["head_relation"], "exact")
        self.assertEqual(report["summary"]["pin_or_head_drifted"], 0)

    def test_rejects_project_internal_root(self) -> None:
        manifest = self.write_manifest(commit="1" * 40, blob="2" * 40)
        (self.project / "nested").mkdir()

        with self.assertRaisesRegex(reference_audit.ReferenceAuditError, "outside"):
            reference_audit.audit(
                self.project,
                [manifest],
                project_root=self.project,
            )

    def test_rejects_dirty_submodule_worktree_but_reports_self_clean(self) -> None:
        _, blob = self.commit_oracle_parent(b"parent\n")
        self.git(
            self.repository,
            "remote",
            "add",
            "origin",
            "https://github.com/example/reference.git",
        )
        child = self.cache / "child"
        child.mkdir()
        self.initialize_repository(child)
        child_commit, _ = self.commit_file(child, "child.txt", b"child\n")
        subprocess.run(
            [
                "git",
                "-C",
                os.fspath(self.repository),
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                os.fspath(child),
                "nested",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        self.git(self.repository, "add", ".gitmodules", "nested")
        self.git(self.repository, "commit", "-q", "-m", "submodule")
        parent_head = self.git(self.repository, "rev-parse", "HEAD")
        manifest = self.write_manifest(
            commit=parent_head,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )
        (self.repository / "nested" / "child.txt").write_text(
            "dirty\n", encoding="utf-8"
        )

        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        parent = next(
            item
            for item in report["repositories"]
            if item["path"] == "example"
        )
        self.assertTrue(parent["dirty"])
        self.assertFalse(parent["self_dirty"])
        self.assertEqual(parent["head"], parent_head)
        self.assertEqual(parent["manifest_matches"][0]["head_relation"], "exact")
        self.assertEqual(parent["manifest_matches"][0]["selected_blobs_at_pin"]["status"], "matched")


if __name__ == "__main__":
    unittest.main()
