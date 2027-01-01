"""Tests for bounded cached-reference inventory tooling."""

from __future__ import annotations

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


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

    def git_with_input(
        self,
        repository: Path,
        arguments: tuple[str, ...],
        contents: bytes,
    ) -> str:
        result = subprocess.run(
            ["git", "-C", os.fspath(repository), *arguments],
            input=contents,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode().strip()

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
    def test_replacement_refs_cannot_change_committed_evidence(self) -> None:
        pin, blob = self.commit_oracle_parent(b"original\n")
        child = self.base / "child"
        child.mkdir()
        self.initialize_repository(child)
        child_commit, _ = self.commit_file(child, "child.txt", b"child\n")
        replacement_child = self.base / "replacement-child"
        replacement_child.mkdir()
        self.initialize_repository(replacement_child)
        replacement_commit, _ = self.commit_file(
            replacement_child, "replacement.txt", b"replacement\n"
        )
        self.git(
            self.repository,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{child_commit},nested",
        )
        self.git(self.repository, "commit", "-q", "-m", "gitlink")
        head = self.git(self.repository, "rev-parse", "HEAD")
        for name in ("LICENSE", "package.json", "reference.txt"):
            (self.repository / name).write_bytes(b"replacement\n")
        self.git(
            self.repository,
            "update-index",
            "--cacheinfo",
            f"160000,{replacement_commit},nested",
        )
        self.git(self.repository, "add", ".")
        self.git(self.repository, "commit", "-q", "-m", "replacement")
        replacement_tree = self.git(self.repository, "rev-parse", "HEAD^{tree}")
        replacement_pin = self.git_with_input(
            self.repository,
            ("commit-tree", replacement_tree, "-m", "replacement-pin"),
            b"",
        )
        replacement_head = self.git_with_input(
            self.repository,
            ("commit-tree", replacement_tree, "-m", "replacement-head"),
            b"",
        )
        self.git(self.repository, "reset", "-q", "--hard", head)
        self.git(self.repository, "replace", pin, replacement_pin)
        self.git(self.repository, "replace", head, replacement_head)
        manifest = self.write_manifest(
            commit=pin,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        parent = next(
            item for item in report["repositories"] if item["path"] == "example"
        )
        match = parent["manifest_matches"][0]
        nested = next(
            item for item in report["repositories"]
            if item["path"] == "example/nested"
        )
        self.assertEqual(parent["head"], head)
        self.assertEqual(match["head_relation"], "pin_is_ancestor")
        self.assertEqual(match["selected_blobs_at_pin"]["status"], "matched")
        self.assertEqual(match["selected_blobs_at_head"]["status"], "matched")
        self.assertEqual(nested["gitlink"]["commit"], child_commit)
        self.assertEqual(
            nested["manifest_matches"][0]["head_relation"],
            "head_unavailable",
        )
    def test_grafts_cannot_change_ancestry(self) -> None:
        pin, blob = self.commit_file(self.repository, "reference.txt", b"pin\n")
        tree = self.git(self.repository, "rev-parse", "HEAD^{tree}")
        head = self.git_with_input(
            self.repository,
            ("commit-tree", tree, "-m", "unrelated"),
            b"",
        )
        self.git(self.repository, "reset", "-q", "--hard", head)
        graft = f"{head} {pin}\n"
        graft_info = self.repository / ".git" / "info" / "grafts"
        graft_info.write_text(graft, encoding="utf-8")
        inherited = self.base / "inherited-grafts"
        inherited.write_text(graft, encoding="utf-8")
        self.git(self.repository, "merge-base", "--is-ancestor", pin, head)
        manifest = self.write_manifest(commit=pin, blob=blob)
        with mock.patch.dict(
            os.environ,
            {"GIT_GRAFT_FILE": os.fspath(inherited)},
        ):
            report = reference_audit.audit(
                self.cache,
                [manifest],
                project_root=self.project,
            )
        self.assertEqual(
            report["repositories"][0]["manifest_matches"][0]["head_relation"],
            "unrelated",
        )
        self.assertTrue(graft_info.exists())
    def test_no_lazy_fetch_preserves_missing_object(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        promisor = self.cache / "promisor"
        promisor.mkdir()
        self.initialize_repository(promisor)
        shutil.copytree(
            self.repository / ".git" / "objects",
            promisor / ".git" / "objects",
            dirs_exist_ok=True,
        )
        self.git(promisor, "update-ref", "refs/heads/master", commit)
        self.git(promisor, "remote", "add", "origin", self.repository.as_uri())
        self.git(promisor, "config", "remote.origin.promisor", "true")
        self.git(promisor, "config", "extensions.partialClone", "origin")
        tree = self.git(promisor, "rev-parse", "HEAD^{tree}")
        tree_path = promisor / ".git" / "objects" / tree[:2] / tree[2:]
        tree_path.unlink()
        manifest = self.write_manifest(commit=commit, blob=blob)
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        self.assertFalse(tree_path.exists())
        item = next(
            record for record in report["repositories"]
            if record["path"] == "promisor"
        )
        match = next(
            candidate for candidate in item["manifest_matches"]
            if candidate["pin"] == commit
        )
        self.assertEqual(
            match["selected_blobs_at_pin"]["status"],
            "unavailable",
        )
        self.assertFalse(item["gitlinks_complete"])
    def test_manifest_match_uses_committed_object_without_origin(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        repository = report["repositories"][0]
        self.assertIsNone(repository["remote_repository"])
        self.assertEqual(repository["manifest_matches"][0]["head_relation"], "exact")
    def test_discovers_bare_repository(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        bare = self.cache / "bare-reference"
        subprocess.run(
            ["git", "clone", "-q", "--bare", os.fspath(self.repository), os.fspath(bare)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        record = next(item for item in report["repositories"] if item["path"] == "bare-reference")
        self.assertEqual(record["kind"], "bare")
        self.assertEqual(record["head"], commit)
        self.assertEqual(record["status"], "available")
        self.assertTrue(record["gitlinks_complete"])
    def test_discovers_linked_worktree(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        linked = self.cache / "linked"
        self.git(self.repository, "worktree", "add", "-q", "--detach",
                 os.fspath(linked))
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        record = next(item for item in report["repositories"] if item["path"] == "linked")
        self.assertEqual(record["kind"], "worktree")
        self.assertEqual(record["head"], commit)
        self.assertTrue(record["manifest_matches"])
    def test_rejects_external_git_metadata_symlinks(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        outside = self.base / "outside"
        outside.mkdir()
        target = outside / "target"
        target.write_bytes(b"external\n")
        paths = (
            self.repository / ".git" / "HEAD",
            self.repository / ".git" / "config",
            self.repository / ".git" / "index",
            self.repository / ".git" / "refs" / "escape",
            self.repository / ".git" / "objects" / "aa",
            self.repository / ".git" / "objects" / "pack" / "escape.pack",
        )
        for path in paths:
            with self.subTest(path=path.name):
                saved = path.read_bytes() if path.exists() and path.is_file() else None
                if path.exists():
                    path.unlink()
                path.symlink_to(target)
                with self.assertRaisesRegex(
                    reference_audit.ReferenceAuditError,
                    "inside the audit root",
                ):
                    reference_audit.audit(
                        self.cache,
                        [manifest],
                        project_root=self.project,
                    )
                path.unlink()
                if saved is not None:
                    path.write_bytes(saved)
        with mock.patch.object(reference_audit, "MAX_METADATA_ENTRIES", 1):
            self.assertRaises(reference_audit.ReferenceAuditError, reference_audit.audit, self.cache, [manifest], project_root=self.project)
    def test_validates_core_worktree_containment(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        config_path = self.repository / ".git" / "config"
        original = config_path.read_text(encoding="utf-8")
        self.git(
            self.repository, "config", "core.worktree",
            os.fspath(self.base / "outside"),
        )
        (self.base / "outside").mkdir()
        with self.assertRaisesRegex(
            reference_audit.ReferenceAuditError,
            "inside the audit root",
        ):
            reference_audit.audit(
                self.cache,
                [manifest],
                project_root=self.project,
            )
        for literal in (os.fspath(self.repository), ".."):
            config_path.write_text(
                original + f"\n[core]\n\tworktree = {literal}\n",
                encoding="utf-8",
            )
            report = reference_audit.audit(
                self.cache, [manifest], project_root=self.project,
            )
            self.assertEqual(report["repositories"][0]["head"], commit)

    def test_rejects_core_worktree_expansion_and_ambiguous_syntax(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        config_path = self.repository / ".git" / "config"
        original = config_path.read_text(encoding="utf-8")
        outside = self.base / "outside"
        (outside / "outside").mkdir(parents=True)
        literal_decoys = (
            self.repository / ".git" / "~" / "outside",
            self.repository / ".git" / "%(prefix)" / "outside",
            self.repository / ".git" / "commented",
            self.repository / ".git" / "continued",
        )
        for decoy in literal_decoys:
            decoy.mkdir(parents=True)
        values = (
            "~/outside",
            "%(prefix)/outside",
            "commented # trailing comment",
            "continued\\\n\toutside",
        )
        with mock.patch.dict(os.environ, {"HOME": os.fspath(outside)}):
            for value in values:
                with self.subTest(value=value):
                    config_path.write_text(
                        original + f"\n[core]\n\tworktree = {value}\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(
                        reference_audit.ReferenceAuditError,
                        "unsupported syntax|expansion",
                    ):
                        reference_audit.audit(
                            self.cache, [manifest],
                            project_root=self.project,
                        )
        config_path.write_text(original, encoding="utf-8")
        report = reference_audit.audit(
            self.cache, [manifest], project_root=self.project,
        )
        self.assertEqual(report["repositories"][0]["head"], commit)
    def test_status_failure_is_reported_unavailable(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        (self.repository / ".git" / "index").write_bytes(b"corrupt index")
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        record = report["repositories"][0]
        self.assertEqual(record["head"], commit)
        self.assertEqual(record["status"], "unavailable")
        self.assertIsNone(record["dirty"])
        self.assertIsNone(record["self_dirty"])
    def test_rejects_gitfile_outside_audit_root(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        outside = self.base / "outside"
        outside.mkdir()
        self.initialize_repository(outside)
        shutil.rmtree(self.repository / ".git")
        (self.repository / ".git").write_text(
            f"gitdir: {outside / '.git'}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_audit.ReferenceAuditError,
            "inside the audit root",
        ):
            reference_audit.audit(
                self.cache,
                [manifest],
                project_root=self.project,
            )
    def test_rejects_common_directory_outside_audit_root(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        linked = self.cache / "linked"
        self.git(
            self.repository,
            "worktree",
            "add",
            "-q",
            "--detach",
            os.fspath(linked),
        )
        git_file = (linked / ".git").read_text(encoding="utf-8").strip()
        linked_git = Path(git_file.removeprefix("gitdir: "))
        outside = self.base / "outside"
        outside.mkdir()
        self.initialize_repository(outside)
        (linked_git / "commondir").write_text(
            os.fspath(outside / ".git"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_audit.ReferenceAuditError,
            "inside the audit root",
        ):
            reference_audit.audit(
                self.cache,
                [manifest],
                project_root=self.project,
            )
    def test_rejects_object_alternate_outside_audit_root(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        outside = self.base / "outside"
        outside.mkdir()
        self.initialize_repository(outside)
        alternates = self.repository / ".git" / "objects" / "info" / "alternates"
        alternates.write_text(
            os.fspath(outside / ".git" / "objects") + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_audit.ReferenceAuditError,
            "inside the audit root",
        ):
            reference_audit.audit(
                self.cache,
                [manifest],
                project_root=self.project,
            )
    def test_allows_object_alternate_inside_audit_root(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        alternate = self.cache / "alternate"
        alternate.mkdir()
        self.initialize_repository(alternate)
        alternates = self.repository / ".git" / "objects" / "info" / "alternates"
        alternates.write_text(
            os.fspath(alternate / ".git" / "objects") + "\n",
            encoding="utf-8",
        )
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        self.assertEqual(report["summary"]["repositories"], 2)
    def test_discovers_unchecked_committed_gitlink(self) -> None:
        _, blob = self.commit_oracle_parent(b"parent\n")
        child = self.base / "child"
        child.mkdir()
        self.initialize_repository(child)
        child_commit, _ = self.commit_file(child, "child.txt", b"child\n")
        self.git(
            self.repository,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{child_commit},nested",
        )
        self.git(self.repository, "commit", "-q", "-m", "nested")
        parent_commit = self.git(self.repository, "rev-parse", "HEAD")
        manifest = self.write_manifest(
            commit=parent_commit,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        nested = next(item for item in report["repositories"] if item["path"] == "example/nested")
        self.assertEqual(nested["kind"], "gitlink")
        self.assertIsNone(nested["head"])
        self.assertEqual(nested["gitlink"]["commit"], child_commit)
        self.assertEqual(
            nested["gitlink"]["checkout_relation"],
            "checkout_unavailable",
        )
        self.assertEqual(
            nested["manifest_matches"][0]["head_relation"],
            "head_unavailable",
        )
        self.assertEqual(report["summary"]["gitlinks"], 1)
        self.assertEqual(report["summary"]["gitlink_checkouts"], 0)
    def test_bare_repository_at_gitlink_path_is_not_checkout(self) -> None:
        _, blob = self.commit_oracle_parent(b"parent\n")
        child = self.base / "child"
        child.mkdir()
        self.initialize_repository(child)
        child_commit, _ = self.commit_file(child, "child.txt", b"child\n")
        self.git(
            self.repository,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{child_commit},nested",
        )
        self.git(self.repository, "commit", "-q", "-m", "nested")
        parent_commit = self.git(self.repository, "rev-parse", "HEAD")
        manifest = self.write_manifest(
            commit=parent_commit,
            blob=blob,
            oracle=True,
            submodule=("nested", child_commit),
        )
        subprocess.run(
            [
                "git",
                "clone",
                "-q",
                "--bare",
                os.fspath(child),
                os.fspath(self.repository / "nested"),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        report = reference_audit.audit(
            self.cache,
            [manifest],
            project_root=self.project,
        )
        nested = next(
            record for record in report["repositories"]
            if record["path"] == "example/nested"
        )
        self.assertEqual(nested["kind"], "gitlink_bare")
        self.assertEqual(nested["status"], "unavailable")
        self.assertEqual(
            nested["gitlink"]["checkout_relation"],
            "checkout_unavailable",
        )
        self.assertEqual(nested["manifest_matches"][0]["head_relation"], "head_unavailable")
        self.assertEqual(report["summary"]["gitlink_checkouts"], 0)
    def test_gitlink_bound_is_aggregate_across_repositories(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        child_commit = self.git(self.repository, "rev-parse", "HEAD")
        self.git(
            self.repository,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{child_commit},nested",
        )
        self.git(self.repository, "commit", "-q", "-m", "nested")
        second = self.cache / "second"
        second.mkdir()
        self.initialize_repository(second)
        second_commit, _ = self.commit_file(second, "second.txt", b"second\n")
        self.git(
            second,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{second_commit},nested",
        )
        self.git(second, "commit", "-q", "-m", "nested")
        with mock.patch.object(reference_audit, "MAX_GITLINKS", 1):
            with self.assertRaisesRegex(
                reference_audit.ReferenceAuditError,
                "aggregate link bound",
            ):
                reference_audit.audit(
                    self.cache,
                    [manifest],
                    project_root=self.project,
                )
    def test_tree_output_bound_is_aggregate_across_repositories(self) -> None:
        commit, blob = self.commit_file(
            self.repository, "reference.txt", b"verified\n"
        )
        manifest = self.write_manifest(commit=commit, blob=blob)
        second = self.cache / "second"
        second.mkdir()
        self.initialize_repository(second)
        self.commit_file(second, "second.txt", b"second\n")
        outputs = [
            subprocess.run(
                ["git", "-C", os.fspath(root), "ls-tree", "-r", "-z", "HEAD"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            ).stdout
            for root in (self.repository, second)
        ]
        with mock.patch.object(
            reference_audit,
            "MAX_GIT_TREE_OUTPUT_BYTES",
            max(map(len, outputs)),
        ):
            with self.assertRaisesRegex(
                reference_audit.ReferenceAuditError,
                "exceeded a bound",
            ):
                reference_audit.audit(
                    self.cache,
                    [manifest],
                    project_root=self.project,
                )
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
