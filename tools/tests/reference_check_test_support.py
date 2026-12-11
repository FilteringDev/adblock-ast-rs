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

    def prepare_oracle_reference(
        self,
        *,
        with_submodule: bool = False,
    ) -> tuple[Path, str, Path | None]:
        self.initialize_repository(self.reference)
        source = self.reference / "src"
        source.mkdir()
        (self.reference / "LICENSE").write_text("oracle license\n", encoding="utf-8")
        (self.reference / "package.json").write_text("{}\n", encoding="utf-8")
        (source / "index.js").write_text("export {};\n", encoding="utf-8")

        submodule_root: Path | None = None
        submodule_lines: list[str] | None = None
        if with_submodule:
            submodule_root = self.base / "oracle-submodule"
            submodule_root.mkdir()
            self.initialize_repository(submodule_root)
            submodule_commit, _ = self.commit_file(
                submodule_root,
                "entry.js",
                b"submodule\n",
            )
            result = subprocess.run(
                [
                    "git",
                    "-C",
                    os.fspath(self.reference),
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    "-q",
                    os.fspath(submodule_root),
                    "nested-oracle",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.git(
                self.reference,
                "config",
                "-f",
                ".gitmodules",
                "submodule.nested-oracle.url",
                "https://github.com/example/oracle-submodule",
            )
            submodule_lines = [
                '  { path = "nested-oracle", provider = "github", '
                'repository = "example/oracle-submodule", '
                'checkout = "https://github.com/example/oracle-submodule", '
                f'commit = "{submodule_commit}" }},'
            ]

        self.git(self.reference, "add", ".")
        self.git(self.reference, "commit", "-q", "-m", "oracle source")
        commit = self.git(self.reference, "rev-parse", "HEAD")
        license_blob = self.git(self.reference, "rev-parse", "HEAD:LICENSE")
        manifest_blob = self.git(self.reference, "rev-parse", "HEAD:package.json")
        entry_blob = self.git(self.reference, "rev-parse", "HEAD:src/index.js")
        manifest = self.write_oracle_manifest(
            commit=commit,
            submodule_lines=submodule_lines,
        )
        contents = manifest.read_text(encoding="utf-8")
        contents = contents.replace("3" * 40, license_blob, 1)
        contents = contents.replace("4" * 40, manifest_blob, 1)
        contents = contents.replace("5" * 40, entry_blob, 1)
        manifest.write_text(contents, encoding="utf-8")
        return manifest, commit, submodule_root

    def write_oracle_manifest(
        self,
        *,
        commit: str = "2" * 40,
        key: str = "oracle-fixture",
        repository: str = "example/oracle-fixture",
        environment: str = "ADBLOCK_AST_ORACLE_FIXTURE_ROOT",
        admitted_use: str = "behavior-only",
        license_name: str = "GPL-3.0",
        provider: str = "github",
        submodule_lines: list[str] | None = None,
    ) -> Path:
        manifest = self.base / "regex-oracle-sources.toml"
        checkout = f"https://{provider}.com/{repository}"
        lines = [
            "schema_version = 1",
            "[[source]]",
            f'key = "{key}"',
            f'provider = "{provider}"',
            f'repository = "{repository}"',
            f'checkout = "{checkout}"',
            f'environment = "{environment}"',
            f'adapter = "{key}"',
            f'commit = "{commit}"',
            'snapshot = "2026-12-10"',
            f'license = "{license_name}"',
            f'admitted_use = "{admitted_use}"',
            'authority = "behavior oracle test fixture"',
            "blobs = [",
            '  { kind = "license", path = "LICENSE", sha = "'
            + ("3" * 40)
            + '" },',
            '  { kind = "manifest", path = "package.json", sha = "'
            + ("4" * 40)
            + '" },',
            '  { kind = "code-entry", path = "src/index.js", sha = "'
            + ("5" * 40)
            + '" },',
            "]",
        ]
        if submodule_lines is not None:
            lines.extend(["submodules = [", *submodule_lines, "]"])
        lines.append("")
        manifest.write_text("\n".join(lines), encoding="utf-8")
        return manifest
