"""Reference pin freshness and package provenance tests."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from reference_check_test_support import GitFixture, reference_check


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
    def test_package_filter_rejects_exact_oracle_blob_copy(self) -> None:
        manifest = self.write_oracle_manifest()
        contents = b"exact oracle package copy\n"
        copied = self.project / "oracle-copy.txt"
        copied.write_bytes(contents)
        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                "5" * 40,
                reference_check.git_blob_sha(contents),
            ),
            encoding="utf-8",
        )
        sources = reference_check.load_oracle_manifest(manifest)

        with self.assertRaisesRegex(
            reference_check.PackageContentError,
            r"matches reference blob: oracle-copy\.txt",
        ):
            reference_check.check_package_provenance(
                "oracle-copy.txt\n",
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
