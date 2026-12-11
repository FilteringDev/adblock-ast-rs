"""Cargo package content tests for reference tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock

from reference_check_test_support import GitFixture, reference_check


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
