"""Tests for oracle adapter and manifest pin consistency."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

from reference_check_test_support import reference_check


TOOLS = Path(__file__).resolve().parents[1]
REGEX_MANIFEST = TOOLS / "regex-oracle-sources.toml"
REGEX_ADAPTERS = TOOLS / "regex-oracle-adapters"
EXTENDED_MANIFEST = TOOLS / "extended-css-oracle-sources.toml"
EXTENDED_ADAPTERS = TOOLS / "extended-css-oracle-adapters"


class OracleAdapterCheckTests(unittest.TestCase):
    def test_checked_in_adapter_facts_match_manifests(self) -> None:
        reference_check.check_oracle_adapters(REGEX_MANIFEST, REGEX_ADAPTERS)
        reference_check.check_oracle_adapters(
            EXTENDED_MANIFEST,
            EXTENDED_ADAPTERS,
        )

    def test_rejects_commit_absent_from_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adapters = Path(directory)
            shutil.copytree(REGEX_ADAPTERS, adapters, dirs_exist_ok=True)
            adapter = adapters / "ubo.mjs"
            adapter.write_text(
                adapter.read_text(encoding="utf-8").replace(
                    "092e026a64b2e35afddd4c44bb02c65800e242b7",
                    "9" * 40,
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                reference_check.OracleAdapterCheckError,
                "adapter commits do not match manifest",
            ):
                reference_check.check_oracle_adapters(
                    REGEX_MANIFEST,
                    Path(directory),
                )

    def test_rejects_runtime_absent_from_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adapters = Path(directory)
            shutil.copytree(REGEX_ADAPTERS, adapters, dirs_exist_ok=True)
            adapter = adapters / "ubo.mjs"
            adapter.write_text(
                adapter.read_text(encoding="utf-8").replace(
                    "v26.14.0", "v99.0.0"
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                reference_check.OracleAdapterCheckError,
                "adapter runtimes do not match manifest",
            ):
                reference_check.check_oracle_adapters(
                    REGEX_MANIFEST,
                    Path(directory),
                )

    def test_rejects_blob_absent_from_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adapters = Path(directory)
            shutil.copytree(EXTENDED_ADAPTERS, adapters, dirs_exist_ok=True)
            adapter = adapters / "brave.py"
            adapter.write_text(
                adapter.read_text(encoding="utf-8").replace(
                    "a4e6237ec3e62c4f59cb0c21f58991d1dab3a7b0",
                    "8" * 40,
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                reference_check.OracleAdapterCheckError,
                "adapter blob is absent from manifest",
            ):
                reference_check.check_oracle_adapters(
                    EXTENDED_MANIFEST,
                    Path(directory),
                )
