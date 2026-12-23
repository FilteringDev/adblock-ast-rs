"""Tests for oracle adapter and manifest pin consistency."""

from __future__ import annotations

from pathlib import Path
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
            adapter = Path(directory) / "stale.py"
            adapter.write_text(
                f'EXPECTED_COMMIT = "{"9" * 40}"\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                reference_check.OracleAdapterCheckError,
                "adapter pin is absent from manifest",
            ):
                reference_check.check_oracle_adapters(
                    REGEX_MANIFEST,
                    Path(directory),
                )

    def test_rejects_runtime_absent_from_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adapter = Path(directory) / "stale.py"
            adapter.write_text(
                'EXPECTED_NODE = "v99.0.0"\n'
                'EXPECTED_COMMIT = "092e026a64b2e35afddd4c44bb02c65800e242b7"\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                reference_check.OracleAdapterCheckError,
                "adapter runtime is absent from manifest",
            ):
                reference_check.check_oracle_adapters(
                    REGEX_MANIFEST,
                    Path(directory),
                )

    def test_rejects_blob_absent_from_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adapter = Path(directory) / "stale.py"
            adapter.write_text(
                'EXPECTED_COMMIT = "205f36d6a4f3a7894682e7b5c4a0df6dcdd3c064"\n'
                f'EXPECTED_COSMETIC_BLOB = "{"8" * 40}"\n',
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
