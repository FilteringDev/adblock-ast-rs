"""Manifest parsing tests for reference check tooling."""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import unittest
from unittest import mock

from reference_check_test_support import GitFixture, reference_check


class ManifestTests(GitFixture):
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


class OracleManifestTests(GitFixture):
    def test_oracle_manifest_validates_strict_schema(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        source = reference_check.load_oracle_manifest(manifest)[0]

        self.assertEqual(source.provider, "github")
        self.assertEqual(source.admitted_use, "behavior-only")
        self.assertEqual(
            {blob.kind for blob in source.blobs},
            {"license", "manifest", "code-entry"},
        )

        contents = manifest.read_text(encoding="utf-8")
        manifest.write_text(
            contents.replace(
                'authority = "behavior oracle test fixture"',
                'authority = "behavior oracle test fixture"\nunknown = "field"',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(reference_check.ManifestError, "unknown field"):
            reference_check.load_oracle_manifest(manifest)
    def test_oracle_manifest_rejects_non_gpl_data_admission(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        cases = [
            (
                'admitted_use = "behavior-only"',
                'admitted_use = "behavior-and-compatibility-data"',
            ),
            ('license = "GPL-3.0"', 'license = "MIT"'),
            (
                'authority = "behavior oracle test fixture"',
                'authority = "AdGuard CoreLib compatibility-data"',
            ),
        ]
        original = manifest.read_text(encoding="utf-8")
        for index, (needle, replacement) in enumerate(cases):
            with self.subTest(index=index):
                manifest.write_text(original.replace(needle, replacement), encoding="utf-8")
                with self.assertRaisesRegex(
                    reference_check.ManifestError,
                    "behavior-only|supported|CoreLib",
                ):
                    reference_check.load_oracle_manifest(manifest)
    def test_oracle_manifest_accepts_exact_gpl_later_license(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                'license = "GPL-3.0"',
                'license = "GPL-3.0-or-later"',
            ),
            encoding="utf-8",
        )

        source = reference_check.load_oracle_manifest(manifest)[0]

        self.assertEqual(source.license, "GPL-3.0-or-later")
    def test_oracle_manifest_accepts_mpl_behavior_only_license(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                'license = "GPL-3.0"',
                'license = "MPL-2.0"',
            ),
            encoding="utf-8",
        )

        source = reference_check.load_oracle_manifest(manifest)[0]

        self.assertEqual(source.license, "MPL-2.0")
    def test_oracle_manifest_allows_declared_composite_adapter_group(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        original = manifest.read_text(encoding="utf-8")
        second = original.removeprefix("schema_version = 1\n")
        second = second.replace('key = "oracle-fixture"', 'key = "second"')
        second = second.replace(
            'repository = "example/oracle-fixture"',
            'repository = "example/second"',
        )
        second = second.replace(
            'checkout = "https://github.com/example/oracle-fixture"',
            'checkout = "https://github.com/example/second"',
        )
        second = second.replace(
            'environment = "ADBLOCK_AST_ORACLE_FIXTURE_ROOT"',
            'environment = "ADBLOCK_AST_SECOND_ROOT"',
        )
        manifest.write_text(
            (original + second).replace(
                'adapter = "oracle-fixture"',
                'adapter = "oracle-fixture"\ngroup = "fixture-pair"',
            ),
            encoding="utf-8",
        )

        sources = reference_check.load_oracle_manifest(manifest)

        self.assertEqual([source.group for source in sources], ["fixture-pair"] * 2)
    def test_oracle_manifest_rejects_duplicate_or_nonprotocol_adapter(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        original = manifest.read_text(encoding="utf-8")
        duplicate = original.removeprefix("schema_version = 1\n")
        duplicate = duplicate.replace('key = "oracle-fixture"', 'key = "second"')
        duplicate = duplicate.replace(
            'repository = "example/oracle-fixture"',
            'repository = "example/second"',
        )
        duplicate = duplicate.replace(
            'checkout = "https://github.com/example/oracle-fixture"',
            'checkout = "https://github.com/example/second"',
        )
        duplicate = duplicate.replace(
            'environment = "ADBLOCK_AST_ORACLE_FIXTURE_ROOT"',
            'environment = "ADBLOCK_AST_SECOND_ROOT"',
        )
        manifest.write_text(original + duplicate, encoding="utf-8")

        with self.assertRaisesRegex(
            reference_check.ManifestError,
            "adapter|adapters|composite",
        ):
            reference_check.load_oracle_manifest(manifest)

        manifest.write_text(
            original.replace(
                'adapter = "oracle-fixture"',
                'adapter = "OracleFixture"',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(reference_check.ManifestError, "invalid adapter"):
            reference_check.load_oracle_manifest(manifest)
    def test_oracle_manifest_validates_exact_runtime_pin_pair(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        original = manifest.read_text(encoding="utf-8")
        manifest.write_text(
            original.replace(
                'snapshot = "2026-12-10"',
                'snapshot = "2026-12-10"\n'
                'runtime = "node"\n'
                'runtime_version = "26.14.0"',
            ),
            encoding="utf-8",
        )

        source = reference_check.load_oracle_manifest(manifest)[0]

        self.assertEqual((source.runtime, source.runtime_version), ("node", "26.14.0"))

        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                'runtime_version = "26.14.0"',
                'runtime_version = "26.14.0"\n'
                'additional_runtimes = ['
                '{ name = "rust", version = "1.100.1" }'
                ']',
            ),
            encoding="utf-8",
        )
        source = reference_check.load_oracle_manifest(manifest)[0]
        self.assertEqual(
            [(item.name, item.version) for item in source.additional_runtimes],
            [("rust", "1.100.1")],
        )

        manifest.write_text(
            original.replace(
                'snapshot = "2026-12-10"',
                'snapshot = "2026-12-10"\n'
                'runtime = "node"',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_check.ManifestError,
            "supplied together",
        ):
            reference_check.load_oracle_manifest(manifest)

        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                'runtime = "node"',
                'runtime = "node"\nruntime_version = "26.latest"',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reference_check.ManifestError,
            "runtime_version",
        ):
            reference_check.load_oracle_manifest(manifest)
    def test_oracle_manifest_rejects_bad_provider_url_sha_and_roles(self) -> None:
        manifest, commit, _ = self.prepare_oracle_reference()
        original = manifest.read_text(encoding="utf-8")
        mutations = [
            (
                'checkout = "https://github.com/example/oracle-fixture"',
                'checkout = "https://gitlab.com/other/repository"',
                "checkout",
            ),
            (
                'provider = "github"',
                'provider = "bitbucket"',
                "provider",
            ),
            (
                f'commit = "{commit}"',
                'commit = "short"',
                "commit",
            ),
            (
                '{ kind = "manifest", path = "package.json",',
                '{ kind = "license", path = "package.json",',
                "include license, manifest, and code-entry",
            ),
        ]
        for index, (needle, replacement, message) in enumerate(mutations):
            with self.subTest(index=index):
                manifest.write_text(original.replace(needle, replacement), encoding="utf-8")
                with self.assertRaisesRegex(reference_check.ManifestError, message):
                    reference_check.load_oracle_manifest(manifest)
    def test_oracle_manifest_rejects_duplicate_environment(self) -> None:
        manifest, _, _ = self.prepare_oracle_reference()
        original = manifest.read_text(encoding="utf-8")
        duplicate = original.removeprefix("schema_version = 1\n")
        duplicate = duplicate.replace('key = "oracle-fixture"', 'key = "second"')
        duplicate = duplicate.replace(
            'repository = "example/oracle-fixture"',
            'repository = "example/second"',
        )
        duplicate = duplicate.replace(
            'checkout = "https://github.com/example/oracle-fixture"',
            'checkout = "https://github.com/example/second"',
        )
        manifest.write_text(original + duplicate, encoding="utf-8")

        with self.assertRaisesRegex(reference_check.ManifestError, "environments"):
            reference_check.load_oracle_manifest(manifest)
