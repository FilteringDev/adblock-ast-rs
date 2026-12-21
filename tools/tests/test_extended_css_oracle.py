"""Tests for the bounded extended-CSS oracle contract."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
PROJECT_ROOT = TOOLS_DIRECTORY.parent
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import extended_css_oracle  # noqa: E402
import extended_css_reference  # noqa: E402
import reference_check  # noqa: E402


CORPUS = TOOLS_DIRECTORY / "fixtures" / "extended-css-oracles.jsonl"
ADGUARD_CORPUS = (
    TOOLS_DIRECTORY / "fixtures" / "extended-css-oracles-adguard.jsonl"
)
UBO_CORPUS = TOOLS_DIRECTORY / "fixtures" / "extended-css-oracles-ubo.jsonl"
ABP_BRAVE_CORPUS = (
    TOOLS_DIRECTORY / "fixtures" / "extended-css-oracles-abp-brave.jsonl"
)
WBLOCK_SAFARI_CORPUS = (
    TOOLS_DIRECTORY / "fixtures" / "extended-css-oracles-wblock-safari.jsonl"
)
FAKE_ADAPTER = (
    Path(__file__).resolve().parent
    / "fakes"
    / "extended_css_oracle_adapter.py"
)
MANIFEST = TOOLS_DIRECTORY / "extended-css-oracle-sources.toml"
WBLOCK_ADAPTER = (
    TOOLS_DIRECTORY / "extended-css-oracle-adapters" / "wblock.py"
)
WORKFLOW = (
    PROJECT_ROOT
    / ".github"
    / "workflows"
    / "extended-css-oracle-conformance.yml"
)


class ExtendedCssOracleTest(unittest.TestCase):
    def adapters(self) -> dict[str, extended_css_oracle.AdapterExecutable]:
        return extended_css_oracle.parse_adapters(
            [f"fixture-self={FAKE_ADAPTER.as_posix()}"]
        )

    def test_contract_corpus_runs_through_all_stages(self) -> None:
        fixtures = extended_css_oracle.load_fixtures(CORPUS)
        reports = extended_css_oracle.run_fixtures(fixtures, self.adapters())

        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "parse", "normalize", "analyze"},
        )
        self.assertEqual(len(reports), len(fixtures))
        self.assertTrue(all(report["status"] == "matched" for report in reports))

    def test_adguard_corpus_separates_selector_and_css_rule_stages(self) -> None:
        fixtures = extended_css_oracle.load_fixtures(ADGUARD_CORPUS)
        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"adguard-extended-css"},
        )
        self.assertEqual(
            {fixture.context for fixture in fixtures},
            {"selector", "css-rule"},
        )
        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "parse", "normalize", "analyze"},
        )
        self.assertTrue(
            (
                TOOLS_DIRECTORY
                / "extended-css-oracle-adapters"
                / "adguard.mjs"
            ).is_file()
        )

    def test_ubo_corpus_separates_mv2_and_ubol_runtime_maps(self) -> None:
        fixtures = extended_css_oracle.load_fixtures(UBO_CORPUS)
        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"ubo-extended-css", "ubol-extended-css"},
        )
        self.assertIn(
            "ubol-analyze-content-runtime",
            {fixture.id for fixture in fixtures},
        )
        self.assertIn(
            "ubo-analyze-content-runtime",
            {fixture.id for fixture in fixtures},
        )
        self.assertIn(
            "ubol-analyze-nested-content-runtime",
            {fixture.id for fixture in fixtures},
        )

    def test_abp_and_brave_corpora_keep_admission_and_typed_model_separate(
        self,
    ) -> None:
        fixtures = extended_css_oracle.load_fixtures(ABP_BRAVE_CORPUS)
        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"abp-extended-css", "brave-extended-css"},
        )
        self.assertIn(
            "abp-analyze-unknown-pseudo",
            {fixture.id for fixture in fixtures},
        )
        self.assertIn(
            "abp-recognize-runtime-unknown-pseudo",
            {fixture.id for fixture in fixtures},
        )
        normalize = next(
            fixture
            for fixture in fixtures
            if fixture.id == "abp-normalize-operators"
        )
        self.assertNotIn("normalized", normalize.expected)
        self.assertIn(
            "brave-analyze-if-unsupported",
            {fixture.id for fixture in fixtures},
        )

    def test_wblock_and_safari_keep_native_runtime_and_advanced_boundaries(
        self,
    ) -> None:
        fixtures = extended_css_oracle.load_fixtures(WBLOCK_SAFARI_CORPUS)
        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"wblock-extended-css", "safari-extended-css"},
        )
        self.assertIn(
            "wblock-analyze-procedural",
            {fixture.id for fixture in fixtures},
        )
        self.assertIn(
            "safari-analyze-extended",
            {fixture.id for fixture in fixtures},
        )

    def test_wblock_adapter_rejects_a_non_pinned_direct_root(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wblock-adapter-pin-",
            dir=Path(__file__).resolve().parent,
        ) as temporary:
            root = Path(temporary)
            subprocess.run(
                ["git", "init", "-q", str(root)],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email",
                 "tests@example.invalid"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.name",
                 "Oracle Tests"],
                check=True,
            )
            (root / "entry").write_text("fixture\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "entry"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "fixture"],
                check=True,
            )
            completed = subprocess.run(
                [sys.executable, str(WBLOCK_ADAPTER)],
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "ADBLOCK_AST_EXTCSS_WBLOCK_ROOT": str(root),
                },
                check=False,
            )

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(b"exact pin", completed.stderr)

    def test_observation_and_fixture_shapes_are_bounded_and_exact(self) -> None:
        fixture_value = json.loads(CORPUS.read_text(encoding="utf-8").splitlines()[0])
        with self.assertRaises(extended_css_oracle.ExtendedCssOracleError):
            extended_css_oracle.parse_fixture(
                {**fixture_value, "unexpected": True},
                1,
            )
        with self.assertRaises(extended_css_oracle.ExtendedCssOracleError):
            extended_css_oracle.parse_fixture(
                {**fixture_value, "stage": "execute"},
                1,
            )
        with self.assertRaises(extended_css_oracle.ExtendedCssOracleError):
            extended_css_oracle.validate_observation(
                {"accepted": False},
                "fixture 1",
            )
        self.assertEqual(
            extended_css_oracle.validate_observation(
                {"accepted": True, "operators": ["has-text"]},
                "fixture 1",
            ),
            {"accepted": True, "operators": ["has-text"]},
        )

    def test_mismatch_is_reported_as_an_oracle_failure(self) -> None:
        fixture = replace(
            extended_css_oracle.load_fixtures(CORPUS)[0],
            expected={"accepted": False, "reason": "intentional mismatch"},
        )
        with self.assertRaises(extended_css_oracle.ExtendedCssOracleError):
            extended_css_oracle.run_fixtures([fixture], self.adapters())

    def test_report_is_bounded_jsonl(self) -> None:
        fixtures = extended_css_oracle.load_fixtures(CORPUS)
        reports = extended_css_oracle.run_fixtures(fixtures, self.adapters())
        with tempfile.TemporaryDirectory(
            prefix="extended-css-report-",
            dir=Path(__file__).resolve().parent,
        ) as temporary:
            report = Path(temporary) / "report.jsonl"
            extended_css_oracle.write_report(report, reports)
            rows = [
                json.loads(line)
                for line in report.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(rows), len(fixtures))
            self.assertTrue(all(row["status"] == "matched" for row in rows))

    def test_manifest_and_checkout_workflow_are_exact_and_isolated(self) -> None:
        sources = reference_check.load_oracle_manifest(MANIFEST)
        self.assertEqual(
            [source.key for source in sources],
            [
                "adguard-extended-css",
                "ubo-extended-css",
                "ubol-extended-css",
                "abp-extended-css",
                "brave-core-extended-css",
                "brave-extended-css",
                "wblock-extended-css",
                "safari-extended-css",
            ],
        )
        self.assertEqual(
            [source.environment for source in sources],
            [
                "ADBLOCK_AST_EXTCSS_ADGUARD_ROOT",
                "ADBLOCK_AST_EXTCSS_UBO_ROOT",
                "ADBLOCK_AST_EXTCSS_UBOL_ROOT",
                "ADBLOCK_AST_EXTCSS_ABP_ROOT",
                "ADBLOCK_AST_EXTCSS_BRAVE_CORE_ROOT",
                "ADBLOCK_AST_EXTCSS_BRAVE_ROOT",
                "ADBLOCK_AST_EXTCSS_WBLOCK_ROOT",
                "ADBLOCK_AST_EXTCSS_SAFARI_ROOT",
            ],
        )
        checked = extended_css_reference.check_workflow(MANIFEST, WORKFLOW)
        self.assertEqual(checked, sources)
        adguard = next(
            source for source in sources if source.key == "adguard-extended-css"
        )
        selected = {blob.path for blob in adguard.blobs}
        self.assertTrue(
            {
                "src/selector/query.ts",
                "src/css-rule/parser.ts",
                "src/css-rule/helpers.ts",
                "src/css-rule/types.ts",
                "src/style-block/index.ts",
                "src/style-block/parser.ts",
            }.issubset(selected)
        )
        workflow = WORKFLOW.read_text(encoding="utf-8")
        brave_sources = [
            source for source in sources if source.adapter == "brave-extended-css"
        ]
        self.assertEqual(len(brave_sources), 2)
        self.assertEqual(
            {source.group for source in brave_sources},
            {"brave-extended-css"},
        )
        self.assertEqual(
            {source.commit for source in brave_sources},
            {
                "205f36d6a4f3a7894682e7b5c4a0df6dcdd3c064",
                "1108c61472dd5a29ae56388ee936048c4fe5a69f",
            },
        )
        self.assertIn('destination="$RUNNER_TEMP/adblock-ast-extended-css-oracles"', workflow)
        self.assertIn("persist-credentials: false", workflow)


if __name__ == "__main__":
    unittest.main()
