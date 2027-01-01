"""Consistency checks for the final conformance documentation closeout."""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[2]
AUDIT_DATE = "2027-01-01"
BRAVE_RESOURCE_SNAPSHOT_DATE = "2027-01-01"
BRAVE_CORE_COMMIT = "ee3f4559181dc725b552a1b95bb40cbac80e1eb7"
BRAVE_ENGINE_COMMIT = "c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9"
BRAVE_RESOURCES_COMMIT = "f86113be156df2728634820d8b53fbda6d7da84f"


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def manifest_sources(relative: str) -> dict[str, dict[str, object]]:
    with (ROOT / relative).open("rb") as stream:
        manifest = tomllib.load(stream)
    return {source["key"]: source for source in manifest["source"]}


class DocumentationConsistencyTests(unittest.TestCase):
    def test_agtree_public_surface_snapshot_is_not_the_behavior_pin(self) -> None:
        version = read("src/version.rs")
        architecture = read("docs/architecture.md")
        reference_pin = manifest_sources("tools/reference-sources.toml")["agtree"][
            "commit"
        ]
        public_pin = manifest_sources(
            "tools/agtree-public-surface-sources.toml"
        )["agtree-public-surface"]
        self.assertIn('AGTREE_VERSION: &str = "5.0.0-alpha.0"', version)
        self.assertIn(
            'AGTREE_PUBLIC_SURFACE_COMMIT: &str = '
            '"7828893091d4a8e2198ed6f126d3e979bcaf6607"',
            version,
        )
        self.assertNotEqual(reference_pin, public_pin["commit"])
        self.assertEqual(
            public_pin["commit"],
            "7828893091d4a8e2198ed6f126d3e979bcaf6607",
        )
        self.assertIn("reviewed design-only snapshot", architecture)
        self.assertIn("not silently change copied metadata", architecture)

    def test_closeout_date_counts_and_brave_pair_are_consistent(self) -> None:
        documents = {
            name: read(name)
            for name in (
                "README.md",
                "CHANGELOG.md",
                "docs/architecture.md",
                "docs/reference-audit.md",
            )
        }
        for name, text in documents.items():
            self.assertIn("68", text, name)
            self.assertNotRegex(text, re.compile(r"\b(?:exact\s+)?60(?:-name|\s+names?)\b"))
            self.assertIn(AUDIT_DATE, text, name)
        closeout = documents["docs/architecture.md"] + documents[
            "docs/reference-audit.md"
        ]
        for token in ("40", "seven", "18 cases", "56 checks", "100", "51"):
            self.assertIn(token, closeout)
        for commit in (
            BRAVE_CORE_COMMIT,
            BRAVE_ENGINE_COMMIT,
            BRAVE_RESOURCES_COMMIT,
        ):
            self.assertIn(commit, closeout)

        regex_sources = manifest_sources("tools/regex-oracle-sources.toml")
        self.assertEqual(
            regex_sources["adblock-resources"]["snapshot"],
            BRAVE_RESOURCE_SNAPSHOT_DATE,
        )

    def test_source_snapshot_dates_match_the_evidence_tables(self) -> None:
        expected = {
            "knowledge-base": "2026-12-09",
            "scriptlets": "2026-12-10",
            "adblock-resources": BRAVE_RESOURCE_SNAPSHOT_DATE,
        }
        reference_sources = manifest_sources("tools/reference-sources.toml")
        reference_sources.update(manifest_sources("tools/regex-oracle-sources.toml"))
        extended_sources = manifest_sources("tools/extended-css-oracle-sources.toml")
        safari_snapshot = extended_sources["safari-extended-css"]["snapshot"]
        tables = read("docs/architecture.md") + read("docs/reference-audit.md")

        for key, snapshot in expected.items():
            self.assertEqual(reference_sources[key]["snapshot"], snapshot, key)
            self.assertIn(snapshot, tables, key)
        self.assertEqual(safari_snapshot, "2026-12-18")
        self.assertIn(str(safari_snapshot), tables)

    def test_stage_families_are_documented_without_execution_claims(self) -> None:
        surfaces = "\n".join(
            read(name)
            for name in (
                "README.md",
                "CONTRIBUTING.md",
                "docs/architecture.md",
                "src/compatibility_tables/models.rs",
                "src/compatibility_tables/platform/registry.rs",
            )
        )
        for token in ("`Source`", "`Mv2`", "`Dnr`", "`WebKit`", "`SafariDnr`"):
            self.assertIn(token, surfaces)
        self.assertIn("redirect", surfaces)
        self.assertIn("removeparam", surfaces)
        self.assertRegex(
            read("docs/architecture.md"),
            re.compile(r"(?i)(not|remain unimplemented).*browser/platform execution"),
        )

    def test_public_deferrals_are_not_hidden(self) -> None:
        user_docs = "\n".join(
            read(name)
            for name in (
                "README.md",
                "CONTRIBUTING.md",
                "docs/architecture.md",
                "docs/reference-audit.md",
                "src/lib.rs",
                "src/compatibility_tables/mod.rs",
            )
        )
        for spelling in ("$reason", "WebKit", "Chromium", "Gecko"):
            self.assertIn(spelling, user_docs)
        for deferral in (
            "uBOL child",
            "Safari",
            "Brave",
            "corpus",
            "post-pin wBlock",
        ):
            self.assertRegex(
                user_docs,
                re.compile(re.escape(deferral), re.IGNORECASE),
            )
        self.assertRegex(user_docs, re.compile(r"(?i)full AGTree parity.*not|not.*AGTree parity"))

    def test_oracle_workflows_trigger_on_reference_audit_changes(self) -> None:
        for workflow in (
            ".github/workflows/regex-oracle-conformance.yml",
            ".github/workflows/extended-css-oracle-conformance.yml",
        ):
            text = read(workflow)
            for path in (
                '"README.md"',
                '"CONTRIBUTING.md"',
                '"CHANGELOG.md"',
                '"docs/architecture.md"',
                '"docs/reference-audit.md"',
                '"src/lib.rs"',
                '"tests/committed_head_conformance.rs"',
            ):
                self.assertIn(path, text, f"{workflow}: {path}")


if __name__ == "__main__":
    unittest.main()
