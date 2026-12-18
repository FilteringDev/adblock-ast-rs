"""Static contracts for admitted differential-update consumers."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import reference_check  # noqa: E402


MANIFEST = TOOLS_DIRECTORY / "diff-update-sources.toml"
FIXTURE = TOOLS_DIRECTORY / "fixtures" / "diff-update-consumer-contracts.jsonl"
CONSUMERS = {
    "spec",
    "diff-builder",
    "filters-downloader",
    "filter-list-manager",
    "rust-generic",
}


class DiffUpdateSourceTests(unittest.TestCase):
    def test_manifest_admits_exact_behavior_sources(self) -> None:
        sources = reference_check.load_manifest(MANIFEST)
        self.assertEqual(
            [source.key for source in sources],
            [
                "diff-builder",
                "filters-downloader",
                "filter-list-manager",
                "diffupdates",
            ],
        )
        self.assertTrue(all(source.admitted_use == "behavior-only" for source in sources))
        self.assertEqual(
            {source.repository for source in sources},
            {
                "AdguardTeam/DiffBuilder",
                "AdguardTeam/FiltersDownloader",
                "AdguardTeam/FilterListManager",
                "ameshkov/diffupdates",
            },
        )

    def test_consumer_matrix_is_bounded_exact_and_complete(self) -> None:
        rows = [
            json.loads(line)
            for line in FIXTURE.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(rows), 6)
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        for row in rows:
            self.assertEqual(set(row), {"schema", "id", "case", "input", "observations"})
            self.assertEqual(row["schema"], 1)
            self.assertEqual(set(row["observations"]), CONSUMERS)
            self.assertTrue(all(isinstance(value, str) for value in row["observations"].values()))

    def test_matrix_records_known_absolute_and_lines_divergence(self) -> None:
        rows = {
            row["id"]: row
            for row in map(
                json.loads,
                FIXTURE.read_text(encoding="utf-8").splitlines(),
            )
        }
        absolute = rows["path-absolute-http"]["observations"]
        self.assertEqual(absolute["spec"], "not-admitted")
        self.assertEqual(absolute["diff-builder"], "resolved-as-absolute")
        self.assertEqual(absolute["rust-generic"], "rejected")
        framing = rows["directive-lines-boundary"]["observations"]
        self.assertEqual(framing["diff-builder"], "directive-scan")
        self.assertEqual(framing["filter-list-manager"], "directive-scan")
        self.assertEqual(framing["rust-generic"], "lines-delimited")


if __name__ == "__main__":
    unittest.main()
