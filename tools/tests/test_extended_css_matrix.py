"""Tests for normalized extended-CSS matrix aggregation."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import extended_css_matrix  # noqa: E402


class ExtendedCssMatrixTest(unittest.TestCase):
    def test_aggregates_observed_unsupported_and_unavailable_by_stage(self) -> None:
        reports = [
            {
                "schema": 1,
                "id": "accepted",
                "adapter": "adguard-extended-css",
                "stage": "parse",
                "expected": {"accepted": True},
                "observation": {"accepted": True},
                "status": "matched",
            },
            {
                "schema": 1,
                "id": "unsupported",
                "adapter": "ubo-extended-css",
                "stage": "analyze",
                "expected": {"accepted": False, "reason": "runtime-unsupported"},
                "observation": {
                    "accepted": False,
                    "reason": "runtime-unsupported",
                    "issues": ["runtime-unsupported"],
                },
                "status": "matched",
            },
            {
                "schema": 1,
                "id": "unavailable",
                "adapter": "safari-extended-css",
                "stage": "analyze",
                "expected": {
                    "accepted": False,
                    "reason": "advanced-runtime-required",
                },
                "observation": {
                    "accepted": False,
                    "reason": "advanced-runtime-required",
                    "issues": ["advanced-runtime-required"],
                },
                "status": "matched",
            },
        ]
        matrix = extended_css_matrix.aggregate(reports)
        self.assertEqual(matrix["cases"], 3)
        rows = {
            (row["adapter"], row["stage"]): row
            for row in matrix["rows"]
        }
        self.assertEqual(rows[("adguard-extended-css", "parse")]["observed"], 1)
        self.assertEqual(
            rows[("ubo-extended-css", "analyze")]["unsupported"],
            1,
        )
        self.assertEqual(
            rows[("safari-extended-css", "analyze")]["unavailable"],
            1,
        )

    def test_rejects_duplicate_adapter_ids_and_mismatched_reports(self) -> None:
        row = {
            "schema": 1,
            "id": "case",
            "adapter": "fixture-self",
            "stage": "parse",
            "expected": {"accepted": True},
            "observation": {"accepted": True},
            "status": "matched",
        }
        with tempfile.TemporaryDirectory(
            prefix="extended-css-matrix-",
            dir=Path(__file__).resolve().parent,
        ) as temporary:
            report = Path(temporary) / "report.jsonl"
            encoded = json.dumps(row, separators=(",", ":"))
            report.write_text(encoded + "\n" + encoded + "\n", encoding="utf-8")
            with self.assertRaises(extended_css_matrix.ExtendedCssMatrixError):
                extended_css_matrix.load_reports([report])
            mismatched = {**row, "observation": {"accepted": False}}
            report.write_text(json.dumps(mismatched) + "\n", encoding="utf-8")
            with self.assertRaises(extended_css_matrix.ExtendedCssMatrixError):
                extended_css_matrix.load_reports([report])


if __name__ == "__main__":
    unittest.main()
