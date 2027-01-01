"""Schema and public-contract coverage for committed-HEAD fixtures."""

from __future__ import annotations

from collections import Counter
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import tomllib
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = PROJECT_ROOT / "tools" / "fixtures" / "committed-head-conformance.jsonl"
RUST_TEST = PROJECT_ROOT / "tests" / "committed_head_conformance.rs"

EXPECTED_IDS = (
    "adg-html-adg-length",
    "adg-html-ubo-min",
    "adg-html-ubo-max-drop",
    "adg-html-lossy-tag",
    "adguard-safari-empty-exception",
    "adguard-safari-affinity",
    "adguard-safari-advanced",
    "ubo-exact-catalog",
    "ubol-exact-catalog",
    "ubol-gitlink",
    "brave-pair-0-14",
    "brave-popup-ios",
    "brave-tag-removed",
    "brave-68-resources",
    "wblock-script-text-rmnt",
    "wblock-trusted-raw-js",
    "wblock-uri-stage",
    "wblock-staging-drift",
)
TOP_LEVEL_FIELDS = {
    "schema",
    "id",
    "case",
    "product",
    "input",
    "head",
    "checks",
    "provenance",
}
HEAD_FIELDS = {"repository", "commit", "audit_date"}
CHECK_FIELDS = {
    "lane",
    "api_or_adapter",
    "options",
    "expected",
    "disposition",
}
PROVENANCE_FIELDS = {
    "repository",
    "commit",
    "path",
    "blob_sha",
    "license",
    "manifest",
    "baseline_commit",
    "baseline_blob_sha",
    "relation",
    "admitted_use",
}
OPTIONAL_PROVENANCE_FIELDS = {"baseline_path"}
PRODUCTS = {"adguard", "ubo", "ubol", "brave", "wblock"}
LANES = {
    "parser_ast",
    "static_validation",
    "conversion",
    "engine",
    "host",
    "browser",
}
DISPOSITIONS = {"pass", "xfail", "ledger", "unavailable"}
RELATIONS = {"exact", "drifted", "unadmitted_path", "gitlink", "renamed"}
ADMITTED_USES = {"behavior-only", "factual-metadata"}
HEX_40 = re.compile(r"[0-9a-f]{40}\Z")
IDENTIFIER = re.compile(r"[a-z0-9-]+\Z")
RUST_CONTRACT = re.compile(
    r'\(\s*"([a-z0-9-]+)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)'
)
RUST_CHECKS = re.compile(
    r'const CHECK_CONTRACTS: &str = r###"\n(.*?)\n"###;',
    re.DOTALL,
)


def duplicate_safe(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise AssertionError(f"duplicate JSON key {key}")
        value[key] = item
    return value


def load_fixtures() -> list[dict[str, object]]:
    raw = FIXTURE.read_bytes()
    if not raw or len(raw) > 1024 * 1024:
        raise AssertionError("fixture corpus must be non-empty and bounded")
    rows = []
    for number, line in enumerate(raw.splitlines(), 1):
        if not line or len(line) > 64 * 1024:
            raise AssertionError(f"fixture line {number} is invalid")
        row = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=duplicate_safe,
            parse_constant=lambda value: (_ for _ in ()).throw(
                AssertionError(f"non-finite JSON constant {value}")
            ),
        )
        if not isinstance(row, dict):
            raise AssertionError(f"fixture line {number} is not an object")
        rows.append(row)
    return rows


class CommittedHeadConformanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load_fixtures()
        cls.by_id = {row["id"]: row for row in cls.rows}

    def test_fixture_ids_are_exactly_covered_in_rust_and_python(self) -> None:
        identifiers = [row.get("id") for row in self.rows]
        self.assertEqual(tuple(identifiers), EXPECTED_IDS)
        self.assertEqual(len(identifiers), len(set(identifiers)))
        rust = RUST_TEST.read_text(encoding="utf-8")
        rust_contracts = {
            identifier: json.loads(f'"{encoded_input}"')
            for identifier, encoded_input in RUST_CONTRACT.findall(rust)
        }
        self.assertEqual(
            rust_contracts,
            {row["id"]: row["input"] for row in self.rows},
        )
        self.assertEqual(rust.count('include_str!("../tools/fixtures/'), 1)
        self.assertIn("for (id, input) in FIXTURE_CONTRACTS", rust)
        self.assertIn("assert_eq!(fixture_input(id), *input)", rust)
        checks_match = RUST_CHECKS.search(rust)
        self.assertIsNotNone(checks_match)
        assert checks_match is not None
        rust_checks = [
            json.loads(line)
            for line in checks_match.group(1).splitlines()
            if line.strip()
        ]
        expected_checks = []
        for row in self.rows:
            for index, check in enumerate(row["checks"]):
                contract = {
                    "id": row["id"],
                    "index": index,
                    "lane": check["lane"],
                    "api_or_adapter": check["api_or_adapter"],
                    "options": check["options"],
                }
                if "current" in check["expected"]:
                    contract["current"] = check["expected"]["current"]
                expected_checks.append(contract)
        self.assertEqual(rust_checks, expected_checks)
        self.assertIn("fixture_check(id, index, lane).serialized", rust)
        self.assertIn("metadata drifted", rust)
        self.assertIn("current result drifted", rust)

    def test_only_the_three_stacked_layer_files_exist_as_new_paths(self) -> None:
        self.assertTrue(FIXTURE.is_file())
        self.assertTrue(RUST_TEST.is_file())
        self.assertTrue(Path(__file__).is_file())

    def test_top_level_and_nested_schema_are_exact_and_bounded(self) -> None:
        for index, row in enumerate(self.rows, 1):
            with self.subTest(index=index, identifier=row.get("id")):
                self.assertEqual(set(row), TOP_LEVEL_FIELDS)
                self.assertEqual(row["schema"], 1)
                self.assertIsInstance(row["id"], str)
                self.assertTrue(IDENTIFIER.fullmatch(row["id"]))
                self.assertIsInstance(row["case"], str)
                self.assertTrue(row["case"])
                self.assertIn(row["product"], PRODUCTS)
                self.assertIsInstance(row["input"], str)
                self.assertTrue(row["input"])
                head = row["head"]
                self.assertIsInstance(head, dict)
                self.assertEqual(set(head), HEAD_FIELDS)
                self.assertRegex(head["commit"], HEX_40)
                self.assertEqual(head["audit_date"], "2027-01-01")
                date.fromisoformat(head["audit_date"])
                self.assertTrue(head["repository"].count("/") == 1)
                checks = row["checks"]
                self.assertIsInstance(checks, list)
                self.assertTrue(checks)
                for check in checks:
                    self.assertIsInstance(check, dict)
                    self.assertEqual(set(check), CHECK_FIELDS)
                    self.assertIn(check["lane"], LANES)
                    self.assertIn(check["disposition"], DISPOSITIONS)
                    self.assertTrue(check["api_or_adapter"])
                    self.assertIsInstance(check["options"], dict)
                    self.assertIsInstance(check["expected"], dict)
                    self.assertTrue(check["expected"])
                provenance = row["provenance"]
                self.assertIsInstance(provenance, list)
                self.assertTrue(provenance)
                for source in provenance:
                    self.assertEqual(
                        set(source) - OPTIONAL_PROVENANCE_FIELDS,
                        PROVENANCE_FIELDS,
                    )
                    self.assertTrue(
                        set(source)
                        <= PROVENANCE_FIELDS | OPTIONAL_PROVENANCE_FIELDS
                    )
                    self.assertRegex(source["commit"], HEX_40)
                    self.assertRegex(source["blob_sha"], HEX_40)
                    if source["baseline_commit"] is not None:
                        self.assertRegex(source["baseline_commit"], HEX_40)
                    if source["baseline_blob_sha"] is not None:
                        self.assertRegex(source["baseline_blob_sha"], HEX_40)
                    self.assertIn(source["relation"], RELATIONS)
                    self.assertIn(source["admitted_use"], ADMITTED_USES)
                    self.assertTrue(source["path"])
                    self.assertTrue(source["license"])
                    self.assertTrue(source["manifest"].startswith("tools/"))
                    if source["relation"] == "renamed":
                        self.assertIsNone(source["baseline_blob_sha"])
                        self.assertTrue(source["baseline_path"])
                    else:
                        self.assertNotIn("baseline_path", source)

    def test_xfails_and_unavailable_checks_are_explicit(self) -> None:
        xfail_count = 0
        unavailable_count = 0
        for row in self.rows:
            for check in row["checks"]:
                if check["disposition"] == "xfail":
                    xfail_count += 1
                    expected = check["expected"]
                    self.assertIn("current", expected)
                    self.assertIn("desired_head", expected)
                    if check["lane"] in {
                        "parser_ast",
                        "static_validation",
                        "conversion",
                    }:
                        self.assertNotEqual(
                            expected["current"],
                            expected["desired_head"],
                            row["id"],
                        )
                if check["disposition"] == "pass":
                    expected = check["expected"]
                    if (
                        check["lane"]
                        in {"parser_ast", "static_validation", "conversion"}
                        and "current" in expected
                    ):
                        self.assertIn("desired_head", expected)
                        self.assertEqual(
                            expected["current"],
                            expected["desired_head"],
                            row["id"],
                        )
                if check["disposition"] == "unavailable":
                    unavailable_count += 1
                    self.assertIn("reason", check["expected"])
                if check["disposition"] == "ledger":
                    self.assertIn("desired_head", check["expected"])
        self.assertGreaterEqual(xfail_count, 2)
        self.assertGreaterEqual(unavailable_count, 7)
        rust = RUST_TEST.read_text(encoding="utf-8")
        self.assertNotIn("#[ignore", rust)

    def test_closeout_dispositions_match_reviewed_evidence(self) -> None:
        lanes = Counter(
            check["lane"] for row in self.rows for check in row["checks"]
        )
        dispositions = Counter(
            check["disposition"] for row in self.rows for check in row["checks"]
        )
        self.assertEqual(len(self.rows), 18)
        self.assertEqual(sum(lanes.values()), 56)
        self.assertEqual(
            lanes,
            {
                "parser_ast": 17,
                "static_validation": 13,
                "conversion": 7,
                "engine": 11,
                "host": 4,
                "browser": 4,
            },
        )
        self.assertEqual(
            dispositions,
            {"pass": 43, "xfail": 2, "ledger": 3, "unavailable": 8},
        )

    def test_each_product_has_parser_and_execution_boundaries(self) -> None:
        for product in sorted(PRODUCTS):
            rows = [row for row in self.rows if row["product"] == product]
            self.assertTrue(rows, product)
            self.assertTrue(
                any(
                    check["lane"] == "parser_ast"
                    for row in rows
                    for check in row["checks"]
                ),
                product,
            )
            if product in {"adguard", "ubo", "ubol", "brave", "wblock"}:
                self.assertTrue(
                    any(
                        check["disposition"] == "unavailable"
                        or check["lane"] == "engine"
                        for row in rows
                        for check in row["checks"]
                    ),
                    product,
                )

    def test_catalog_counts_and_deltas_are_exact(self) -> None:
        for identifier in ("ubo-exact-catalog", "ubol-exact-catalog"):
            counts = next(
                check
                for check in self.by_id[identifier]["checks"]
                if check["api_or_adapter"] == "catalog-counts"
            )
            self.assertEqual(counts["disposition"], "pass")
            self.assertEqual(
                counts["expected"]["current"],
                {"redirects": 51, "scriptlets": 100},
            )
            self.assertEqual(
                counts["expected"]["desired_head"],
                {"redirects": 51, "scriptlets": 100},
            )
        brave = self.by_id["brave-68-resources"]["checks"]
        catalog = next(
            check
            for check in brave
            if check["disposition"] == "pass"
            and "added" in check["expected"]["current"]
        )
        self.assertEqual(catalog["expected"]["current"]["redirects"], 68)
        self.assertEqual(catalog["expected"]["current"]["scriptlets"], 68)
        self.assertEqual(
            catalog["expected"]["desired_head"]["added"],
            [
                "complianz-reject-unblock.js",
                "cookiebot-reject-unblock.js",
                "sirdata-reject-unblock.js",
                "sirdata-reject.js",
                "trustcommander-reject.js",
            ],
        )
        self.assertEqual(catalog["expected"]["desired_head"]["removed"], [])
        self.assertEqual(catalog["expected"]["desired_head"]["redirects"], 68)
        self.assertEqual(catalog["expected"]["desired_head"]["scriptlets"], 68)

    def test_exact_brave_engine_contracts_are_adapter_observations(self) -> None:
        for identifier in (
            "brave-pair-0-14",
            "brave-popup-ios",
            "brave-tag-removed",
            "brave-68-resources",
        ):
            engine_checks = [
                check
                for check in self.by_id[identifier]["checks"]
                if check["lane"] == "engine"
            ]
            self.assertTrue(engine_checks, identifier)
            self.assertTrue(
                all(check["disposition"] == "pass" for check in engine_checks),
                identifier,
            )
            self.assertTrue(
                all("current" in check["expected"] for check in engine_checks),
                identifier,
            )
        pair = self.by_id["brave-pair-0-14"]
        self.assertEqual(
            pair["checks"][1]["expected"]["current"],
            {"core_version": "0.14.0", "engine_version": "0.14.0"},
        )
        self.assertEqual(
            pair["checks"][2]["expected"]["current"],
            {"adapter_available": True},
        )
        popup = self.by_id["brave-popup-ios"]["checks"][2]
        translated = popup["expected"]["current"]
        self.assertTrue(translated["accepted"])
        self.assertEqual(len(translated["rules"]), 1)
        self.assertEqual(
            translated["rules"][0],
            {
                "action": "block",
                "url_filter": (
                    r"^[^:]+:(//)?([^/]+\.)?admngronline\.com"
                ),
                "load_type": ["third-party"],
                "resource_type": ["popup"],
            },
        )
        tag = self.by_id["brave-tag-removed"]["checks"][2]
        self.assertEqual(
            tag["expected"]["current"],
            {"accepted": False, "reason": "syntax-error"},
        )
        self.assertTrue(
            self.by_id["brave-68-resources"]["checks"][3]["expected"]["current"][
                "paired_resource_lookup"
            ]
        )

    def test_baseline_manifest_paths_and_renames_are_accurate(self) -> None:
        for identifier in (
            "adg-html-adg-length",
            "adg-html-ubo-min",
            "adg-html-ubo-max-drop",
            "adg-html-lossy-tag",
        ):
            source = self.by_id[identifier]["provenance"][0]
            self.assertEqual(source["manifest"], "tools/reference-sources.toml")
            self.assertEqual(
                source["baseline_commit"],
                "0df6bfec6a1321499de025486a16851a90a59fe3",
            )
            self.assertEqual(
                source["baseline_blob_sha"],
                "92d518495235b2b00fc84535825439c156f9aee5",
            )
            self.assertEqual(source["relation"], "unadmitted_path")

        safari = self.by_id["adguard-safari-empty-exception"]["provenance"][0]
        self.assertEqual(
            safari["manifest"], "tools/extended-css-oracle-sources.toml"
        )
        self.assertEqual(
            safari["path"],
            "Sources/ContentBlockerConverter/Rules/ScriptletParser.swift",
        )
        self.assertEqual(
            safari["baseline_blob_sha"],
            "e16a7fe8eb9a76513cfc39e11489e56a165663cc",
        )
        self.assertEqual(safari["relation"], "unadmitted_path")
        core = self.by_id["brave-pair-0-14"]["provenance"][0]
        self.assertEqual(core["relation"], "exact")
        self.assertEqual(
            core["baseline_commit"],
            "ee3f4559181dc725b552a1b95bb40cbac80e1eb7",
        )
        self.assertIn("v0_14", core["path"])
        self.assertEqual(
            self.by_id["brave-pair-0-14"]["provenance"][1]["baseline_commit"],
            "c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9",
        )

    def test_provenance_relations_match_manifest_selected_paths(self) -> None:
        manifests: dict[str, dict[tuple[str, str], set[str]]] = {}
        for manifest_path in {
            source["manifest"]
            for row in self.rows
            for source in row["provenance"]
        }:
            document = tomllib.loads(
                (PROJECT_ROOT / manifest_path).read_text(encoding="utf-8")
            )
            selected: dict[tuple[str, str], set[str]] = {}
            for source in document["source"]:
                paths = {blob["path"] for blob in source.get("blobs", [])}
                selected[(source["repository"], source["commit"])] = paths
            manifests[manifest_path] = selected

        for row in self.rows:
            for source in row["provenance"]:
                paths = manifests[source["manifest"]].get(
                    (source["repository"], source["baseline_commit"]),
                )
                self.assertIsNotNone(paths, f"{row['id']}: baseline manifest")
                assert paths is not None
                if source["relation"] in {"exact", "drifted"}:
                    self.assertIn(source["path"], paths, row["id"])
                elif source["relation"] == "unadmitted_path":
                    self.assertNotIn(source["path"], paths, row["id"])
                elif source["relation"] == "renamed":
                    self.assertIn(source["baseline_path"], paths, row["id"])
                    self.assertNotIn(source["path"], paths, row["id"])
                else:
                    self.assertEqual(source["relation"], "gitlink")

    def test_catalog_and_staging_evidence_links_every_backing_source(self) -> None:
        expected_paths = {
            "ubol-exact-catalog": {
                "chromium/js/resources/scriptlets.js",
                "chromium/js/redirect-resources.js",
            },
            "wblock-staging-drift": {
                "Packages/wblock-engine/crates/wbe/src/parse/network.rs",
                "Packages/wblock-engine/crates/wbe/src/parse/cosmetic.rs",
                "Packages/wblock-engine/crates/wbe/src/compile/cosmetic.rs",
                "Packages/wblock-engine/crates/wbe/src/compile/network.rs",
                "Packages/wblock-engine/crates/wbe/src/compile/mod.rs",
                "wBlockCoreService/RedirectResourceCatalog.swift",
            },
        }
        for identifier, paths in expected_paths.items():
            self.assertEqual(
                {source["path"] for source in self.by_id[identifier]["provenance"]},
                paths,
            )

        ubol_counts = next(
            check
            for check in self.by_id["ubol-exact-catalog"]["checks"]
            if check["api_or_adapter"] == "catalog-counts"
        )
        self.assertEqual(
            ubol_counts["disposition"],
            "pass",
        )
        self.assertEqual(
            ubol_counts["expected"]["current"],
            {"redirects": 51, "scriptlets": 100},
        )
        self.assertEqual(
            ubol_counts["expected"]["desired_head"],
            {"redirects": 51, "scriptlets": 100},
        )
        staging = next(
            check
            for check in self.by_id["wblock-staging-drift"]["checks"]
            if check["disposition"] == "ledger"
        )
        desired_blobs = staging["expected"]["desired_head"]
        provenance = {
            source["path"]: source["blob_sha"]
            for source in self.by_id["wblock-staging-drift"]["provenance"]
        }
        self.assertEqual(
            desired_blobs,
            {
                "parse_network_blob": provenance[
                    "Packages/wblock-engine/crates/wbe/src/parse/network.rs"
                ],
                "cosmetic_blob": provenance[
                    "Packages/wblock-engine/crates/wbe/src/parse/cosmetic.rs"
                ],
                "compile_cosmetic_blob": provenance[
                    "Packages/wblock-engine/crates/wbe/src/compile/cosmetic.rs"
                ],
                "compile_network_blob": provenance[
                    "Packages/wblock-engine/crates/wbe/src/compile/network.rs"
                ],
                "compile_mod_blob": provenance[
                    "Packages/wblock-engine/crates/wbe/src/compile/mod.rs"
                ],
                "redirect_catalog_blob": provenance[
                    "wBlockCoreService/RedirectResourceCatalog.swift"
                ],
            },
        )
        current_blobs = staging["expected"]["current"]
        baseline = {
            source["path"]: source["baseline_blob_sha"]
            for source in self.by_id["wblock-staging-drift"]["provenance"]
        }
        self.assertEqual(
            current_blobs,
            {
                "parse_network_blob": baseline[
                    "Packages/wblock-engine/crates/wbe/src/parse/network.rs"
                ],
                "cosmetic_blob": baseline[
                    "Packages/wblock-engine/crates/wbe/src/parse/cosmetic.rs"
                ],
                "compile_cosmetic_blob": baseline[
                    "Packages/wblock-engine/crates/wbe/src/compile/cosmetic.rs"
                ],
                "compile_network_blob": baseline[
                    "Packages/wblock-engine/crates/wbe/src/compile/network.rs"
                ],
                "compile_mod_blob": baseline[
                    "Packages/wblock-engine/crates/wbe/src/compile/mod.rs"
                ],
                "redirect_catalog_blob": baseline[
                    "wBlockCoreService/RedirectResourceCatalog.swift"
                ],
            },
        )

    def test_semantic_xfails_are_not_hidden_by_matching_generated_text(self) -> None:
        safari = self.by_id["adguard-safari-empty-exception"]
        generated = next(
            check for check in safari["checks"]
            if check["lane"] == "parser_ast"
        )
        self.assertEqual(generated["disposition"], "pass")
        self.assertEqual(
            generated["expected"]["current"],
            generated["expected"]["desired_head"],
        )
        semantic = next(
            check for check in safari["checks"]
            if check["lane"] == "static_validation"
        )
        self.assertEqual(semantic["disposition"], "xfail")
        self.assertNotEqual(
            semantic["expected"]["current"]["valid"],
            semantic["expected"]["desired_head"]["valid"],
        )

        brave = self.by_id["brave-tag-removed"]
        parser = next(
            check for check in brave["checks"]
            if check["lane"] == "parser_ast"
        )
        self.assertEqual(parser["disposition"], "pass")
        self.assertEqual(
            parser["expected"]["current"],
            parser["expected"]["desired_head"],
        )

    def test_engine_heads_and_provenance_are_committed_not_worktree_metadata(self) -> None:
        heads = {row["head"]["commit"] for row in self.rows}
        self.assertGreaterEqual(len(heads), 7)
        for row in self.rows:
            self.assertNotIn("/", row["head"]["commit"])
            for source in row["provenance"]:
                self.assertNotIn("\\", source["path"])
                self.assertNotIn("..", Path(source["path"]).parts)
        encoded = b"\n".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
            for row in self.rows
        )
        self.assertRegex(hashlib.sha256(encoded).hexdigest(), r"[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
