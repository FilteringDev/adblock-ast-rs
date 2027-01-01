"""Tests for the stdlib-only regex oracle fixture protocol."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import regex_oracle  # noqa: E402


FAKE_ADAPTER = (
    Path(__file__).resolve().parent / "fakes" / "regex_oracle_adapter.py"
)
CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles.jsonl"
UBO_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-ubo.jsonl"
ADGUARD_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-adguard.jsonl"
SAFARI_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-safari.jsonl"
ABP_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-abp.jsonl"
WBLOCK_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-wblock.jsonl"
BRAVE_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-brave.jsonl"
FIREFOX_CORPUS = TOOLS_DIRECTORY / "fixtures" / "regex-oracles-firefox.jsonl"
UBO_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "ubo.mjs"
)
UBOL_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "ubol.mjs"
)
TSURLFILTER_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "tsurlfilter.mjs"
)
URLFILTER_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "urlfilter.py"
)
SAFARI_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "safari_converter.py"
)
ABP_EXTENSIONS_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "abp_extensions.mjs"
)
ABP2DNR_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "abp2dnr.mjs"
)
WBLOCK_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "wblock.py"
)
BRAVE_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "brave.py"
)
FIREFOX_ADAPTER = (
    TOOLS_DIRECTORY / "regex-oracle-adapters" / "firefox.py"
)


class RegexOracleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(
            prefix="regex-oracle-test-",
            dir=Path(__file__).resolve().parent,
        )
        self.base = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def fixture_value(
        self,
        *,
        identifier: str = "compile.case",
        stage: str = "compile",
        subjects: list[str] | None = None,
        expected: dict[str, object] | None = None,
    ) -> dict[str, object]:
        if subjects is None:
            subjects = []
        if expected is None:
            expected = {"accepted": True}
        return {
            "schema": 1,
            "id": identifier,
            "case": "focused protocol test",
            "adapter": "fixture-self",
            "stage": stage,
            "context": "network-pattern",
            "input": "ordinary",
            "subjects": subjects,
            "options": {},
            "expected": expected,
        }

    def write_fixture(
        self,
        values: list[dict[str, object]],
        *,
        name: str = "cases.jsonl",
    ) -> Path:
        path = self.base / name
        path.write_text(
            "".join(
                json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
                for value in values
            ),
            encoding="utf-8",
        )
        return path

    def adapters(self) -> dict[str, regex_oracle.AdapterExecutable]:
        self.assertTrue(FAKE_ADAPTER.is_file())
        return regex_oracle.parse_adapters(
            [f"fixture-self={os.fspath(FAKE_ADAPTER)}"]
        )

    def environment(self, mode: str) -> dict[str, str]:
        return {"REGEX_ORACLE_FAKE_MODE": mode}

    def run_cases(
        self,
        values: list[dict[str, object]],
        *,
        mode: str = "fixture",
        startup_timeout: float = 1.0,
        case_timeout: float = 1.0,
        environment: dict[str, str] | None = None,
    ) -> list[regex_oracle.FixtureCase]:
        path = self.write_fixture(values)
        fixtures = regex_oracle.load_fixtures(path)
        process_environment = self.environment(mode)
        if environment:
            process_environment.update(environment)
        regex_oracle.run_fixtures(
            fixtures,
            self.adapters(),
            startup_timeout=startup_timeout,
            case_timeout=case_timeout,
            environment=process_environment,
        )
        return fixtures

    def test_original_protocol_corpus_runs_with_exact_fixture_adapter(self) -> None:
        fixtures = regex_oracle.load_fixtures(CORPUS)
        regex_oracle.run_fixtures(
            fixtures,
            self.adapters(),
            environment=self.environment("fixture"),
        )

        self.assertEqual(
            [fixture.id for fixture in fixtures],
            [
                "unclosed-group",
                "bare-comma-quantifier",
                "unsupported-escape",
                "lookaround",
                "duplicate-named-group",
                "dnr-replacement-tokens",
                "ordinary-path",
            ],
        )

    def test_ubo_corpus_covers_product_stages_without_requiring_roots(self) -> None:
        fixtures = regex_oracle.load_fixtures(UBO_CORPUS)

        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"ubo", "ubol"},
        )
        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "compile", "translate", "match"},
        )
        self.assertEqual(
            {
                fixture.context
                for fixture in fixtures
                if fixture.adapter == "ubo" and fixture.stage == "match"
            },
            {
                "network-pattern",
                "network-plain",
                "domain-regex",
                "header-regex",
                "replacement-regex",
            },
        )

        with mock.patch.object(
            regex_oracle.shutil,
            "which",
            return_value="/toolchain/node",
        ):
            adapters = regex_oracle.parse_adapters(
                [
                    f"ubo={UBO_ADAPTER}",
                    f"ubol={UBOL_ADAPTER}",
                ]
            )
        self.assertEqual(
            set(adapters),
            {"ubo", "ubol"},
        )

    def test_adguard_corpora_cover_distinct_engine_boundaries(self) -> None:
        headless = regex_oracle.load_fixtures(ADGUARD_CORPUS)
        safari = regex_oracle.load_fixtures(SAFARI_CORPUS)

        self.assertEqual(
            {fixture.adapter for fixture in headless},
            {"tsurlfilter", "urlfilter"},
        )
        self.assertEqual(
            {fixture.adapter for fixture in safari},
            {"safari-converter"},
        )
        self.assertEqual(
            {fixture.stage for fixture in headless},
            {"recognize", "compile", "translate", "match"},
        )
        self.assertEqual(
            {fixture.stage for fixture in safari},
            {"translate"},
        )
        self.assertIn(
            "hls-regex",
            {fixture.context for fixture in headless},
        )
        self.assertIn(
            "domain-regex",
            {fixture.context for fixture in safari},
        )

        with mock.patch.object(
            regex_oracle.shutil,
            "which",
            return_value="/toolchain/node",
        ):
            adapters = regex_oracle.parse_adapters(
                [
                    f"tsurlfilter={TSURLFILTER_ADAPTER}",
                    f"urlfilter={URLFILTER_ADAPTER}",
                    f"safari-converter={SAFARI_ADAPTER}",
                ]
            )
        self.assertEqual(
            set(adapters),
            {"tsurlfilter", "urlfilter", "safari-converter"},
        )

    def test_abp_corpus_separates_javascript_from_native_re2(self) -> None:
        fixtures = regex_oracle.load_fixtures(ABP_CORPUS)

        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"abp-extensions", "abp2dnr"},
        )
        self.assertEqual(
            {
                fixture.stage
                for fixture in fixtures
                if fixture.adapter == "abp-extensions"
            },
            {"recognize", "compile", "translate", "match"},
        )
        self.assertEqual(
            {
                fixture.stage
                for fixture in fixtures
                if fixture.adapter == "abp2dnr"
            },
            {"compile"},
        )
        self.assertIn(
            "abp2dnr-compile-capacity",
            {fixture.id for fixture in fixtures},
        )
        self.assertIn(
            "abp-mv3-translate-capacity",
            {fixture.id for fixture in fixtures},
        )

        with mock.patch.object(
            regex_oracle.shutil,
            "which",
            return_value="/toolchain/node",
        ):
            adapters = regex_oracle.parse_adapters(
                [
                    f"abp-extensions={ABP_EXTENSIONS_ADAPTER}",
                    f"abp2dnr={ABP2DNR_ADAPTER}",
                ]
            )
        self.assertEqual(set(adapters), {"abp-extensions", "abp2dnr"})

    def test_wblock_corpus_separates_lowering_runtime_and_simulator(self) -> None:
        fixtures = regex_oracle.load_fixtures(WBLOCK_CORPUS)

        self.assertEqual({fixture.adapter for fixture in fixtures}, {"wblock"})
        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "compile", "translate", "match"},
        )
        self.assertEqual(
            {
                fixture.options.get("pipeline")
                for fixture in fixtures
                if fixture.stage == "match"
            },
            {"runtime", "webkit"},
        )

        adapters = regex_oracle.parse_adapters(
            [f"wblock={WBLOCK_ADAPTER}"]
        )
        self.assertEqual(set(adapters), {"wblock"})

    def test_brave_corpus_separates_runtime_resources_and_ios_translation(
        self,
    ) -> None:
        fixtures = regex_oracle.load_fixtures(BRAVE_CORPUS)

        self.assertEqual({fixture.adapter for fixture in fixtures}, {"brave"})
        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "compile", "translate", "match"},
        )
        self.assertEqual(
            {
                fixture.context
                for fixture in fixtures
                if fixture.context.endswith("-resource")
            },
            {"redirect-resource", "scriptlet-resource"},
        )
        self.assertTrue(
            any(
                fixture.stage == "translate"
                and fixture.context == "network-pattern"
                for fixture in fixtures
            )
        )

        adapters = regex_oracle.parse_adapters([f"brave={BRAVE_ADAPTER}"])
        self.assertEqual(set(adapters), {"brave"})

    def test_firefox_corpus_separates_fork_runtime_without_brave_resources(
        self,
    ) -> None:
        fixtures = regex_oracle.load_fixtures(FIREFOX_CORPUS)

        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {"firefox"},
        )
        self.assertEqual(
            {fixture.stage for fixture in fixtures},
            {"recognize", "compile", "match", "translate"},
        )
        self.assertIn(
            "redirect-resource",
            {fixture.context for fixture in fixtures},
        )
        self.assertIn(
            "firefox-compile-unclosed",
            {fixture.id for fixture in fixtures},
        )
        adapters = regex_oracle.parse_adapters([f"firefox={FIREFOX_ADAPTER}"])
        self.assertEqual(set(adapters), {"firefox"})

    def test_complete_fixture_matrix_has_unique_ids_and_all_adapters(self) -> None:
        fixtures = [
            fixture
            for corpus in (
                CORPUS,
                UBO_CORPUS,
                ADGUARD_CORPUS,
                SAFARI_CORPUS,
                ABP_CORPUS,
                WBLOCK_CORPUS,
                BRAVE_CORPUS,
                FIREFOX_CORPUS,
            )
            for fixture in regex_oracle.load_fixtures(corpus)
        ]

        self.assertEqual(len(fixtures), 208)
        self.assertEqual(len({fixture.id for fixture in fixtures}), 208)
        self.assertEqual(
            {fixture.adapter for fixture in fixtures},
            {
                "fixture-self",
                "ubo",
                "ubol",
                "tsurlfilter",
                "urlfilter",
                "safari-converter",
                "abp-extensions",
                "abp2dnr",
                "wblock",
                "brave",
                "firefox",
            },
        )

    def test_request_removes_fixture_only_fields_and_adds_protocol_version(
        self,
    ) -> None:
        request_log = self.base / "request.jsonl"
        value = self.fixture_value()
        value["options"] = {"flag": "value"}
        self.run_cases(
            [value],
            environment={
                "REGEX_ORACLE_FAKE_REQUEST_LOG": os.fspath(request_log),
            },
        )

        request = json.loads(request_log.read_text(encoding="utf-8"))
        self.assertEqual(
            request,
            {
                "v": 1,
                "id": "compile.case",
                "adapter": "fixture-self",
                "stage": "compile",
                "context": "network-pattern",
                "input": "ordinary",
                "subjects": [],
                "options": {"flag": "value"},
            },
        )

    def test_cli_executes_persistent_fake_without_a_shell(self) -> None:
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = regex_oracle.main(
                [
                    "run",
                    "--fixtures",
                    os.fspath(CORPUS),
                    "--adapter",
                    f"fixture-self={FAKE_ADAPTER}",
                ]
            )

        self.assertEqual(status, 0, stderr.getvalue())
        self.assertIn("7 cases, 1 adapters", stdout.getvalue())

    def test_cli_writes_normalized_observation_report(self) -> None:
        report = self.base / "observations.jsonl"
        status = regex_oracle.main(
            [
                "run",
                "--fixtures",
                os.fspath(CORPUS),
                "--adapter",
                f"fixture-self={FAKE_ADAPTER}",
                "--report",
                os.fspath(report),
            ]
        )

        self.assertEqual(status, 0)
        records = [
            json.loads(line)
            for line in report.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(records), 7)
        self.assertTrue(
            all(record["status"] == "matched" for record in records)
        )
        self.assertNotIn("input", records[0])
        self.assertEqual(records[0]["id"], "unclosed-group")

    def test_cli_report_records_mismatch_without_adapter_diagnostics(self) -> None:
        report = self.base / "failed-observations.jsonl"
        stdout = StringIO()
        stderr = StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {"REGEX_ORACLE_FAKE_MODE": "rejected"},
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = regex_oracle.main(
                [
                    "run",
                    "--fixtures",
                    os.fspath(CORPUS),
                    "--adapter",
                    f"fixture-self={FAKE_ADAPTER}",
                    "--report",
                    os.fspath(report),
                ]
            )

        self.assertEqual(status, 1)
        records = [
            json.loads(line)
            for line in report.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [record["status"] for record in records],
            ["mismatch", "failed"],
        )

    def test_fixture_rejects_duplicate_ids(self) -> None:
        path = self.write_fixture(
            [self.fixture_value(), self.fixture_value(identifier="compile.case")]
        )
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "duplicate id"):
            regex_oracle.load_fixtures(path)

    def test_fixture_rejects_unknown_and_missing_fields(self) -> None:
        unknown = self.fixture_value()
        unknown["engine"] = "extra"
        unknown_path = self.write_fixture([unknown], name="unknown.jsonl")
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "unknown field"):
            regex_oracle.load_fixtures(unknown_path)

        missing = self.fixture_value()
        del missing["case"]
        missing_path = self.write_fixture([missing], name="missing.jsonl")
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "missing field"):
            regex_oracle.load_fixtures(missing_path)

    def test_fixture_rejects_duplicate_json_fields(self) -> None:
        path = self.base / "duplicate-key.jsonl"
        path.write_text(
            '{"schema":1,"schema":1,"id":"case",'
            '"case":"case","adapter":"fixture-self","stage":"compile",'
            '"context":"network-pattern","input":"x","subjects":[],'
            '"options":{},"expected":{"accepted":true}}\n',
            encoding="utf-8",
        )

        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "malformed JSON"):
            regex_oracle.load_fixtures(path)

    def test_fixture_rejects_stage_payload_violations(self) -> None:
        cases = [
            (
                self.fixture_value(stage="compile", subjects=["subject"]),
                "must not include",
            ),
            (
                self.fixture_value(stage="match", subjects=[], expected={"matches": []}),
                "at least one",
            ),
            (
                self.fixture_value(
                    stage="match",
                    subjects=["subject"],
                    expected={"matches": []},
                ),
                "align with subjects",
            ),
        ]
        for index, (value, message) in enumerate(cases):
            with self.subTest(index=index):
                path = self.write_fixture([value], name=f"stage-{index}.jsonl")
                with self.assertRaisesRegex(regex_oracle.RegexOracleError, message):
                    regex_oracle.load_fixtures(path)

    def test_fixture_rejects_invalid_observations_and_identifiers(self) -> None:
        cases = [
            (self.fixture_value(identifier="Upper"), "match \\[a-z0-9"),
            (
                self.fixture_value(expected={"accepted": False}),
                "include reason",
            ),
            (
                self.fixture_value(
                    expected={"accepted": True, "reason": "unexpected"}
                ),
                "must not include reason",
            ),
            (
                self.fixture_value(expected={"accepted": 1}),
                "must be a boolean",
            ),
        ]
        for index, (value, message) in enumerate(cases):
            with self.subTest(index=index):
                path = self.write_fixture([value], name=f"observation-{index}.jsonl")
                with self.assertRaisesRegex(regex_oracle.RegexOracleError, message):
                    regex_oracle.load_fixtures(path)

    def test_translated_rule_observations_are_exact_and_bounded(self) -> None:
        rule = {
            "action": "block",
            "url_filter": r"^https://example\.test/",
            "load_type": ["third-party"],
            "resource_type": ["popup"],
        }
        valid = self.fixture_value(
            stage="translate",
            expected={"accepted": True, "rules": [rule]},
        )
        fixture = regex_oracle.load_fixtures(
            self.write_fixture([valid], name="translated-valid.jsonl")
        )[0]
        self.assertEqual(fixture.expected, valid["expected"])

        invalid_rules = [
            [],
            [rule, rule],
            [{**rule, "unexpected": True}],
            [{**rule, "load_type": ["third-party", "first-party"]}],
            [{**rule, "resource_type": ["popup", "popup"]}],
        ]
        for index, rules in enumerate(invalid_rules):
            with self.subTest(index=index):
                value = self.fixture_value(
                    stage="translate",
                    expected={"accepted": True, "rules": rules},
                )
                path = self.write_fixture(
                    [value],
                    name=f"translated-invalid-{index}.jsonl",
                )
                with self.assertRaises(regex_oracle.RegexOracleError):
                    regex_oracle.load_fixtures(path)

        unexpected_stage = self.fixture_value(
            stage="compile",
            expected={"accepted": True, "rules": [rule]},
        )
        with self.assertRaisesRegex(
            regex_oracle.RegexOracleError,
            "translated rules require",
        ):
            regex_oracle.load_fixtures(
                self.write_fixture(
                    [unexpected_stage],
                    name="translated-wrong-stage.jsonl",
                )
            )

    def test_fixture_rejects_blank_control_utf8_nul_and_size_violations(
        self,
    ) -> None:
        blank = self.base / "blank.jsonl"
        blank.write_text("\n", encoding="utf-8")
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "blank line"):
            regex_oracle.load_fixtures(blank)

        invalid_utf8 = self.base / "utf8.jsonl"
        invalid_utf8.write_bytes(b'{"x":"\xff"}\n')
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "UTF-8"):
            regex_oracle.load_fixtures(invalid_utf8)

        nul = self.base / "nul.jsonl"
        nul.write_bytes(b'{"x":"a\x00b"}\n')
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "control"):
            regex_oracle.load_fixtures(nul)

        escaped_control = self.fixture_value()
        escaped_control["input"] = "a\nb"
        control_path = self.write_fixture(
            [escaped_control],
            name="escaped-control.jsonl",
        )
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "control"):
            regex_oracle.load_fixtures(control_path)

        line_cap = self.base / "line-cap.jsonl"
        line_cap.write_bytes(b"x" * (64 * 1024 + 1) + b"\n")
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "64KiB"):
            regex_oracle.load_fixtures(line_cap)

        file_cap = self.base / "file-cap.jsonl"
        file_cap.write_bytes(b" " * (1024 * 1024 + 1))
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "size bound"):
            regex_oracle.load_fixtures(file_cap)

    def test_missing_and_duplicate_adapters_fail_locally(self) -> None:
        missing = self.base / "missing-adapter"
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "unavailable"):
            regex_oracle.parse_adapter(
                f"fixture-self={os.fspath(missing)}"
            )
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "more than once"):
            regex_oracle.parse_adapters(
                [
                    f"fixture-self={FAKE_ADAPTER}",
                    f"fixture-self={FAKE_ADAPTER}",
                ]
            )

        fixtures = [regex_oracle.validate_fixture(self.fixture_value())]
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "unavailable"):
            regex_oracle.run_fixtures(fixtures, {})

    def test_non_executable_python_adapter_uses_interpreter_without_a_shell(
        self,
    ) -> None:
        script = self.base / "adapter.py"
        script.write_bytes(FAKE_ADAPTER.read_bytes())
        script.chmod(0o644)

        adapter = regex_oracle.parse_adapter(
            f"fixture-self={os.fspath(script)}"
        )

        self.assertEqual(adapter.command, (sys.executable, os.fspath(script)))

    def test_non_executable_node_adapter_uses_pinned_entry_runtime(self) -> None:
        script = self.base / "adapter.mjs"
        script.write_text("export {};\n", encoding="utf-8")
        script.chmod(0o644)

        with mock.patch.object(
            regex_oracle.shutil,
            "which",
            return_value="/toolchain/node",
        ):
            adapter = regex_oracle.parse_adapter(
                f"fixture-self={os.fspath(script)}"
            )

        self.assertEqual(
            adapter.command,
            ("/toolchain/node", os.fspath(script)),
        )

    def test_non_executable_node_adapter_reports_unavailable_runtime(self) -> None:
        script = self.base / "adapter.mjs"
        script.write_text("export {};\n", encoding="utf-8")
        script.chmod(0o644)

        with (
            mock.patch.object(regex_oracle.shutil, "which", return_value=None),
            self.assertRaisesRegex(
                regex_oracle.RegexOracleError,
                "Node.js runtime",
            ),
        ):
            regex_oracle.parse_adapter(
                f"fixture-self={os.fspath(script)}"
            )

    def test_observation_mismatch_is_rejected(self) -> None:
        value = self.fixture_value()
        value["expected"] = {"accepted": True}
        with self.assertRaisesRegex(
            regex_oracle.RegexOracleError, "observation mismatch"
        ):
            self.run_cases([value], mode="rejected")

    def test_malformed_wrong_id_extra_truncated_and_nonzero_are_rejected(
        self,
    ) -> None:
        for mode, message in (
            ("malformed-json", "malformed JSON"),
            ("wrong-id", "wrong case id"),
            ("extra-line", "extra output"),
            ("extra-line-delayed", "extra output"),
            ("truncated", "complete response"),
            ("nonzero", "exited nonzero"),
        ):
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(regex_oracle.RegexOracleError, message):
                    self.run_cases([self.fixture_value()], mode=mode)

    def test_output_line_cap_is_enforced(self) -> None:
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "64KiB cap"):
            self.run_cases([self.fixture_value()], mode="output-cap")

    def test_startup_and_case_timeouts_are_enforced_and_clean_groups(self) -> None:
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "startup timeout"):
            self.run_cases(
                [self.fixture_value()],
                mode="startup-timeout",
                startup_timeout=0.1,
            )

        child_file = self.base / "child.pid"
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "startup timeout"):
            self.run_cases(
                [self.fixture_value()],
                mode="timeout",
                startup_timeout=0.1,
                environment={
                    "REGEX_ORACLE_FAKE_CHILD_PID_FILE": os.fspath(child_file),
                },
            )
        child_pid = int(child_file.read_text(encoding="ascii"))
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail(f"adapter child process {child_pid} survived cleanup")

    def test_adapter_must_exit_after_fixture_input_closes(self) -> None:
        with self.assertRaisesRegex(
            regex_oracle.RegexOracleError,
            "did not exit after its input closed",
        ):
            self.run_cases(
                [self.fixture_value()],
                mode="shutdown-timeout",
            )

    def test_timeouts_must_be_finite_and_positive(self) -> None:
        fixtures = [regex_oracle.validate_fixture(self.fixture_value())]
        for timeout in (0.0, -1.0, float("nan"), float("inf")):
            with self.subTest(timeout=timeout):
                with self.assertRaisesRegex(
                    regex_oracle.RegexOracleError,
                    "timeouts must be positive",
                ):
                    regex_oracle.run_fixtures(
                        fixtures,
                        self.adapters(),
                        startup_timeout=timeout,
                    )
                with self.assertRaisesRegex(
                    regex_oracle.RegexOracleError,
                    "timeouts must be positive",
                ):
                    regex_oracle.run_fixtures(
                        fixtures,
                        self.adapters(),
                        case_timeout=timeout,
                    )

    def test_case_timeout_is_distinct_from_startup_timeout(self) -> None:
        values = [
            self.fixture_value(identifier="first"),
            self.fixture_value(identifier="second"),
        ]
        fake = self.base / "slow-second.py"
        fake.write_text(
            "\n".join(
                [
                    "#!/usr/bin/env python3",
                    "import json, sys, time",
                    "for raw in sys.stdin:",
                    "    request = json.loads(raw)",
                    "    if request['id'] == 'second': time.sleep(60)",
                    "    print(json.dumps({'v': 1, 'id': request['id'], "
                    "'observation': {'accepted': True}}), flush=True)",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        fake.chmod(0o755)
        fixtures = [
            regex_oracle.validate_fixture(value) for value in values
        ]
        adapters = regex_oracle.parse_adapters(
            [f"fixture-self={os.fspath(fake)}"]
        )
        with self.assertRaisesRegex(regex_oracle.RegexOracleError, "case timeout"):
            regex_oracle.run_fixtures(
                fixtures,
                adapters,
                startup_timeout=1,
                case_timeout=0.1,
            )

    def test_stderr_is_bounded_and_sanitized_on_protocol_failure(self) -> None:
        with self.assertRaises(regex_oracle.RegexOracleError) as caught:
            self.run_cases([self.fixture_value()], mode="stderr-malformed")

        message = str(caught.exception)
        self.assertIn("stderr:", message)
        self.assertNotIn("\x1b", message)
        self.assertIn(r"\x1b", message)
        self.assertIn("<stderr truncated>", message)
        self.assertLess(len(message), 2000)

    def test_large_stderr_does_not_block_a_valid_adapter(self) -> None:
        self.run_cases([self.fixture_value()], mode="stderr")

    def test_match_request_and_response_require_boolean_alignment(self) -> None:
        value = self.fixture_value(
            stage="match",
            subjects=["a", "b"],
            expected={"matches": [True, False]},
        )
        value["input"] = "a"
        value["options"] = {"fixture_matches": [True, False]}
        self.run_cases([value])

    def test_cli_reports_sanitized_failure_without_traceback(self) -> None:
        stderr = StringIO()
        with redirect_stderr(stderr):
            status = regex_oracle.main(
                [
                    "run",
                    "--fixtures",
                    os.fspath(CORPUS),
                    "--adapter",
                    "fixture-self=does-not-exist",
                ]
            )

        self.assertEqual(status, 1)
        self.assertIn("adapter 'fixture-self' executable is unavailable", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn("does-not-exist", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
