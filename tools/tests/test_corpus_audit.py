"""Local corpus audit tests using disposable Git repositories."""

from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
PROJECT_ROOT = TOOLS_DIRECTORY.parent
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import corpus_audit  # noqa: E402
import corpus_audit_common  # noqa: E402
import corpus_audit_git  # noqa: E402


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "corpus-audit"


class CorpusAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="adblock-ast-corpus-audit-",
            dir=PROJECT_ROOT.parent,
        )
        self.base = Path(self.temporary.name)
        self.repository = self.base / "corpus"
        self.repository.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "user.name", "Corpus Audit Tests")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def git(self, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(self.repository), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            text=True,
        )
        return result.stdout.strip()

    def copy_fixture(self, name: str) -> Path:
        target = self.repository / "lists" / "fixture.txt"
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(FIXTURES / name, target)
        return target

    def commit_fixture(self, name: str = "basic.txt") -> str:
        self.copy_fixture(name)
        self.git("add", ".")
        self.git("commit", "-q", "-m", name)
        return self.git("rev-parse", "HEAD")

    def manifest(self, pin: str | None = None) -> Path:
        lines = [
            "schema_version = 1",
            "[[source]]",
            'key = "fixture"',
            'environment = "ADBLOCK_AST_FIXTURE_ROOT"',
            'repository = "example/fixture"',
            'platform = "adguard"',
            'paths = ["lists"]',
            'suffixes = [".txt"]',
        ]
        if pin is not None:
            lines.append(f'pin = "{pin}"')
        manifest = self.base / "corpus-sources.toml"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return manifest

    def multi_manifest(self) -> Path:
        lines = ["schema_version = 1"]
        for key, environment in (
            ("first", "ADBLOCK_AST_FIRST_ROOT"),
            ("second", "ADBLOCK_AST_SECOND_ROOT"),
        ):
            lines.extend(
                [
                    "[[source]]",
                    f'key = "{key}"',
                    f'environment = "{environment}"',
                    f'repository = "example/{key}"',
                    'platform = "adguard"',
                    'paths = ["lists"]',
                    'suffixes = [".txt"]',
                ]
            )
        manifest = self.base / "multi.toml"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return manifest

    def test_default_missing_roots_are_unavailable(self) -> None:
        sources = corpus_audit.load_manifest(
            PROJECT_ROOT / corpus_audit.DEFAULT_MANIFEST
        )

        report = corpus_audit.audit_report(sources, environment={})

        self.assertEqual(report["command"], "audit")
        self.assertEqual(report["summary"]["sources"], 4)
        self.assertEqual(report["summary"]["unavailable"], 4)
        self.assertTrue(
            all(
                source["status"] == "unavailable"
                and source["diagnostic"] == "missing_root"
                for source in report["sources"]
            )
        )

    def test_named_environment_root_runs_bounded_public_worker(self) -> None:
        self.commit_fixture()
        sources = corpus_audit.load_manifest(self.manifest())
        secret = "||example.invalid^"

        with mock.patch.dict(
            "os.environ", {"ADBLOCK_AST_FIXTURE_ROOT": str(self.repository)}
        ):
            report = corpus_audit.audit_report(sources)

        source = report["sources"][0]
        record = source["selected_files"][0]
        self.assertEqual(source["status"], "available")
        self.assertEqual(record["file"], "lists/fixture.txt")
        self.assertEqual(record["category"], "accepted")
        self.assertTrue(record["round_trip_exact"])
        self.assertEqual(record["panic_count"], 0)
        self.assertEqual(record["counts"]["rules"], 4)
        self.assertEqual(record["line_endings"], {"crlf": 0, "lf": 3, "cr": 0})
        encoded = json.dumps(report)
        self.assertNotIn(secret, encoded)

    def test_tolerant_rejection_is_aggregated_without_rule_text(self) -> None:
        self.commit_fixture("invalid.txt")
        sources = corpus_audit.load_manifest(self.manifest())

        report = corpus_audit.audit_report(
            sources,
            roots={"fixture": self.repository},
            environment={},
        )

        record = report["sources"][0]["selected_files"][0]
        self.assertEqual(record["category"], "rejected")
        self.assertEqual(record["counts"]["invalid"], 1)
        self.assertTrue(record["diagnostics"])
        self.assertNotIn("ads$", json.dumps(report))

    def test_file_line_and_selection_work_limits_are_bounded(self) -> None:
        self.commit_fixture()
        second = self.repository / "lists" / "second.txt"
        shutil.copyfile(FIXTURES / "changed.txt", second)
        self.git("add", ".")
        self.git("commit", "-q", "-m", "second")
        sources = corpus_audit.load_manifest(self.manifest())
        limits = corpus_audit.Limits(
            max_files=1,
            max_file_lines=1,
            max_work_entries=1,
        )

        report = corpus_audit.audit_report(
            sources,
            roots={"fixture": self.repository},
            environment={},
            limits=limits,
        )

        source = report["sources"][0]
        self.assertEqual(len(source["selected_files"]), 1)
        self.assertEqual(
            source["selected_files"][0]["diagnostics"], {"line_limit": 1}
        )
        self.assertTrue(source["summary"]["selection_truncated"])
        self.assertLessEqual(source["summary"]["selection_entries"], 1)

    def test_selection_rotates_across_manifest_path_roots(self) -> None:
        for directory in ("easylist", "easyprivacy", "fanboy-addon"):
            root = self.repository / directory
            root.mkdir()
            for index in range(8):
                (root / f"{directory}-{index}.txt").write_text(
                    "||example.test^\n", encoding="utf-8"
                )
        (self.repository / "root.txt").write_text(
            "||root.example^\n", encoding="utf-8"
        )
        self.git("add", ".")
        self.git("commit", "-q", "-m", "stratified corpus")
        manifest = self.base / "stratified.toml"
        manifest.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    "[[source]]",
                    'key = "fixture"',
                    'environment = "ADBLOCK_AST_FIXTURE_ROOT"',
                    'repository = "example/fixture"',
                    'platform = "abp"',
                    'paths = ["easylist", "easyprivacy", "fanboy-addon", "."]',
                    'suffixes = [".txt"]',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        source = corpus_audit.load_manifest(manifest)[0]

        selected, _, truncated, diagnostics = corpus_audit_git.select_files(
            self.repository,
            source,
            corpus_audit.Limits(max_files=12, max_work_entries=100),
        )

        self.assertEqual(len(selected), 12)
        self.assertTrue(
            any(path.startswith("easylist/") for path in selected)
        )
        self.assertTrue(
            any(path.startswith("easyprivacy/") for path in selected)
        )
        self.assertTrue(
            any(path.startswith("fanboy-addon/") for path in selected)
        )
        self.assertIn("root.txt", selected)
        self.assertTrue(truncated)
        self.assertIn("file_limit", diagnostics)

    def test_global_file_byte_and_line_quotas_span_sources(self) -> None:
        self.commit_fixture()
        source_specs = corpus_audit.load_manifest(self.multi_manifest())
        roots = {"first": self.repository, "second": self.repository}
        cases = (
            (corpus_audit.Limits(max_files=1), "file_limit"),
            (corpus_audit.Limits(max_total_bytes=1), "source_byte_limit"),
            (corpus_audit.Limits(max_total_lines=1), "line_limit"),
            (corpus_audit.Limits(max_work_entries=1), "work_limit"),
        )
        for limits, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                report = corpus_audit.audit_report(
                    source_specs, roots=roots, environment={}, limits=limits
                )
                self.assertLessEqual(
                    report["summary"]["work"]["files"], limits.max_files * 2
                )
                self.assertLessEqual(
                    report["summary"]["work"]["bytes"], limits.max_total_bytes * 2
                )
                self.assertLessEqual(
                    report["summary"]["work"]["lines"], limits.max_total_lines * 2
                )
                self.assertEqual(
                    report["limits"]["max_files"], limits.max_files * 2
                )
                self.assertEqual(
                    report["limits"]["max_total_bytes"],
                    limits.max_total_bytes * 2,
                )
                self.assertEqual(
                    report["limits"]["max_total_lines"],
                    limits.max_total_lines * 2,
                )
                self.assertEqual(
                    report["limits"]["max_work_entries"],
                    limits.max_work_entries * 2,
                )
                self.assertLessEqual(
                    report["summary"]["work"]["selection_entries"],
                    limits.max_work_entries * 2,
                )
                self.assertTrue(
                    all(source["selected_files"] for source in report["sources"])
                )
                self.assertIn(diagnostic, json.dumps(report))

    def test_manifest_limits_and_controls_are_rejected(self) -> None:
        cases = (
            ("bytes", b"x" * (corpus_audit_common.MAX_MANIFEST_BYTES + 1)),
            (
                "string",
                b"schema_version=1\n[[source]]\nkey=\""
                + b"a" * (corpus_audit_common.MAX_MANIFEST_STRING_BYTES + 1)
                + b"\"",
            ),
            (
                "control",
                b'schema_version=1\n[[source]]\nkey="bad\\nvalue"',
            ),
            (
                "sources",
                ("\n".join(
                    [
                        "schema_version=1",
                        *(
                            '[[source]]\nkey="k{i}"\nenvironment="ADBLOCK_AST_K{i}_ROOT"'
                            for i in range(corpus_audit_common.MAX_MANIFEST_SOURCES + 1)
                        ),
                    ]
                )).encode(),
            ),
            (
                "paths",
                (
                    "schema_version=1\n[[source]]\n"
                    'key="fixture"\nenvironment="ADBLOCK_AST_FIXTURE_ROOT"\n'
                    'repository="example/fixture"\nplatform="adguard"\n'
                    f'paths=[{",".join(chr(34) + str(i) + chr(34) for i in range(33))}]\n'
                    'suffixes=[".txt"]\n'
                ).encode(),
            ),
        )
        for name, contents in cases:
            with self.subTest(name=name):
                manifest = self.base / f"{name}.toml"
                manifest.write_bytes(contents)
                with self.assertRaises(corpus_audit.CorpusAuditError):
                    corpus_audit.load_manifest(manifest)

    def test_global_git_status_output_is_capped(self) -> None:
        self.commit_fixture()
        for index in range(900):
            name = f"untracked-{index:04d}-{'x' * 80}.txt"
            (self.repository / name).write_text("x\n", encoding="utf-8")
        source = corpus_audit.load_manifest(self.manifest())[0]

        inspection = corpus_audit.inspect_root(source, str(self.repository))

        self.assertEqual(inspection["diagnostic"], "git_status_output_limit")

    def test_sparse_and_assume_unchanged_are_rejected(self) -> None:
        self.commit_fixture()
        source = corpus_audit.load_manifest(self.manifest())[0]
        self.git("config", "core.sparseCheckout", "true")
        self.assertEqual(
            corpus_audit.inspect_root(source, str(self.repository))["diagnostic"],
            "sparse_checkout",
        )
        self.git("config", "core.sparseCheckout", "false")
        self.git("update-index", "--assume-unchanged", "lists/fixture.txt")

        selected, _, _, diagnostics = corpus_audit_git.select_files(
            self.repository, source, corpus_audit.Limits()
        )

        self.assertEqual(selected, [])
        self.assertEqual(diagnostics["assume_unchanged"], 1)

    def test_stream_timeout_and_skipped_matching_paths_are_explicit(self) -> None:
        self.commit_fixture()
        source = corpus_audit.load_manifest(self.manifest())[0]
        selected, _, truncated, diagnostics = corpus_audit_git.select_files(
            self.repository,
            source,
            corpus_audit.Limits(worker_timeout=0),
        )
        self.assertEqual(selected, [])
        self.assertTrue(truncated)
        self.assertIn("stream_timeout", diagnostics)

        link = self.repository / "lists" / "linked.txt"
        link.symlink_to("../lists/fixture.txt")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "link")
        _, _, _, skipped = corpus_audit_git.select_files(
            self.repository, source, corpus_audit.Limits()
        )
        self.assertIn("symlink_candidate", skipped)

    def test_nul_paths_and_subprocess_value_errors_are_converted(self) -> None:
        source = corpus_audit.load_manifest(self.manifest())[0]
        self.assertEqual(
            corpus_audit.inspect_root(source, "bad\0root")["diagnostic"],
            "invalid_root",
        )
        with mock.patch(
            "corpus_audit_git.subprocess.Popen", side_effect=ValueError("nul")
        ):
            with self.assertRaises(corpus_audit.CorpusAuditError):
                corpus_audit_git.git(self.repository, "rev-parse", "HEAD")
        worker = corpus_audit.Worker()
        with mock.patch.object(
            worker, "build", return_value=Path("/unused/worker")
        ), mock.patch(
            "corpus_audit.subprocess.run", side_effect=ValueError("nul")
        ):
            failure = worker.run(
                FIXTURES / "basic.txt",
                source,
                "tolerant",
                corpus_audit.Limits(),
                10,
            )
        self.assertEqual(failure["diagnostics"], {"worker_unavailable": 1})

    def test_nested_worker_target_is_ignored(self) -> None:
        ignored = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("/tools/corpus-audit-worker/target/", ignored)
        target = PROJECT_ROOT / "tools" / "corpus-audit-worker" / "target"
        target.mkdir()
        result = subprocess.run(
            [
                "git",
                "-C",
                str(PROJECT_ROOT),
                "check-ignore",
                "-q",
                str(target.relative_to(PROJECT_ROOT)),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        target.rmdir()

    def test_explicit_cli_root_and_byte_limit_are_reported(self) -> None:
        self.commit_fixture()
        manifest = self.manifest()
        output = StringIO()

        with redirect_stdout(output):
            status = corpus_audit.main(
                [
                    "audit",
                    "--manifest",
                    str(manifest),
                    "--root",
                    f"fixture={self.repository}",
                    "--max-file-bytes",
                    "8",
                    "--mode",
                    "strict",
                ]
            )

        self.assertEqual(status, 0)
        report = json.loads(output.getvalue())
        record = report["sources"][0]["selected_files"][0]
        self.assertEqual(record["category"], "unsupported")
        self.assertEqual(record["parser_mode"], "strict")
        self.assertEqual(record["diagnostics"], {"byte_limit": 1})
        self.assertNotIn("example.invalid", output.getvalue())

    def test_documented_named_root_flag_and_environment_are_accepted(self) -> None:
        self.commit_fixture()
        cases = (
            (
                ["--adguard-filters-root", str(self.repository)],
                {},
            ),
            (
                [],
                {"ADBLOCK_AST_ADGUARD_FILTERS_ROOT": str(self.repository)},
            ),
        )
        for extra, environment in cases:
            with self.subTest(explicit=bool(extra)):
                output = StringIO()
                with mock.patch.dict("os.environ", environment):
                    with redirect_stdout(output):
                        status = corpus_audit.main(["drift", *extra])
                report = json.loads(output.getvalue())
                adguard = next(
                    source
                    for source in report["sources"]
                    if source["corpus"] == "adguard-filters"
                )
                self.assertEqual(status, 0)
                self.assertEqual(adguard["status"], "available")
                self.assertEqual(adguard["drift_status"], "not_configured")

    def test_dirty_roots_and_roots_inside_project_are_unavailable(self) -> None:
        self.commit_fixture()
        (self.repository / "untracked.txt").write_text("dirty\n", encoding="utf-8")
        sources = corpus_audit.load_manifest(self.manifest())

        dirty = corpus_audit.inspect_root(sources[0], str(self.repository))
        inside = corpus_audit.Source(
            "fixture",
            "ADBLOCK_AST_FIXTURE_ROOT",
            "example/fixture",
            "adguard",
            ("lists",),
            (".txt",),
            None,
        )

        self.assertEqual(dirty["diagnostic"], "root_dirty")
        self.assertEqual(
            corpus_audit.inspect_root(inside, str(PROJECT_ROOT))["diagnostic"],
            "invalid_root",
        )

    def test_pin_report_detects_selected_path_drift_without_mutation(self) -> None:
        pin = self.commit_fixture()
        (self.repository / "NOTES.md").write_text("metadata\n", encoding="utf-8")
        self.git("add", "NOTES.md")
        self.git("commit", "-q", "-m", "metadata")
        sources = corpus_audit.load_manifest(self.manifest(pin))

        unchanged = corpus_audit.drift_report(
            sources, roots={"fixture": self.repository}, environment={}
        )
        unchanged_head = unchanged["sources"][0]["head"]

        self.assertFalse(unchanged["sources"][0]["selected_path_drift"])
        self.commit_fixture("changed.txt")
        drifted = corpus_audit.drift_report(
            sources, roots={"fixture": self.repository}, environment={}
        )

        self.assertTrue(drifted["sources"][0]["selected_path_drift"])
        self.assertEqual(unchanged_head, self.git("rev-parse", "HEAD~1"))
        self.assertTrue(
            all(source["drift_status"] == "drifted" for source in drifted["sources"])
        )
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_default_manifest_declares_only_optional_unpinned_corpora(self) -> None:
        sources = corpus_audit.load_manifest(
            PROJECT_ROOT / corpus_audit.DEFAULT_MANIFEST
        )

        self.assertEqual(
            {source.environment for source in sources},
            {
                "ADBLOCK_AST_ADGUARD_FILTERS_ROOT",
                "ADBLOCK_AST_UASSETS_ROOT",
                "ADBLOCK_AST_EASYLIST_ROOT",
                "ADBLOCK_AST_BRAVE_LISTS_ROOT",
            },
        )
        self.assertTrue(all(source.pin is None for source in sources))
        tool_text = (TOOLS_DIRECTORY / "corpus_audit.py").read_text(encoding="utf-8")
        self.assertNotIn("CachedRepos", tool_text)


if __name__ == "__main__":
    unittest.main()
