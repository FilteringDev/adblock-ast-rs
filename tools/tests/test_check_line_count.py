"""Tests for the maintained-code line-count checker."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import check_line_count  # noqa: E402


class LineCountFixture(unittest.TestCase):
    """Create a minimal repository and line-count policy."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(
            prefix="line-count-test-", dir=Path(__file__).resolve().parent
        )
        self.root = Path(self.temporary_directory.name)
        for path in (".github", "src", "tests", "tools"):
            (self.root / path).mkdir()
        (self.root / "src/compatibility_tables").mkdir()
        (self.root / "src/compatibility_tables/generated.rs").write_text(
            "// generated\n", encoding="utf-8"
        )
        self.policy_path = self.root / ".github/line-count-policy.toml"
        self.write_policy()
        self.policy = check_line_count.load_policy(self.root)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def write_policy(self, *, max_lines: int = 1000) -> None:
        self.policy_path.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    f"max_lines = {max_lines}",
                    'roots = ["src", "tests", "tools"]',
                    'extensions = [".rs", ".py", ".mjs", ".sh", ".swift", ".go"]',
                    'exclude = ["src/compatibility_tables/generated.rs"]',
                    "",
                ]
            ),
            encoding="utf-8",
        )

    def write(self, relative: str, contents: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return path

    def git(self, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", os.fspath(self.root), *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=f"git {' '.join(arguments)} failed: {result.stderr}",
        )
        return result.stdout.strip()

    def initialize_git(self) -> None:
        self.git("init", "-q")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "user.name", "Line Count Tests")


class CountingTests(LineCountFixture):
    def test_counts_physical_lf_crlf_cr_and_unterminated_lines(self) -> None:
        cases = [
            (b"", 0),
            (b"one", 1),
            (b"one\n", 1),
            (b"one\ntwo", 2),
            (b"one\r\n", 1),
            (b"one\r\ntwo\r\n", 2),
            (b"one\rtwo", 2),
            (b"\n\n", 2),
        ]
        for contents, expected in cases:
            with self.subTest(contents=contents):
                self.assertEqual(
                    check_line_count.count_physical_lines(contents), expected
                )

    def test_exact_limit_passes_and_next_line_fails(self) -> None:
        self.write("src/limit.rs", b"x\n" * 1000)
        self.write("src/over.rs", b"x\n" * 1001)
        violations = check_line_count.check_paths(
            self.root,
            [PurePosixPath("src/limit.rs"), PurePosixPath("src/over.rs")],
            self.policy,
        )
        self.assertEqual(
            [(item.path.as_posix(), item.line_count) for item in violations],
            [("src/over.rs", 1001)],
        )

    def test_scope_filters_roots_extensions_and_exact_generated_path(self) -> None:
        candidates = [
            "src/lib.rs",
            "src/data.txt",
            "tools/worker.py",
            "tests/integration.mjs",
            "docs/guide.rs",
            "src/compatibility_tables/generated.rs",
            "src/compatibility_tables/generated_extra.rs",
        ]
        included = [
            path for path in candidates if self.policy.includes(PurePosixPath(path))
        ]
        self.assertEqual(
            included,
            [
                "src/lib.rs",
                "tools/worker.py",
                "tests/integration.mjs",
                "src/compatibility_tables/generated_extra.rs",
            ],
        )


class PolicyTests(LineCountFixture):
    def test_rejects_invalid_schema_and_unknown_fields(self) -> None:
        for replacement in (
            "schema_version = 2\n",
            "schema_version = 1\nunknown = true\n",
        ):
            with self.subTest(replacement=replacement):
                contents = self.policy_path.read_text(encoding="utf-8")
                updated = contents.replace("schema_version = 1\n", replacement)
                self.policy_path.write_text(updated, encoding="utf-8")
                with self.assertRaises(check_line_count.LineCountError):
                    check_line_count.load_policy(self.root)
                self.write_policy()

    def test_rejects_nonpositive_limit_and_non_normalized_paths(self) -> None:
        self.write_policy(max_lines=0)
        with self.assertRaisesRegex(check_line_count.LineCountError, "positive"):
            check_line_count.load_policy(self.root)

        self.write_policy()
        contents = self.policy_path.read_text(encoding="utf-8").replace(
            '["src", "tests", "tools"]', '["src", "../outside", "tools"]'
        )
        self.policy_path.write_text(contents, encoding="utf-8")
        with self.assertRaisesRegex(check_line_count.LineCountError, "normalized"):
            check_line_count.load_policy(self.root)

    def test_rejects_stale_exclusion_and_policy_outside_root(self) -> None:
        (self.root / "src/compatibility_tables/generated.rs").unlink()
        with self.assertRaisesRegex(check_line_count.LineCountError, "regular file"):
            check_line_count.load_policy(self.root)
        with self.assertRaisesRegex(check_line_count.LineCountError, "outside"):
            check_line_count.load_policy(
                self.root, Path("/definitely/not/in/the/repository")
            )


class DiscoveryTests(LineCountFixture):
    def test_discovers_only_tracked_in_scope_files_in_path_order(self) -> None:
        self.initialize_git()
        self.write("src/z.rs", b"z\n")
        self.write("tools/a.py", b"a\n")
        self.write("src/untracked.rs", b"untracked\n")
        self.write("docs/out_of_scope.rs", b"docs\n")
        self.git("add", "src/z.rs", "tools/a.py")
        self.assertEqual(
            [
                path.as_posix()
                for path in check_line_count.tracked_paths(self.root, self.policy)
            ],
            ["src/z.rs", "tools/a.py"],
        )

    def test_git_failure_is_reported_as_policy_error(self) -> None:
        failed = subprocess.CompletedProcess(
            ["git", "ls-files"], 128, stdout=b"", stderr=b"not a repository"
        )
        with (
            mock.patch.object(check_line_count.subprocess, "run", return_value=failed),
            self.assertRaisesRegex(check_line_count.LineCountError, "git ls-files"),
        ):
            check_line_count.tracked_paths(self.root, self.policy)

    def test_explicit_paths_are_deduplicated_and_filtered(self) -> None:
        self.write("src/one.rs", b"one\n")
        self.write("README.md", b"readme\n")
        paths = check_line_count.explicit_paths(
            self.root,
            self.policy,
            ["src/one.rs", "src/one.rs", "README.md"],
        )
        self.assertEqual([path.as_posix() for path in paths], ["src/one.rs"])

    def test_explicit_path_cannot_escape_repository(self) -> None:
        with self.assertRaisesRegex(check_line_count.LineCountError, "outside"):
            check_line_count.explicit_paths(
                self.root, self.policy, [os.fspath(self.root.parent / "outside.rs")]
            )

    def test_symlink_is_not_treated_as_readable_source(self) -> None:
        target = self.write("tools/target.py", b"target\n")
        link = self.root / "tools/link.py"
        link.symlink_to(target)
        with self.assertRaisesRegex(check_line_count.LineCountError, "regular file"):
            check_line_count.check_paths(
                self.root, [PurePosixPath("tools/link.py")], self.policy
            )


class CliTests(LineCountFixture):
    def run_main(self, *arguments: str) -> tuple[int, str, str]:
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = check_line_count.main(
                ["--root", os.fspath(self.root), *arguments]
            )
        return result, stdout.getvalue(), stderr.getvalue()

    def test_explicit_mode_reports_local_violation(self) -> None:
        self.write("src/over.rs", b"x\n" * 1001)
        status, stdout, stderr = self.run_main("--files", "src/over.rs")
        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertIn("src/over.rs has 1001 physical lines (maximum 1000)", stderr)

    def test_actions_mode_emits_annotation_at_first_disallowed_line(self) -> None:
        self.write("src/over.rs", b"x\n" * 1001)
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            status, _, stderr = self.run_main("--files", "src/over.rs")
        self.assertEqual(status, 1)
        self.assertIn("::error file=src/over.rs,line=1001,", stderr)
        self.assertIn("title=Code file exceeds line limit", stderr)

    def test_success_reports_number_of_checked_files(self) -> None:
        self.write("src/under.rs", b"x\n" * 1000)
        status, stdout, stderr = self.run_main("--files", "src/under.rs")
        self.assertEqual(status, 0)
        self.assertEqual(stderr, "")
        self.assertIn("checked 1 maintained code file(s)", stdout)

    def test_policy_failure_uses_distinct_exit_status(self) -> None:
        self.policy_path.write_text("schema_version = 2\n", encoding="utf-8")
        status, stdout, stderr = self.run_main("--files", "src/file.rs")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("line-count policy error:", stderr)


if __name__ == "__main__":
    unittest.main()
