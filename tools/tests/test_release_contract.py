import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

MODULE_PATH = Path(__file__).parents[2] / "tools" / "release_contract.py"
SPEC = importlib.util.spec_from_file_location("release_contract", MODULE_PATH)
release_contract = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release_contract)
REGISTRY_SPEC = importlib.util.spec_from_file_location(
    "release_registry", MODULE_PATH.with_name("release_registry.py")
)
release_registry = importlib.util.module_from_spec(REGISTRY_SPEC)
REGISTRY_SPEC.loader.exec_module(release_registry)


class ReleaseSectionTests(unittest.TestCase):
    def test_stable_section_and_crlf_normalization(self):
        body, prerelease = release_contract.release_section(
            "1.2.3",
            "## Unreleased\r\n\r\n## 1.2.3\r\n\r\n- Stable\r\n",
        )
        self.assertEqual(body, "- Stable\n")
        self.assertFalse(prerelease)

    def test_beta_section(self):
        body, prerelease = release_contract.release_section(
            "1.2.3-beta.1", "## 1.2.3-beta.1\n\n- Beta\n"
        )
        self.assertEqual(body, "- Beta\n")
        self.assertTrue(prerelease)

    def test_rejects_unsupported_ambiguous_or_empty_sections(self):
        cases = (
            ("01.2.3", "## 01.2.3\n- invalid\n"),
            ("1.2.3-rc.1", "## 1.2.3-rc.1\n- invalid\n"),
            ("1.2.3-beta.0", "## 1.2.3-beta.0\n- invalid\n"),
            ("1.2.3", "## 1.2.3\n- one\n## 1.2.3\n- two\n"),
            ("1.2.3", "## 1.2.3\n\n## Unreleased\n"),
        )
        for version, changelog in cases:
            with self.subTest(version=version), self.assertRaises(ValueError):
                release_contract.release_section(version, changelog)

    def test_rejects_oversized_section(self):
        notes = "x" * release_contract.MAX_RELEASE_NOTES_BYTES
        with self.assertRaisesRegex(ValueError, "32 KiB"):
            release_contract.release_section(
                "1.2.3", f"## 1.2.3\n\n{notes}\n"
            )

    def test_rejects_unexpected_event_ref(self):
        with patch.dict(
            os.environ,
            {
                "GITHUB_REPOSITORY": "FilteringDev/adblock-ast-rs",
                "GITHUB_REF": "refs/heads/main",
            },
        ):
            with self.assertRaisesRegex(ValueError, "exact tag ref"):
                release_contract.validate("1.2.3", "a" * 40)

    def test_accepts_sha256_revision_syntax(self):
        with (
            patch.object(
                release_contract, "git", return_value="a" * 64
            ),
            patch.object(release_contract, "check_metadata") as check_metadata,
        ):
            release_contract.check_dev("a" * 64)
            check_metadata.assert_called_once()

    def test_rejects_wrong_event_commit(self):
        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "FilteringDev/adblock-ast-rs",
                    "GITHUB_REF": "refs/tags/1.2.3",
                },
            ),
            patch.object(
                release_contract,
                "git",
                side_effect=["b" * 40, "b" * 40, "a" * 40],
            ),
        ):
            with self.assertRaisesRegex(ValueError, "event revision differ"):
                release_contract.validate("1.2.3", "a" * 40)

    def test_local_staging_requires_canonical_origin(self):
        with patch.object(
            release_contract, "git", return_value="https://example.invalid/project"
        ):
            with self.assertRaisesRegex(ValueError, "canonical origin"):
                release_contract.validate("1.2.3", "a" * 40, local=True)


class DevelopmentVersionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(release_contract, "ROOT", self.root))
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.manifest = (
            '[package]\n'
            'name = "adblock-ast"\n'
            'version = "0.0.0-dev"\n'
            "publish = false\n"
        )
        self.lock = (
            'version = 4\n\n'
            '[[package]]\n'
            'name = "adblock-ast"\n'
            'version = "0.0.0-dev"\n'
        )
        (self.root / "Cargo.toml").write_text(self.manifest)
        (self.root / "Cargo.lock").write_text(self.lock)
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.root, text=True
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_bump_and_revert_is_rejected_in_incoming_history(self):
        manifest = self.root / "Cargo.toml"
        manifest.write_text(self.manifest.replace("0.0.0-dev", "0.1.0"))
        bumped = self.commit()
        manifest.write_text(self.manifest)
        restored = self.commit()
        release_contract.check_dev(restored)
        with self.assertRaisesRegex(ValueError, f"{bumped}: Cargo.toml"):
            release_contract.check_dev(restored, self.base)

    def test_rejects_stale_lock_and_publishable_manifest(self):
        lock = self.root / "Cargo.lock"
        lock.write_text(self.lock.replace("0.0.0-dev", "0.1.0"))
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            release_contract.check_dev(self.commit())
        lock.write_text(self.lock)

        manifest = self.root / "Cargo.toml"
        manifest.write_text(self.manifest.replace("false", '["crates-io"]'))
        with self.assertRaisesRegex(ValueError, "Cargo.toml.*publish"):
            release_contract.check_dev(self.commit())

    def test_stage_changes_only_the_local_package_version(self):
        registry = (
            '\n[[package]]\n'
            'name = "adblock-ast"\n'
            'version = "0.0.0-dev"\n'
            'source = "registry+fixture"\n'
        )
        (self.root / "Cargo.lock").write_text(self.lock + registry)
        release_contract.patch_metadata(
            self.root, "0.1.0-beta.1"
        )
        self.assertEqual(
            (self.root / "Cargo.toml").read_text(),
            self.manifest.replace("0.0.0-dev", "0.1.0-beta.1").replace(
                "publish = false", 'publish = ["crates-io"]'
            ),
        )
        self.assertEqual(
            (self.root / "Cargo.lock").read_text(),
            self.lock.replace("0.0.0-dev", "0.1.0-beta.1") + registry,
        )

    def test_stage_rejects_an_extra_or_untracked_file(self):
        release_contract.patch_metadata(self.root, "0.1.0")
        release_contract.check_stage(self.root)
        (self.root / "README.md").write_text("changed")
        with self.assertRaisesRegex(ValueError, "unexpected changes"):
            release_contract.check_stage(self.root)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temporary)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.manifest = (
            '[package]\n'
            'name = "adblock-ast"\n'
            'version = "0.1.0"\n'
            'publish = ["crates-io"]\n'
        )
        self.lock = (
            'version = 4\n\n'
            '[[package]]\n'
            'name = "adblock-ast"\n'
            'version = "0.1.0"\n'
        )
        (self.stage / "Cargo.toml").write_text(self.manifest)
        (self.stage / "Cargo.lock").write_text(self.lock)
        (self.stage / "README.md").write_text("release\n")
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD")
        self.archive = self.root / "adblock-ast-0.1.0.crate"

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.stage, text=True
        ).strip()

    def write_archive(
        self, *, original_manifest=None, unsafe_member=False, include_vcs=True
    ):
        files = {
            "Cargo.toml": self.manifest.encode(),
            "Cargo.lock": self.lock.encode(),
            "Cargo.toml.orig": (original_manifest or self.manifest).encode(),
            "README.md": b"release\n",
        }
        if include_vcs:
            files[".cargo_vcs_info.json"] = json.dumps(
                {
                    "git": {"sha1": self.commit, "dirty": True},
                    "path_in_vcs": "",
                }
            ).encode()
        with tarfile.open(self.archive, "w:gz") as package:
            for name, content in files.items():
                archive_name = f"adblock-ast-0.1.0/{name}"
                if unsafe_member and name == "README.md":
                    archive_name = "../README.md"
                info = tarfile.TarInfo(archive_name)
                info.size = len(content)
                package.addfile(info, io.BytesIO(content))

    def test_verifies_archive_and_digest(self):
        self.write_archive()
        expected = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.assertEqual(
            release_contract.verify_archive(
                self.archive, self.stage, "0.1.0"
            ),
            expected,
        )

        self.write_archive(include_vcs=False)
        self.assertEqual(
            release_contract.verify_archive(
                self.archive, self.stage, "0.1.0"
            ),
            hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        )

    def test_rejects_manifest_content_or_unsafe_member(self):
        self.write_archive(original_manifest=self.manifest + "\nchanged\n")
        with self.assertRaisesRegex(ValueError, "original manifest"):
            release_contract.verify_archive(
                self.archive, self.stage, "0.1.0"
            )

        self.write_archive(unsafe_member=True)
        with self.assertRaisesRegex(ValueError, "outside"):
            release_contract.verify_archive(
                self.archive, self.stage, "0.1.0"
            )


class RegistryTests(unittest.TestCase):
    def response(self, data, *, url=None, status=200):
        response = Mock()
        response.status = status
        response.geturl.return_value = url or release_registry.INDEX_URL
        response.read.return_value = data
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        return response

    def test_only_official_404_means_absent_crate(self):
        cases = (
            (release_registry.INDEX_URL, 404, False),
            (release_registry.INDEX_URL, 503, True),
            ("https://example.org/index", 404, True),
        )
        for url, status, fails in cases:
            error = urllib.error.HTTPError(url, status, "index error", {}, None)
            try:
                with (
                    self.subTest(url=url, status=status),
                    patch.object(
                        release_registry.urllib.request,
                        "urlopen",
                        side_effect=error,
                    ),
                ):
                    if fails:
                        with self.assertRaises(urllib.error.HTTPError):
                            release_registry.entries()
                    else:
                        self.assertEqual(release_registry.entries(), [])
            finally:
                error.close()

    def test_rejects_redirect_invalid_record_and_duplicate_version(self):
        record = {
            "name": "adblock-ast",
            "vers": "1.2.3",
            "yanked": False,
            "cksum": "a" * 64,
        }
        with patch.object(
            release_registry.urllib.request,
            "urlopen",
            return_value=self.response(
                (json.dumps(record) + "\n").encode(),
                url="https://example.org/index",
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "unexpected response"):
                release_registry.entries()

        invalid = record | {"yanked": 0}
        with patch.object(
            release_registry.urllib.request,
            "urlopen",
            return_value=self.response(
                (json.dumps(invalid) + "\n").encode()
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid entries"):
                release_registry.entries()

        with patch.object(
            release_registry,
            "entries",
            return_value=[record, record],
        ):
            with self.assertRaisesRegex(RuntimeError, "multiple entries"):
                release_registry.find("1.2.3")

    def test_main_checks_existing_checksum_and_polling(self):
        existing = {
            "name": "adblock-ast",
            "vers": "1.2.3",
            "yanked": False,
            "cksum": "a" * 64,
        }
        argv = ["release_registry.py", "check", "1.2.3", "a" * 64]
        with (
            patch("sys.argv", argv),
            patch.object(release_registry, "find", return_value=existing),
            patch("builtins.print") as output,
        ):
            self.assertEqual(release_registry.main(), 0)
            output.assert_called_once_with("publish=false")

        argv[1] = "verify"
        with (
            patch("sys.argv", argv),
            patch.object(
                release_registry, "find", side_effect=[None, existing]
            ),
            patch.object(release_registry.time, "sleep") as sleep,
        ):
            self.assertEqual(release_registry.main(), 0)
            sleep.assert_called_once_with(1)

    def test_main_rejects_yanked_or_conflicting_existing_version(self):
        digest = "a" * 64
        argv = ["release_registry.py", "check", "1.2.3", digest]
        for item in (
            {
                "name": "adblock-ast",
                "vers": "1.2.3",
                "yanked": True,
                "cksum": digest,
            },
            {
                "name": "adblock-ast",
                "vers": "1.2.3",
                "yanked": False,
                "cksum": "b" * 64,
            },
        ):
            with (
                self.subTest(item=item),
                patch("sys.argv", argv),
                patch.object(release_registry, "find", return_value=item),
                patch("sys.stderr", new_callable=io.StringIO),
            ):
                self.assertEqual(release_registry.main(), 1)


if __name__ == "__main__":
    unittest.main()
