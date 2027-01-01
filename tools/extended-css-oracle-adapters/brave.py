#!/usr/bin/env python3
"""Build once and observe Brave's typed cosmetic parser in an isolated temp crate."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib


BRAVE_CORE_COMMIT = "ee3f4559181dc725b552a1b95bb40cbac80e1eb7"
ADBLOCK_RUST_COMMIT = "c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9"
EXPECTED_CORE_MANIFEST_BLOB = "57518d2391cb6b3876e72d879ec879fc4cb476d4"
EXPECTED_UPSTREAM_MANIFEST_BLOB = (
    "b0d271407c3006bdca5b91053e19cccfef903c58"
)
EXPECTED_COSMETIC_BLOB = "f865acc76c5a9596ce1fcac032f678b86b21ef4e"
EXPECTED_ADBLOCK_VERSION = "0.14.0"
EXPECTED_RUST = "1.100.1"
VENDORED_ADBLOCK_PATH = (
    Path("third_party")
    / "rust"
    / "chromium_crates_io"
    / "vendor"
    / "adblock-v0_14"
)


def command_result(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def require_checkout(environment: str, commit: str) -> Path:
    root_value = os.environ.get(environment)
    if not root_value:
        raise SystemExit(f"{environment} is required")
    root = Path(root_value).resolve()
    git = shutil.which("git")
    if git is None:
        raise SystemExit("Brave extended-CSS adapter requires Git")
    head = command_result([git, "-C", str(root), "rev-parse", "HEAD"])
    if head.returncode != 0 or head.stdout.strip() != commit:
        raise SystemExit(f"{environment} does not match its exact pin")
    status = command_result(
        [
            git,
            "-C",
            str(root),
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ]
    )
    if status.returncode != 0 or status.stdout.strip():
        raise SystemExit(f"{environment} is not clean")
    return root


def manifest_version(path: Path) -> str:
    try:
        with path.open("rb") as manifest:
            version = tomllib.load(manifest)["package"]["version"]
    except (KeyError, OSError, TypeError, tomllib.TOMLDecodeError) as error:
        raise SystemExit("Brave adblock manifest is unavailable") from error
    if not isinstance(version, str):
        raise SystemExit("Brave adblock manifest version is invalid")
    return version


def verify_blob(root: Path, path: Path, expected: str) -> None:
    git = shutil.which("git")
    assert git is not None
    blob = command_result(
        [git, "-C", str(root), "rev-parse", f"HEAD:{path.as_posix()}"]
    )
    if blob.returncode != 0 or blob.stdout.strip() != expected:
        raise SystemExit("Brave consumer and engine cosmetic blobs do not match")


brave_core = require_checkout(
    "ADBLOCK_AST_EXTCSS_BRAVE_CORE_ROOT", BRAVE_CORE_COMMIT
)
root = require_checkout("ADBLOCK_AST_EXTCSS_BRAVE_ROOT", ADBLOCK_RUST_COMMIT)
vendored = brave_core / VENDORED_ADBLOCK_PATH
if (
    manifest_version(vendored / "Cargo.toml") != EXPECTED_ADBLOCK_VERSION
    or manifest_version(root / "Cargo.toml") != EXPECTED_ADBLOCK_VERSION
):
    raise SystemExit("Brave consumer and adblock-rust versions do not match")
verify_blob(
    brave_core,
    VENDORED_ADBLOCK_PATH / "Cargo.toml",
    EXPECTED_CORE_MANIFEST_BLOB,
)
verify_blob(root, Path("Cargo.toml"), EXPECTED_UPSTREAM_MANIFEST_BLOB)
verify_blob(
    brave_core,
    VENDORED_ADBLOCK_PATH / "src/filters/cosmetic.rs",
    EXPECTED_COSMETIC_BLOB,
)
verify_blob(root, Path("src/filters/cosmetic.rs"), EXPECTED_COSMETIC_BLOB)
rustc = shutil.which("rustc")
if rustc is None:
    raise SystemExit("Brave adapter requires rustc")
version = command_result([rustc, f"+{EXPECTED_RUST}", "--version"])
if (
    version.returncode != 0
    or re.search(rf"\b{re.escape(EXPECTED_RUST)}\b", version.stdout) is None
):
    raise SystemExit("Rust runtime version does not match its pin")

worker = Path(__file__).with_name("brave_worker.rs")
requests = sys.stdin.buffer.read()
temporary_parent = Path(os.environ.get("RUNNER_TEMP", "/tmp"))

with tempfile.TemporaryDirectory(
    prefix="adblock-ast-brave-oracle-",
    dir=temporary_parent,
) as temporary:
    crate = Path(temporary)
    (crate / "src").mkdir()
    (crate / "Cargo.toml").write_text(
        "\n".join(
            [
                "[package]",
                'name = "adblock-ast-brave-oracle"',
                'version = "0.0.0"',
                'edition = "2024"',
                "",
                "[dependencies]",
                (
                    'adblock = { path = '
                    + json.dumps(str(root))
                    + ', features = ["css-validation"] }'
                ),
                'serde_json = "1"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    shutil.copyfile(worker, crate / "src" / "main.rs")
    completed = subprocess.run(
        [
            "cargo",
            f"+{EXPECTED_RUST}",
            "build",
            "--quiet",
            "--manifest-path",
            str(crate / "Cargo.toml"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=False,
        check=False,
    )
    if completed.returncode != 0:
        raise SystemExit("Brave oracle helper build failed")
    binary = crate / "target" / "debug" / "adblock-ast-brave-oracle"
    completed = subprocess.run(
        [str(binary)],
        input=requests,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise SystemExit("Brave oracle helper failed")
    sys.stdout.buffer.write(completed.stdout)
