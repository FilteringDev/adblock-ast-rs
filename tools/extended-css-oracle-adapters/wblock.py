#!/usr/bin/env python3
"""Build once and observe wBlock's public parse/AST boundary."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


EXPECTED_COMMIT = "f00169f643a6b550c411697a0708e7f1cb0370b8"
EXPECTED_RUST = "1.100.1"

root_value = os.environ.get("ADBLOCK_AST_EXTCSS_WBLOCK_ROOT")
if not root_value:
    raise SystemExit("ADBLOCK_AST_EXTCSS_WBLOCK_ROOT is required")
root = Path(root_value).resolve()
git = shutil.which("git")
cargo = shutil.which("cargo")
rustc = shutil.which("rustc")
if git is None or cargo is None or rustc is None:
    raise SystemExit("wBlock adapter requires Git, Cargo, and rustc")
head = subprocess.run(
    [git, "-C", str(root), "rev-parse", "HEAD"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    check=False,
)
if head.returncode != 0 or head.stdout.strip() != EXPECTED_COMMIT:
    raise SystemExit("wBlock root does not match its exact pin")
status = subprocess.run(
    [
        git,
        "-C",
        str(root),
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=all",
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
if status.returncode != 0 or status.stdout.strip():
    raise SystemExit("wBlock root is not clean")
version = subprocess.run(
    [rustc, f"+{EXPECTED_RUST}", "--version"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    check=False,
)
if version.returncode != 0 or re.search(
    rf"\b{re.escape(EXPECTED_RUST)}\b",
    version.stdout,
) is None:
    raise SystemExit("Rust runtime version does not match its pin")
crate_path = root / "Packages" / "wblock-engine" / "crates" / "wbe"
worker = Path(__file__).with_name("wblock_worker.rs")
lock = (
    Path(__file__).parents[1] / "oracle-locks" / "wblock-extended-css.Cargo.lock"
)
requests = sys.stdin.buffer.read()
temporary_parent = Path(os.environ.get("RUNNER_TEMP", "/tmp"))

with tempfile.TemporaryDirectory(
    prefix="adblock-ast-wblock-oracle-",
    dir=temporary_parent,
) as temporary:
    crate = Path(temporary)
    (crate / "src").mkdir()
    (crate / "Cargo.toml").write_text(
        "\n".join(
            [
                "[package]",
                'name = "adblock-ast-wblock-oracle"',
                'version = "0.0.0"',
                'edition = "2024"',
                "",
                "[dependencies]",
                "wbe = { path = " + json.dumps(str(crate_path)) + " }",
                'serde_json = "1"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    shutil.copyfile(worker, crate / "src" / "main.rs")
    shutil.copyfile(lock, crate / "Cargo.lock")
    build = subprocess.run(
        [
            cargo,
            f"+{EXPECTED_RUST}",
            "build",
            "--locked",
            "--quiet",
            "--manifest-path",
            str(crate / "Cargo.toml"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=False,
    )
    if build.returncode != 0:
        raise SystemExit("wBlock oracle helper build failed")
    binary = crate / "target" / "debug" / "adblock-ast-wblock-oracle"
    completed = subprocess.run(
        [str(binary)],
        input=requests,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise SystemExit("wBlock oracle helper failed")
    sys.stdout.buffer.write(completed.stdout)
