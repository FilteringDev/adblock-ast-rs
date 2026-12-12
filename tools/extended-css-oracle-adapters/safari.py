#!/usr/bin/env python3
"""Pinned SafariConverterLib parse/native-versus-advanced adapter."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


EXPECTED_COMMIT = "44a3ba4a78f8fa6876e307b8aef3e2ae481f71b8"
EXPECTED_SWIFT = "6.4.3"
WORKER = Path(__file__).with_name("safari_extended_worker.swift")


def head(root: Path) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("Safari root HEAD is unavailable")
    return completed.stdout.strip()


root_value = os.environ.get("ADBLOCK_AST_EXTCSS_SAFARI_ROOT")
if not root_value:
    raise SystemExit("ADBLOCK_AST_EXTCSS_SAFARI_ROOT is required")
root = Path(root_value).resolve()
if head(root) != EXPECTED_COMMIT:
    raise SystemExit("Safari root does not match its exact pin")
swift = shutil.which("swift")
if not swift:
    raise SystemExit("Swift runtime is unavailable")
version = subprocess.run(
    [swift, "--version"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    check=False,
)
if version.returncode != 0 or re.search(
    rf"Swift version {re.escape(EXPECTED_SWIFT)}\b",
    version.stdout,
) is None:
    raise SystemExit("Swift runtime version does not match its pin")
subprocess.run(
    [
        swift,
        "build",
        "--package-path",
        str(root),
        "-c",
        "release",
        "--target",
        "ContentBlockerConverter",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
    check=True,
)
products = subprocess.run(
    [
        swift,
        "build",
        "--package-path",
        str(root),
        "-c",
        "release",
        "--show-bin-path",
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    check=True,
).stdout.strip()
binary = Path(products) / "adblock-ast-safari-extended-css-oracle"
subprocess.run(
    [
        swift + "c",
        "-I",
        str(products),
        str(WORKER),
        str(Path(products) / "ContentBlockerConverter.o"),
        str(Path(products) / "Punycode.o"),
        str(Path(products) / "PublicSuffixList.o"),
        "-o",
        str(binary),
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
    check=True,
)
completed = subprocess.run(
    [str(binary)],
    input=sys.stdin.buffer.read(),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
if completed.returncode != 0:
    raise SystemExit("Safari extended-CSS worker failed")
sys.stdout.buffer.write(completed.stdout)
