#!/usr/bin/env python3
"""Pinned AdGuard SafariConverterLib adapter."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from python_protocol import (
    AdapterUnavailableError,
    require_head,
    require_root,
)


EXPECTED_COMMIT = "44a3ba4a78f8fa6876e307b8aef3e2ae481f71b8"
EXPECTED_SWIFT = "6.4.3"
WORKER = Path(__file__).with_name("safari_converter_worker.swift")


def build_converter(root: Path) -> Path:
    swift = shutil.which("swift")
    if swift is None:
        raise AdapterUnavailableError("Swift runtime is unavailable")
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
        raise AdapterUnavailableError("Swift runtime version does not match its pin")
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
    path = subprocess.run(
        [swift, "build", "--package-path", str(root), "-c", "release", "--show-bin-path"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    products = Path(path.stdout.strip())
    output = products / "adblock-ast-safari-oracle"
    subprocess.run(
        [
            swift + "c",
            "-I",
            str(products),
            str(WORKER),
            str(products / "ContentBlockerConverter.o"),
            str(products / "Punycode.o"),
            str(products / "PublicSuffixList.o"),
            "-o",
            str(output),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
    )
    converter = output
    if not converter.is_file():
        raise AdapterUnavailableError("Safari converter executable is unavailable")
    return converter


def main() -> int:
    root = require_root("ADBLOCK_AST_SAFARI_CONVERTER_ROOT")
    require_head(root, EXPECTED_COMMIT)
    converter = build_converter(root)
    process = subprocess.Popen(
        [str(converter)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={**os.environ},
    )
    assert process.stdin is not None
    assert process.stdout is not None
    try:
        for raw in sys.stdin.buffer:
            process.stdin.write(raw)
            process.stdin.flush()
            response = process.stdout.readline()
            if not response:
                raise AdapterUnavailableError(
                    "Safari converter worker closed its output"
                )
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
        process.stdin.close()
        return process.wait()
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdapterUnavailableError as error:
        print(f"safari-converter adapter unavailable: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError):
        print(
            "safari-converter adapter unavailable: Swift worker build failed",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
