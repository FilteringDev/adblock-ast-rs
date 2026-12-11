#!/usr/bin/env python3
"""Pinned Brave Core, adblock-rust, and adblock-resources oracle adapter."""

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
from typing import Any

from python_protocol import (
    AdapterUnavailableError,
    require_head,
    require_root,
    run_adapter,
)


BRAVE_CORE_COMMIT = "205f36d6a4f3a7894682e7b5c4a0df6dcdd3c064"
ADBLOCK_RUST_COMMIT = "1108c61472dd5a29ae56388ee936048c4fe5a69f"
ADBLOCK_RESOURCES_COMMIT = "3e3920c2d40f391f761efff27e72055cbef2fe26"
EXPECTED_RUST = "1.100.1"
EXPECTED_NODE = "v26.14.0"
EXPECTED_ADBLOCK_VERSION = "0.13.6"
WORKER = Path(__file__).with_name("brave_worker.rs")


def run_checked(
    command: list[str],
    *,
    cwd: Path | None = None,
    text: bool = False,
    input_value: str | None = None,
) -> subprocess.CompletedProcess[Any]:
    result = subprocess.run(
        command,
        cwd=cwd,
        input=input_value,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
    )
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace") if isinstance(
            result.stderr, bytes
        ) else result.stderr
        detail = str(stderr).strip().splitlines()[-8:]
        suffix = f":\n{' '.join(detail)}" if detail else ""
        raise AdapterUnavailableError(f"Brave child command failed{suffix}")
    return result


def require_roots() -> tuple[Path, Path, Path]:
    brave_core = require_root("ADBLOCK_AST_BRAVE_CORE_ROOT")
    adblock_rust = require_root("ADBLOCK_AST_ADBLOCK_RUST_ROOT")
    resources = require_root("ADBLOCK_AST_ADBLOCK_RESOURCES_ROOT")
    require_head(brave_core, BRAVE_CORE_COMMIT)
    require_head(adblock_rust, ADBLOCK_RUST_COMMIT)
    require_head(resources, ADBLOCK_RESOURCES_COMMIT)
    return brave_core, adblock_rust, resources


def manifest_version(path: Path) -> str:
    try:
        with path.open("rb") as manifest:
            package = tomllib.load(manifest)["package"]
    except (KeyError, OSError, TypeError, tomllib.TOMLDecodeError) as error:
        raise AdapterUnavailableError("Brave manifest is unavailable") from error
    version = package.get("version")
    if not isinstance(version, str):
        raise AdapterUnavailableError("Brave manifest version is invalid")
    return version


def verify_pair(brave_core: Path, adblock_rust: Path) -> None:
    vendored = (
        brave_core
        / "third_party"
        / "rust"
        / "chromium_crates_io"
        / "vendor"
        / "adblock-v0_13"
        / "Cargo.toml"
    )
    upstream = adblock_rust / "Cargo.toml"
    if (
        manifest_version(vendored) != EXPECTED_ADBLOCK_VERSION
        or manifest_version(upstream) != EXPECTED_ADBLOCK_VERSION
    ):
        raise AdapterUnavailableError(
            "Brave Core and adblock-rust versions do not match the pinned pair"
        )


def materialize_resources(root: Path) -> bytes:
    node = shutil.which("node")
    if node is None:
        raise AdapterUnavailableError("Node.js runtime is unavailable")
    version = run_checked([node, "--version"], text=True)
    if version.stdout.strip() != EXPECTED_NODE:
        raise AdapterUnavailableError("Node.js runtime version does not match its pin")
    generated = run_checked(
        [
            node,
            "--input-type=module",
            "--eval",
            "import { readResources } from './index.js'; "
            "process.stdout.write(JSON.stringify(readResources()))",
        ],
        cwd=root,
    )
    try:
        generated_value = json.loads(generated.stdout)
        committed_value = json.loads((root / "dist" / "resources.json").read_bytes())
    except (OSError, TypeError, ValueError) as error:
        raise AdapterUnavailableError("Brave resources returned invalid JSON") from error
    if generated_value != committed_value:
        raise AdapterUnavailableError(
            "Brave generated resources do not match dist/resources.json"
        )
    return generated.stdout


def build_worker(adblock_rust: Path, temporary: Path) -> Path:
    cargo = shutil.which("cargo")
    rustc = shutil.which("rustc")
    if cargo is None or rustc is None:
        raise AdapterUnavailableError("Rust runtime is unavailable")
    version = run_checked(
        [rustc, f"+{EXPECTED_RUST}", "--version"],
        text=True,
    )
    if re.search(rf"\b{re.escape(EXPECTED_RUST)}\b", version.stdout) is None:
        raise AdapterUnavailableError("Rust runtime version does not match its pin")
    source = temporary / "src"
    source.mkdir()
    (source / "main.rs").write_bytes(WORKER.read_bytes())
    manifest = temporary / "Cargo.toml"
    manifest.write_text(
        "\n".join(
            [
                "[package]",
                'name = "adblock-ast-brave-oracle"',
                'version = "0.0.0"',
                'edition = "2024"',
                "",
                "[dependencies]",
                (
                    f"adblock = {{ path = {json.dumps(os.fspath(adblock_rust))}, "
                    'default-features = false, features = ["full-regex-handling", '
                    '"content-blocking"] }'
                ),
                'serde_json = "=1.0.154"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    run_checked(
        [
            cargo,
            f"+{EXPECTED_RUST}",
            "build",
            "--manifest-path",
            str(manifest),
        ]
    )
    binary = temporary / "target" / "debug" / "adblock-ast-brave-oracle"
    if not binary.is_file():
        raise AdapterUnavailableError("Brave oracle worker is unavailable")
    return binary


def main() -> int:
    brave_core, adblock_rust, resources = require_roots()
    verify_pair(brave_core, adblock_rust)
    resource_json = materialize_resources(resources)
    with tempfile.TemporaryDirectory(prefix="adblock-ast-brave-oracle-") as value:
        binary = build_worker(adblock_rust, Path(value))

        def observe(request: dict[str, Any]) -> dict[str, Any]:
            result = run_checked(
                [str(binary)],
                input_value=json.dumps(request, ensure_ascii=False),
                text=True,
            )
            try:
                observation = json.loads(result.stdout)
            except (TypeError, ValueError) as error:
                raise AdapterUnavailableError(
                    "Brave oracle worker returned invalid JSON"
                ) from error
            if not isinstance(observation, dict):
                raise AdapterUnavailableError(
                    "Brave oracle worker returned invalid JSON"
                )
            return observation

        with tempfile.TemporaryDirectory(
            prefix="adblock-ast-brave-resources-"
        ) as resource_directory:
            resource_path = Path(resource_directory) / "resources.json"
            resource_path.write_bytes(resource_json)
            os.environ["ADBLOCK_AST_BRAVE_RESOURCES_JSON"] = str(resource_path)
            run_adapter("brave", observe)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdapterUnavailableError as error:
        print(f"brave adapter unavailable: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError):
        print("brave adapter unavailable: child command failed", file=sys.stderr)
        raise SystemExit(1) from None
