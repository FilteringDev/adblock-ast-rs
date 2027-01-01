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


BRAVE_CORE_COMMIT = "ee3f4559181dc725b552a1b95bb40cbac80e1eb7"
ADBLOCK_RUST_COMMIT = "c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9"
ADBLOCK_RESOURCES_COMMIT = "f86113be156df2728634820d8b53fbda6d7da84f"
EXPECTED_RUST = "1.100.1"
EXPECTED_NODE = "v26.14.0"
EXPECTED_ADBLOCK_VERSION = "0.14.0"
EXPECTED_CORE_MANIFEST_BLOB = "57518d2391cb6b3876e72d879ec879fc4cb476d4"
EXPECTED_UPSTREAM_MANIFEST_BLOB = (
    "b0d271407c3006bdca5b91053e19cccfef903c58"
)
CONTENT_BLOCKING_BLOB = "ac593b1d47cb1c75b6b2d78aa236dc88388d1128"
ENGINE_BLOB = "af1326dd45f40907f91e1b15ed6e513fd60a52a0"
ABSTRACT_NETWORK_BLOB = "c3fe5aee506583f3b4316b30071430bafd6993d8"
NETWORK_BLOB = "598d70e35b99be27431b242c417bf7f489fafe5b"
LISTS_BLOB = "e9ec880adaea6b69450efa9e6e2881aa31999d21"
REGEX_MANAGER_BLOB = "40ba9492640295ade31703e2135ba8ccec8cfebe"
REQUEST_BLOB = "383b045ff6ffe94347aba44c694fca2c8d2cba2e"
PAIRED_SOURCE_BLOBS = {
    "src/content_blocking.rs": CONTENT_BLOCKING_BLOB,
    "src/engine.rs": ENGINE_BLOB,
    "src/filters/abstract_network.rs": ABSTRACT_NETWORK_BLOB,
    "src/filters/network.rs": NETWORK_BLOB,
    "src/lists.rs": LISTS_BLOB,
    "src/regex_manager.rs": REGEX_MANAGER_BLOB,
    "src/request.rs": REQUEST_BLOB,
}
VENDORED_ADBLOCK_PATH = (
    Path("third_party")
    / "rust"
    / "chromium_crates_io"
    / "vendor"
    / "adblock-v0_14"
)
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


def require_clean_checkout(root: Path, commit: str) -> None:
    require_head(root, commit)
    status = run_checked(
        [
            "git",
            "-C",
            str(root),
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ],
        text=True,
    )
    if status.stdout.strip():
        raise AdapterUnavailableError("Brave oracle checkout is not clean")


def require_roots() -> tuple[Path, Path, Path]:
    brave_core = require_root("ADBLOCK_AST_BRAVE_CORE_ROOT").resolve()
    adblock_rust = require_root("ADBLOCK_AST_ADBLOCK_RUST_ROOT").resolve()
    resources = require_root("ADBLOCK_AST_ADBLOCK_RESOURCES_ROOT").resolve()
    require_clean_checkout(brave_core, BRAVE_CORE_COMMIT)
    require_clean_checkout(adblock_rust, ADBLOCK_RUST_COMMIT)
    require_clean_checkout(resources, ADBLOCK_RESOURCES_COMMIT)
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
    vendored = brave_core / VENDORED_ADBLOCK_PATH
    upstream = adblock_rust
    if (
        manifest_version(vendored / "Cargo.toml") != EXPECTED_ADBLOCK_VERSION
        or manifest_version(upstream / "Cargo.toml") != EXPECTED_ADBLOCK_VERSION
    ):
        raise AdapterUnavailableError(
            "Brave Core and adblock-rust versions do not match the pinned pair"
        )
    verify_blob(
        brave_core,
        VENDORED_ADBLOCK_PATH / "Cargo.toml",
        EXPECTED_CORE_MANIFEST_BLOB,
    )
    verify_blob(
        adblock_rust,
        Path("Cargo.toml"),
        EXPECTED_UPSTREAM_MANIFEST_BLOB,
    )
    for path, expected in PAIRED_SOURCE_BLOBS.items():
        verify_blob(brave_core, VENDORED_ADBLOCK_PATH / path, expected)
        verify_blob(adblock_rust, Path(path), expected)


def verify_blob(root: Path, path: Path, expected: str) -> None:
    result = run_checked(
        ["git", "-C", str(root), "rev-parse", f"HEAD:{path.as_posix()}"],
        text=True,
    )
    if result.stdout.strip() != expected:
        raise AdapterUnavailableError(
            "Brave Core and adblock-rust selected blobs do not match"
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
