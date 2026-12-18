#!/usr/bin/env python3
"""Pinned Firefox in-tree ETP engine oracle adapter."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from python_protocol import (
    AdapterUnavailableError,
    require_head,
    require_root,
    run_adapter,
)


EXPECTED_COMMIT = "bf2ea7000c1c2e28e75b0c9935a78f24705d3150"
EXPECTED_RUST = "1.95.0"
EXPECTED_UPSTREAM_REVISION = "b8013ec56e5b29d79c6afaf92c181b11055e5fa8"
WORKER = Path(__file__).with_name("firefox_worker.rs")
LOCK = Path(__file__).parents[1] / "oracle-locks" / "firefox.Cargo.lock"


def run_checked(
    command: list[str],
    *,
    input_value: str | None = None,
    text: bool = False,
) -> subprocess.CompletedProcess[Any]:
    result = subprocess.run(
        command,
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
        raise AdapterUnavailableError(f"Firefox child command failed{suffix}")
    return result


def verify_provenance(root: Path) -> Path:
    engine = root / "toolkit" / "components" / "content-classifier" / "etp_engine"
    required = [
        engine / "Cargo.toml",
        engine / "moz.yaml",
        engine / "README.md",
        engine / "src" / "regex_manager.rs",
        engine / "src" / "filters" / "network.rs",
    ]
    if any(not path.is_file() for path in required):
        raise AdapterUnavailableError("Firefox ETP engine is unavailable")
    provenance = (engine / "README.md").read_text(encoding="utf-8")
    moz_yaml = (engine / "moz.yaml").read_text(encoding="utf-8")
    if (
        EXPECTED_UPSTREAM_REVISION not in provenance
        or "revision: v0.12.1" not in moz_yaml
        or "brave/adblock-rust" not in provenance
    ):
        raise AdapterUnavailableError("Firefox ETP provenance is invalid")
    return engine


def build_worker(engine: Path, temporary: Path) -> Path:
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
    (temporary / "Cargo.lock").write_bytes(LOCK.read_bytes())
    (temporary / "Cargo.toml").write_text(
        "\n".join(
            [
                "[package]",
                'name = "adblock-ast-firefox-oracle"',
                'version = "0.0.0"',
                'edition = "2021"',
                "",
                "[dependencies]",
                (
                    f"etp_engine = {{ path = {json.dumps(str(engine))}, "
                    'default-features = false, features = '
                    '["full-regex-handling", "single-thread", "debug-info"] }'
                ),
                'serde_json = "=1.0.145"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    manifest = temporary / "Cargo.toml"
    run_checked(
        [
            cargo,
            f"+{EXPECTED_RUST}",
            "build",
            "--locked",
            "--manifest-path",
            str(manifest),
        ]
    )
    binary = temporary / "target" / "debug" / "adblock-ast-firefox-oracle"
    if not binary.is_file():
        raise AdapterUnavailableError("Firefox oracle worker is unavailable")
    return binary


def main() -> int:
    root = require_root("ADBLOCK_AST_FIREFOX_ROOT")
    require_head(root, EXPECTED_COMMIT)
    engine = verify_provenance(root)
    with tempfile.TemporaryDirectory(prefix="adblock-ast-firefox-oracle-") as value:
        binary = build_worker(engine, Path(value))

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
                    "Firefox oracle worker returned invalid JSON"
                ) from error
            if not isinstance(observation, dict):
                raise AdapterUnavailableError(
                    "Firefox oracle worker returned invalid JSON"
                )
            return observation

        run_adapter("firefox", observe)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdapterUnavailableError as error:
        print(f"firefox adapter unavailable: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError):
        print("firefox adapter unavailable: child command failed", file=sys.stderr)
        raise SystemExit(1) from None
