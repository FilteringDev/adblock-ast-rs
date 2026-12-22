#!/usr/bin/env python3
"""Pinned wBlock WBE compiler, runtime, and WebKit-simulator adapter."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from python_protocol import (
    AdapterUnavailableError,
    accepted,
    rejected,
    require_head,
    require_root,
    run_adapter,
)


EXPECTED_COMMIT = "f00169f643a6b550c411697a0708e7f1cb0370b8"
EXPECTED_RUST = "1.100.1"
EXPECTED_NODE = "v24.24.0"
SIMULATOR = Path(__file__).with_name("wblock_simulator.mjs")


@dataclass(frozen=True)
class Compilation:
    stats: dict[str, Any]
    webkit: list[Any]
    runtime: tuple[str, ...]


def run_checked(
    command: list[str],
    *,
    text: bool = False,
) -> subprocess.CompletedProcess[Any]:
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
    )
    if result.returncode != 0:
        raise AdapterUnavailableError("wBlock child command failed")
    return result


def build_wbe(root: Path) -> Path:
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
    manifest = root / "Packages" / "wblock-engine" / "Cargo.toml"
    run_checked(
        [
            cargo,
            f"+{EXPECTED_RUST}",
            "build",
            "--locked",
            "--manifest-path",
            str(manifest),
            "-p",
            "wbe",
            "--bin",
            "wbe",
        ]
    )
    binary = root / "Packages" / "wblock-engine" / "target" / "debug" / "wbe"
    if not binary.is_file():
        raise AdapterUnavailableError("wBlock WBE executable is unavailable")
    return binary


def compile_rule(
    binary: Path,
    rule: str,
    trusted: bool = False,
) -> Compilation:
    with tempfile.TemporaryDirectory(
        prefix="adblock-ast-wblock-oracle-"
    ) as value:
        temporary = Path(value)
        source = temporary / "filter.txt"
        runtime = temporary / "runtime.txt"
        source.write_text(rule + "\n", encoding="utf-8")
        result = run_checked(
            [
                str(binary),
                "compile",
                "--safari",
                "18.0",
                "--runtime-out",
                str(runtime),
                *(["--trusted"] if trusted else []),
                str(source),
            ],
            text=True,
        )
        try:
            report = json.loads(result.stderr.splitlines()[-1])
            webkit = json.loads(result.stdout)
            runtime_lines = tuple(runtime.read_text(encoding="utf-8").splitlines())
        except (IndexError, OSError, TypeError, ValueError) as error:
            raise AdapterUnavailableError(
                "wBlock compiler returned invalid JSON"
            ) from error
        if not isinstance(webkit, list) or not isinstance(report.get("stats"), dict):
            raise AdapterUnavailableError("wBlock compiler returned invalid JSON")
        return Compilation(
            stats=report["stats"],
            webkit=webkit,
            runtime=runtime_lines,
        )


def dropped_reason(compilation: Compilation) -> str:
    dropped = compilation.stats.get("dropped")
    if not isinstance(dropped, dict) or not dropped:
        return "not-represented"
    return sorted(str(key) for key in dropped)[0]


def compile_observation(compilation: Compilation) -> dict[str, Any]:
    stats = compilation.stats
    if stats.get("rules") != 1:
        reason = dropped_reason(compilation)
        if reason == "invalid regular expression":
            reason = "syntax-error"
        return rejected(reason)
    dropped = stats.get("dropped")
    if isinstance(dropped, dict) and dropped:
        return rejected(dropped_reason(compilation))
    return accepted()


def simulate(
    webkit: list[Any],
    subjects: list[str],
    options: dict[str, Any],
    root: Path,
) -> dict[str, Any]:
    node = shutil.which("node")
    if node is None:
        raise AdapterUnavailableError("Node.js runtime is unavailable")
    version = run_checked([node, "--version"], text=True)
    if version.stdout.strip() != EXPECTED_NODE:
        raise AdapterUnavailableError("Node.js runtime version does not match its pin")
    requests = [
        {
            "url": (
                options.get("request_url", subject)
                if options.get("subject_role") == "top"
                else subject
            ),
            "resourceType": options.get("resource_type", "script"),
            "loadContext": options.get("load_context", "top-frame"),
            "frameUrl": (
                subject
                if options.get("subject_role") == "top"
                else options.get("frame_url", subject)
            ),
            "topUrl": (
                subject
                if options.get("subject_role") == "top"
                else options.get("top_url", subject)
            ),
        }
        for subject in subjects
    ]
    result = subprocess.run(
        [node, str(SIMULATOR)],
        input=json.dumps({"rules": webkit, "requests": requests}),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "ADBLOCK_AST_WBLOCK_ROOT": str(root)},
        check=False,
    )
    if result.returncode != 0:
        raise AdapterUnavailableError("wBlock WebKit simulator failed")
    try:
        value = json.loads(result.stdout)
    except (TypeError, ValueError) as error:
        raise AdapterUnavailableError(
            "wBlock WebKit simulator returned invalid JSON"
        ) from error
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("matches"), list)
        or len(value["matches"]) != len(subjects)
        or any(type(match) is not bool for match in value["matches"])
    ):
        raise AdapterUnavailableError(
            "wBlock WebKit simulator returned invalid JSON"
        )
    return {"matches": value["matches"]}


def runtime_match(
    binary: Path,
    compilation: Compilation,
    subjects: list[str],
    field: str,
) -> dict[str, Any]:
    if not compilation.runtime:
        return {"matches": [False for _ in subjects]}
    with tempfile.TemporaryDirectory(
        prefix="adblock-ast-wblock-runtime-"
    ) as value:
        temporary = Path(value)
        runtime = temporary / "runtime.txt"
        engine = temporary / "runtime.bin"
        runtime.write_text("\n".join(compilation.runtime) + "\n", encoding="utf-8")
        run_checked(
            [str(binary), "engine-build", "--out", str(engine), str(runtime)],
            text=True,
        )
        result = run_checked(
            [str(binary), "lookup", str(engine), *subjects],
            text=True,
        )
        matches: list[bool] = []
        try:
            payloads = [
                json.loads(line) for line in result.stdout.splitlines()
            ]
        except (TypeError, ValueError) as error:
            raise AdapterUnavailableError(
                "wBlock runtime returned invalid JSON"
            ) from error
        for payload in payloads:
            if not isinstance(payload, dict):
                raise AdapterUnavailableError(
                    "wBlock runtime returned invalid JSON"
                )
            value = payload.get(field)
            matches.append(bool(value))
        if len(matches) != len(subjects):
            raise AdapterUnavailableError(
                "wBlock runtime returned misaligned output"
            )
        return {"matches": matches}


def main() -> int:
    root = require_root("ADBLOCK_AST_WBLOCK_ROOT")
    require_head(root, EXPECTED_COMMIT)
    binary = build_wbe(root)

    def observe(request: dict[str, Any]) -> dict[str, Any]:
        compilation = compile_rule(
            binary,
            request["input"],
            request["options"].get("trusted") is True,
        )
        if request["stage"] == "recognize":
            if compilation.stats.get("rules") == 1:
                return accepted()
            reason = dropped_reason(compilation)
            if reason == "invalid regular expression":
                reason = "syntax-error"
            return rejected(reason)
        if request["stage"] == "compile":
            return compile_observation(compilation)
        if request["stage"] == "translate":
            result = compile_observation(compilation)
            if result != accepted():
                return result
            if not compilation.webkit:
                return rejected("no-native-rule")
            return accepted()
        if request["stage"] != "match":
            raise AdapterUnavailableError("unsupported wBlock stage")
        if request["options"].get("pipeline", "webkit") == "runtime":
            return runtime_match(
                binary,
                compilation,
                request["subjects"],
                request["options"].get("payload_field", "hide"),
            )
        return simulate(
            compilation.webkit,
            request["subjects"],
            request["options"],
            root,
        )

    run_adapter("wblock", observe)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdapterUnavailableError as error:
        print(f"wblock adapter unavailable: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError):
        print("wblock adapter unavailable: WBE child command failed", file=sys.stderr)
        raise SystemExit(1) from None
