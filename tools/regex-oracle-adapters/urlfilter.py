#!/usr/bin/env python3
"""Pinned AdGuard Go urlfilter adapter."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from python_protocol import AdapterUnavailableError, require_head, require_root


EXPECTED_COMMIT = "358b7cfe46894b5d3a9ed6bd9273f8029bc159ac"
EXPECTED_GO = "go1.26.5"
WORKER = Path(__file__).with_name("urlfilter_worker.go")


def build_worker(root: Path, temporary: Path) -> Path:
    go = shutil.which("go")
    if go is None:
        raise AdapterUnavailableError("Go runtime is unavailable")
    version = subprocess.run(
        [go, "version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if version.returncode != 0 or re.search(
        rf"\b{re.escape(EXPECTED_GO)}\b", version.stdout
    ) is None:
        raise AdapterUnavailableError("Go runtime version does not match its pin")

    (temporary / "main.go").write_bytes(WORKER.read_bytes())
    (temporary / "go.mod").write_text(
        "\n".join(
            [
                "module adblock-ast-urlfilter-oracle",
                "",
                "go 1.26.5",
                "",
                "require github.com/AdguardTeam/urlfilter v0.0.0",
                "",
                f"replace github.com/AdguardTeam/urlfilter => {root.as_posix()}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(
        [go, "mod", "tidy"],
        cwd=temporary,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
    )
    output = temporary / "urlfilter-oracle"
    subprocess.run(
        [go, "build", "-o", str(output), "."],
        cwd=temporary,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
    )
    return output


def main() -> int:
    root = require_root("ADBLOCK_AST_URLFILTER_ROOT")
    require_head(root, EXPECTED_COMMIT)
    with tempfile.TemporaryDirectory(prefix="adblock-ast-urlfilter-oracle-") as value:
        temporary = Path(value)
        worker = build_worker(root, temporary)
        process = subprocess.Popen(
            [str(worker)],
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
                        "Go urlfilter worker closed its output"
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
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdapterUnavailableError as error:
        print(f"urlfilter adapter unavailable: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError):
        print("urlfilter adapter unavailable: Go worker build failed", file=sys.stderr)
        raise SystemExit(1) from None
