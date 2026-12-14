#!/usr/bin/env python3
"""Build once and observe Brave's typed cosmetic parser in an isolated temp crate."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


root_value = os.environ.get("ADBLOCK_AST_EXTCSS_BRAVE_ROOT")
if not root_value:
    raise SystemExit("ADBLOCK_AST_EXTCSS_BRAVE_ROOT is required")
root = Path(root_value).resolve()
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
        ["cargo", "build", "--quiet", "--manifest-path", str(crate / "Cargo.toml")],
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
