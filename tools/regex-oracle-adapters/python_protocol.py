#!/usr/bin/env python3
"""Persistent Python adapter protocol helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable


class AdapterUnavailableError(RuntimeError):
    """The configured adapter checkout or runtime is unavailable."""


def require_root(environment: str) -> Path:
    value = os.environ.get(environment)
    if not value:
        raise AdapterUnavailableError(f"{environment} is not set")
    root = Path(value)
    if not root.is_dir():
        raise AdapterUnavailableError(f"{environment} checkout is unavailable")
    return root


def require_head(root: Path, expected: str) -> None:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0 or result.stdout.strip() != expected:
        raise AdapterUnavailableError("oracle checkout HEAD does not match its pin")


def run_adapter(
    adapter: str,
    observe: Callable[[dict[str, Any]], dict[str, Any]],
) -> None:
    for raw in sys.stdin.buffer:
        if raw in {b"\n", b"\r\n"}:
            raise AdapterUnavailableError("blank adapter request")
        request = json.loads(raw)
        if (
            request.get("v") != 1
            or not isinstance(request.get("id"), str)
            or request.get("adapter") != adapter
        ):
            raise AdapterUnavailableError("invalid adapter request envelope")
        response = {
            "v": 1,
            "id": request["id"],
            "observation": observe(request),
        }
        sys.stdout.write(
            json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
        )
        sys.stdout.flush()


def accepted() -> dict[str, Any]:
    return {"accepted": True}


def rejected(reason: str) -> dict[str, Any]:
    return {"accepted": False, "reason": reason}
