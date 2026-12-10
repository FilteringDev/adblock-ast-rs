#!/usr/bin/env python3
"""Focused protocol adapter used by the regex oracle tooling tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def expected_observation(request: dict[str, object]) -> dict[str, object]:
    stage = request["stage"]
    options = request["options"]
    if stage == "match":
        if isinstance(options, dict) and "fixture_matches" in options:
            return {"matches": options["fixture_matches"]}
        subjects = request["subjects"]
        pattern = request["input"]
        assert isinstance(subjects, list)
        assert isinstance(pattern, str)
        try:
            compiled = re.compile(pattern)
        except re.error:
            return {"matches": [False for _ in subjects]}
        return {"matches": [compiled.search(subject) is not None for subject in subjects]}
    if isinstance(options, dict):
        behavior = options.get("fixture_behavior")
        if behavior == "reject":
            return {
                "accepted": False,
                "reason": options.get("fixture_reason", "fixture rejection"),
            }
    return {"accepted": True}


def write_line(value: object) -> None:
    sys.stdout.write(
        json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    sys.stdout.flush()


def response_for(request: dict[str, object], mode: str) -> dict[str, object]:
    if mode == "wrong-id":
        response_id = "wrong.id"
    else:
        response_id = request["id"]

    if mode == "rejected":
        observation: object = {
            "accepted": False,
            "reason": "fixture rejection",
        }
    elif mode == "accepted":
        observation = {"accepted": True}
    else:
        observation = expected_observation(request)
    return {"v": 1, "id": response_id, "observation": observation}


def record_request(raw: bytes) -> None:
    output = os.environ.get("REGEX_ORACLE_FAKE_REQUEST_LOG")
    if not output:
        return
    with Path(output).open("ab") as log_file:
        log_file.write(raw + b"\n")


def main() -> int:
    mode = os.environ.get("REGEX_ORACLE_FAKE_MODE", "fixture")
    if mode == "startup-timeout":
        time.sleep(60)
        return 0
    if mode == "timeout":
        child_file = os.environ.get("REGEX_ORACLE_FAKE_CHILD_PID_FILE")
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"]
        )
        if child_file:
            Path(child_file).write_text(f"{child.pid}\n", encoding="ascii")

    for raw_line in sys.stdin.buffer:
        raw = raw_line.rstrip(b"\n")
        record_request(raw)
        try:
            request = json.loads(raw)
        except (UnicodeError, ValueError):
            request = {"id": "malformed.input"}
        assert isinstance(request, dict)

        if mode in {"malformed-json", "stderr-malformed"}:
            if mode == "stderr-malformed":
                sys.stderr.write(
                    "\x1b[31mfake diagnostic\x1b[0m " + "x" * 70_000
                )
                sys.stderr.flush()
            sys.stdout.write("{not-json}\n")
            sys.stdout.flush()
            continue
        if mode == "output-cap":
            sys.stdout.write("x" * (64 * 1024 + 1))
            sys.stdout.flush()
            continue
        if mode == "truncated":
            sys.stdout.write('{"v":1,"id":')
            sys.stdout.flush()
            return 0
        if mode == "timeout":
            time.sleep(60)
            continue
        if mode == "stderr":
            sys.stderr.write("\x1b[31mfake diagnostic\x1b[0m " + "x" * 70_000)
            sys.stderr.flush()

        response = response_for(request, mode)
        write_line(response)
        if mode == "extra-line":
            write_line(
                {
                    "v": 1,
                    "id": "extra.line",
                    "observation": {"accepted": True},
                }
            )
        if mode == "extra-line-delayed":
            time.sleep(0.1)
            write_line(
                {
                    "v": 1,
                    "id": "extra.delayed",
                    "observation": {"accepted": True},
                }
            )
        if mode == "nonzero":
            return 7
    if mode == "shutdown-timeout":
        time.sleep(60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
