#!/usr/bin/env python3
"""Fixture-self adapter for extended-CSS protocol contract tests."""

from __future__ import annotations

import json
import sys


for raw_line in sys.stdin.buffer:
    request = json.loads(raw_line)
    options = request.get("options")
    observation = options.get("observation") if isinstance(options, dict) else None
    response = {
        "v": 1,
        "id": request.get("id"),
        "observation": observation,
    }
    sys.stdout.write(
        json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    sys.stdout.flush()
