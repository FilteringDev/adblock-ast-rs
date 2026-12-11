#!/usr/bin/env python3
"""Strict JSONL driver for local regex behavior oracle adapters."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Mapping, Sequence


PROTOCOL_VERSION = 1
MAX_LINE_BYTES = 64 * 1024
MAX_FIXTURE_BYTES = 1024 * 1024
MAX_FIXTURE_CASES = 10_000
MAX_SUBJECTS = 1024
MAX_STRING_BYTES = 16 * 1024
MAX_CASE_LENGTH = 1024
MAX_OPTIONS_KEYS = 128
MAX_JSON_DEPTH = 12
MAX_STDERR_BYTES = 4096
STDERR_PREVIEW_CHARS = 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
IDENTIFIER_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
STAGES = frozenset({"recognize", "compile", "translate", "match"})
FIXTURE_FIELDS = frozenset(
    {
        "schema",
        "id",
        "case",
        "adapter",
        "stage",
        "context",
        "input",
        "subjects",
        "options",
        "expected",
    }
)
RESPONSE_FIELDS = frozenset({"v", "id", "observation"})


class RegexOracleError(Exception):
    """A fixture, protocol, adapter, or execution failure."""


@dataclass(frozen=True)
class FixtureCase:
    """One validated regex oracle fixture."""

    id: str
    case: str
    adapter: str
    stage: str
    context: str
    input: str
    subjects: tuple[str, ...]
    options: dict[str, Any]
    expected: dict[str, Any]

    def request(self) -> dict[str, Any]:
        """Build the exact wire request for this fixture."""

        return {
            "v": PROTOCOL_VERSION,
            "id": self.id,
            "adapter": self.adapter,
            "stage": self.stage,
            "context": self.context,
            "input": self.input,
            "subjects": list(self.subjects),
            "options": self.options,
        }


@dataclass(frozen=True)
class AdapterExecutable:
    """A named adapter command."""

    name: str
    path: Path
    command: tuple[str, ...]


class _DuplicateObjectKey(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateObjectKey(key)
        result[key] = value
    return result


def _reject_nonfinite(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _load_json(text: str, context: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        raise RegexOracleError(f"{context}: malformed JSON") from error


def _is_control_text(value: str) -> bool:
    return any(
        ord(character) < 0x20
        or ord(character) == 0x7F
        or 0xD800 <= ord(character) <= 0xDFFF
        for character in value
    )


def _require_text(
    value: object,
    field: str,
    context: str,
    *,
    maximum: int = MAX_STRING_BYTES,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise RegexOracleError(
            f"{context}: field {field!r} must be a non-empty string"
        )
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise RegexOracleError(f"{context}: field {field!r} is not valid UTF-8") from error
    if len(encoded) > maximum:
        raise RegexOracleError(f"{context}: field {field!r} exceeds the size bound")
    if _is_control_text(value):
        raise RegexOracleError(
            f"{context}: field {field!r} contains a control character"
        )
    return value


def _validate_identifier(value: object, field: str, context: str) -> str:
    identifier = _require_text(value, field, context, maximum=128)
    if not IDENTIFIER_PATTERN.fullmatch(identifier):
        raise RegexOracleError(
            f"{context}: field {field!r} must match [a-z0-9._-]+"
        )
    return identifier


def _validate_json_value(
    value: object,
    context: str,
    *,
    depth: int = 0,
) -> None:
    if depth > MAX_JSON_DEPTH:
        raise RegexOracleError(f"{context}: JSON nesting exceeds the depth bound")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -(1 << 63) <= value < (1 << 63):
            raise RegexOracleError(f"{context}: integer exceeds the size bound")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RegexOracleError(f"{context}: number is not finite")
        return
    if isinstance(value, str):
        _require_text(value, "option value", context, allow_empty=True)
        return
    if isinstance(value, list):
        if len(value) > MAX_SUBJECTS:
            raise RegexOracleError(f"{context}: array exceeds the size bound")
        for item in value:
            _validate_json_value(item, context, depth=depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > MAX_OPTIONS_KEYS:
            raise RegexOracleError(f"{context}: object exceeds the key bound")
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise RegexOracleError(f"{context}: object keys must be non-empty strings")
            _require_text(key, "object key", context, maximum=128)
            _validate_json_value(item, context, depth=depth + 1)
        return
    raise RegexOracleError(f"{context}: option contains an unsupported JSON value")


def _validate_observation(
    value: object,
    stage: str,
    subject_count: int,
    context: str,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RegexOracleError(f"{context}: observation must be an object")
    if stage == "match":
        if set(value) != {"matches"}:
            raise RegexOracleError(
                f"{context}: match observation must contain only 'matches'"
            )
        matches = value["matches"]
        if (
            not isinstance(matches, list)
            or len(matches) != subject_count
            or any(type(match) is not bool for match in matches)
        ):
            raise RegexOracleError(
                f"{context}: matches must align with subjects and contain booleans"
            )
        return {"matches": list(matches)}

    fields = set(value)
    if fields not in ({"accepted"}, {"accepted", "reason"}):
        raise RegexOracleError(
            f"{context}: observation must contain accepted and optional reason"
        )
    accepted = value["accepted"]
    if type(accepted) is not bool:
        raise RegexOracleError(f"{context}: accepted must be a boolean")
    reason = value.get("reason")
    if accepted:
        if reason is not None:
            raise RegexOracleError(
                f"{context}: an accepted observation must not include reason"
            )
        return {"accepted": True}
    if reason is None:
        raise RegexOracleError(
            f"{context}: a rejected observation must include reason"
        )
    return {
        "accepted": False,
        "reason": _require_text(reason, "reason", context, maximum=MAX_CASE_LENGTH),
    }


def validate_fixture(value: object, context: str = "fixture") -> FixtureCase:
    """Validate and normalize one strict fixture object."""

    if not isinstance(value, dict):
        raise RegexOracleError(f"{context}: entry must be a JSON object")
    fields = set(value)
    if fields != FIXTURE_FIELDS:
        missing = sorted(FIXTURE_FIELDS - fields)
        if missing:
            raise RegexOracleError(f"{context}: missing field {missing[0]!r}")
        raise RegexOracleError(
            f"{context}: unknown field {sorted(fields - FIXTURE_FIELDS)[0]!r}"
        )
    schema = value["schema"]
    if type(schema) is not int or schema != 1:
        raise RegexOracleError(f"{context}: schema must be 1")
    identifier = _validate_identifier(value["id"], "id", context)
    case_name = _require_text(
        value["case"],
        "case",
        context,
        maximum=MAX_CASE_LENGTH,
    )
    adapter = _validate_identifier(value["adapter"], "adapter", context)
    stage = value["stage"]
    if not isinstance(stage, str) or stage not in STAGES:
        raise RegexOracleError(
            f"{context}: stage must be recognize, compile, translate, or match"
        )
    stage_context = _validate_identifier(value["context"], "context", context)
    input_value = value["input"]
    input_text = _require_text(
        input_value,
        "input",
        context,
        maximum=MAX_STRING_BYTES,
        allow_empty=True,
    )

    subjects_value = value["subjects"]
    if not isinstance(subjects_value, list) or len(subjects_value) > MAX_SUBJECTS:
        raise RegexOracleError(f"{context}: subjects must be a bounded array")
    subjects: list[str] = []
    for subject_index, subject in enumerate(subjects_value, start=1):
        subjects.append(
            _require_text(
                subject,
                f"subjects[{subject_index}]",
                context,
                allow_empty=True,
            )
        )
    if stage == "match":
        if not subjects:
            raise RegexOracleError(f"{context}: match requires at least one subject")
    elif subjects:
        raise RegexOracleError(
            f"{context}: {stage} must not include match subjects"
        )

    options = value["options"]
    if not isinstance(options, dict):
        raise RegexOracleError(f"{context}: options must be an object")
    _validate_json_value(options, f"{context}: options")
    expected = _validate_observation(
        value["expected"],
        stage,
        len(subjects),
        f"{context}: expected",
    )
    return FixtureCase(
        id=identifier,
        case=case_name,
        adapter=adapter,
        stage=stage,
        context=stage_context,
        input=input_text,
        subjects=tuple(subjects),
        options=options,
        expected=expected,
    )


def load_fixtures(path: Path) -> list[FixtureCase]:
    """Read strict UTF-8 JSONL fixtures and reject duplicate case IDs."""

    try:
        with path.open("rb") as fixture_file:
            data = fixture_file.read(MAX_FIXTURE_BYTES + 1)
    except FileNotFoundError as error:
        raise RegexOracleError("fixture file is unavailable") from error
    except OSError as error:
        raise RegexOracleError("fixture file could not be read") from error
    if not data:
        raise RegexOracleError("fixture file is empty")
    if len(data) > MAX_FIXTURE_BYTES:
        raise RegexOracleError("fixture file exceeds the size bound")
    if data.startswith(b"\xef\xbb\xbf"):
        raise RegexOracleError("fixture file must not contain a UTF-8 BOM")

    raw_lines = data.split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    if not raw_lines or len(raw_lines) > MAX_FIXTURE_CASES:
        raise RegexOracleError("fixture file has no cases or too many cases")

    fixtures: list[FixtureCase] = []
    seen_ids: set[str] = set()
    for line_number, raw_line in enumerate(raw_lines, start=1):
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        if not raw_line.strip():
            raise RegexOracleError(f"fixture line {line_number}: blank line")
        if len(raw_line) > MAX_LINE_BYTES:
            raise RegexOracleError(
                f"fixture line {line_number}: line exceeds the 64KiB cap"
            )
        if any(byte < 0x20 or byte == 0x7F for byte in raw_line):
            raise RegexOracleError(
                f"fixture line {line_number}: control byte is not allowed"
            )
        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError as error:
            raise RegexOracleError(
                f"fixture line {line_number}: invalid UTF-8"
            ) from error
        value = _load_json(text, f"fixture line {line_number}")
        fixture = validate_fixture(value, f"fixture line {line_number}")
        if fixture.id in seen_ids:
            raise RegexOracleError(
                f"fixture line {line_number}: duplicate id {fixture.id!r}"
            )
        seen_ids.add(fixture.id)
        fixtures.append(fixture)
    return fixtures


def parse_adapter(value: str) -> AdapterExecutable:
    """Parse one NAME=PATH executable or Python adapter."""

    if "=" not in value:
        raise RegexOracleError("adapter must use NAME=PATH")
    name, raw_path = value.split("=", 1)
    if not IDENTIFIER_PATTERN.fullmatch(name):
        raise RegexOracleError(
            "adapter name must match [a-z0-9._-]+"
        )
    if not raw_path:
        raise RegexOracleError(f"adapter {name!r} has no executable")
    try:
        path = Path(raw_path)
        if not path.is_file():
            raise RegexOracleError(
                f"adapter {name!r} executable is unavailable"
            )
        if os.access(path, os.X_OK):
            command = (os.fspath(path),)
        elif path.suffix == ".py":
            command = (sys.executable, os.fspath(path))
        elif path.suffix in {".js", ".mjs", ".cjs"}:
            node = shutil.which("node")
            if node is None:
                raise RegexOracleError(
                    f"adapter {name!r} requires an unavailable Node.js runtime"
                )
            command = (node, os.fspath(path))
        else:
            raise RegexOracleError(
                f"adapter {name!r} executable is unavailable"
            )
    except OSError as error:
        raise RegexOracleError(
            f"adapter {name!r} executable is unavailable"
        ) from error
    return AdapterExecutable(name=name, path=path, command=command)


def parse_adapters(values: Sequence[str]) -> dict[str, AdapterExecutable]:
    """Parse adapter specifications and reject duplicate names."""

    adapters: dict[str, AdapterExecutable] = {}
    for value in values:
        adapter = parse_adapter(value)
        if adapter.name in adapters:
            raise RegexOracleError(
                f"adapter {adapter.name!r} is configured more than once"
            )
        adapters[adapter.name] = adapter
    return adapters


def _sanitize_stderr(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    encoded: list[str] = []
    for character in text:
        codepoint = ord(character)
        if 0x20 <= codepoint < 0x7F:
            encoded.append(character)
        elif 0xA0 <= codepoint <= 0x10FFFF:
            encoded.append(character)
        elif codepoint <= 0xFF:
            encoded.append(f"\\x{codepoint:02x}")
        elif codepoint <= 0xFFFF:
            encoded.append(f"\\u{codepoint:04x}")
        else:
            encoded.append(f"\\U{codepoint:08x}")
    preview = "".join(encoded)
    if len(preview) > STDERR_PREVIEW_CHARS:
        preview = f"{preview[:STDERR_PREVIEW_CHARS]}..."
    return preview


class _AdapterProcess:
    def __init__(
        self,
        executable: AdapterExecutable,
        *,
        startup_timeout: float,
        case_timeout: float,
        environment: Mapping[str, str] | None,
    ) -> None:
        self.name = executable.name
        self.startup_timeout = startup_timeout
        self.case_timeout = case_timeout
        self._stdout_buffer = bytearray()
        self._stderr_buffer = bytearray()
        self._stderr_total = 0
        self._stderr_lock = threading.Lock()
        self._responses = 0
        try:
            self.process = subprocess.Popen(
                executable.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                env={
                    **os.environ,
                    **({} if environment is None else environment),
                },
            )
        except (OSError, ValueError) as error:
            raise RegexOracleError(
                f"adapter {self.name!r} could not be started"
            ) from error
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        assert self.process.stderr is not None
        self._stdin_fd = self.process.stdin.fileno()
        self._stdout_fd = self.process.stdout.fileno()
        os.set_blocking(self._stdin_fd, False)
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(self.process.stderr.fileno(),),
            name=f"regex-oracle-{self.name}-stderr",
            daemon=True,
        )
        self._stderr_thread.start()

    def _drain_stderr(self, file_descriptor: int) -> None:
        while True:
            try:
                chunk = os.read(file_descriptor, 4096)
            except OSError:
                break
            if not chunk:
                break
            with self._stderr_lock:
                self._stderr_total += len(chunk)
                remaining = MAX_STDERR_BYTES - len(self._stderr_buffer)
                if remaining > 0:
                    self._stderr_buffer.extend(chunk[:remaining])

    def _stderr_excerpt(self) -> str:
        with self._stderr_lock:
            data = bytes(self._stderr_buffer)
            total = self._stderr_total
        preview = _sanitize_stderr(data)
        if total > len(data):
            preview = f"{preview}...<stderr truncated>"
        return preview

    def _failure(self, message: str) -> RegexOracleError:
        stderr = self._stderr_excerpt()
        if stderr:
            message = f"{message}; stderr: {stderr}"
        return RegexOracleError(message)

    def _write_request(
        self,
        payload: bytes,
        deadline: float,
        timeout_kind: str,
    ) -> None:
        offset = 0
        while offset < len(payload):
            try:
                written = os.write(self._stdin_fd, payload[offset:])
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise self._failure(
                        f"adapter {self.name!r} {timeout_kind} timeout"
                    )
                _, writable, _ = select.select(
                    [],
                    [self._stdin_fd],
                    [],
                    remaining,
                )
                if not writable:
                    continue
                continue
            except BrokenPipeError as error:
                raise self._failure(
                    f"adapter {self.name!r} closed its input before a response"
                ) from error
            if written <= 0:
                raise self._failure(
                    f"adapter {self.name!r} could not receive the request"
                )
            offset += written

    def _extract_line(self) -> bytes | None:
        newline = self._stdout_buffer.find(b"\n")
        if newline < 0:
            if len(self._stdout_buffer) > MAX_LINE_BYTES:
                raise self._failure(
                    f"adapter {self.name!r} response exceeds the 64KiB cap"
                )
            return None
        if newline > MAX_LINE_BYTES:
            raise self._failure(
                f"adapter {self.name!r} response exceeds the 64KiB cap"
            )
        line = bytes(self._stdout_buffer[:newline])
        del self._stdout_buffer[: newline + 1]
        return line

    def _read_response_line(self, deadline: float, timeout_kind: str) -> bytes:
        while True:
            line = self._extract_line()
            if line is not None:
                return line
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self._failure(
                    f"adapter {self.name!r} {timeout_kind} timeout"
                )
            readable, _, _ = select.select(
                [self._stdout_fd],
                [],
                [],
                remaining,
            )
            if not readable:
                continue
            try:
                chunk = os.read(self._stdout_fd, 8192)
            except OSError as error:
                raise self._failure(
                    f"adapter {self.name!r} output could not be read"
                ) from error
            if not chunk:
                code = self.process.poll()
                detail = "closed its output" if code in (None, 0) else "exited nonzero"
                raise self._failure(
                    f"adapter {self.name!r} {detail} before a complete response"
                )
            self._stdout_buffer.extend(chunk)

    def _reject_extra_output(self) -> None:
        deadline = time.monotonic() + 0.02
        while True:
            if self._stdout_buffer:
                raise self._failure(
                    f"adapter {self.name!r} produced extra output"
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            readable, _, _ = select.select(
                [self._stdout_fd],
                [],
                [],
                remaining,
            )
            if not readable:
                break
            try:
                chunk = os.read(self._stdout_fd, 8192)
            except OSError as error:
                raise self._failure(
                    f"adapter {self.name!r} output could not be read"
                ) from error
            if not chunk:
                break
            self._stdout_buffer.extend(chunk)
        return_code = self.process.poll()
        if return_code is not None:
            if return_code == 0:
                detail = "exited after a response"
            else:
                detail = f"exited nonzero ({return_code})"
            raise self._failure(f"adapter {self.name!r} {detail}")

    def exchange(self, fixture: FixtureCase) -> dict[str, Any]:
        try:
            encoded = json.dumps(
                fixture.request(),
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as error:
            raise RegexOracleError(
                f"fixture {fixture.id!r}: request could not be encoded"
            ) from error
        if len(encoded) + 1 > MAX_LINE_BYTES:
            raise RegexOracleError(
                f"fixture {fixture.id!r}: request exceeds the 64KiB cap"
            )
        timeout = (
            self.startup_timeout
            if self._responses == 0
            else self.case_timeout
        )
        timeout_kind = "startup" if self._responses == 0 else "case"
        deadline = time.monotonic() + timeout
        self._write_request(encoded + b"\n", deadline, timeout_kind)
        raw_response = self._read_response_line(deadline, timeout_kind)
        self._responses += 1
        if not raw_response:
            raise self._failure(
                f"adapter {self.name!r} produced a blank response"
            )
        if any(byte < 0x20 or byte == 0x7F for byte in raw_response):
            raise self._failure(
                f"adapter {self.name!r} response contains a control byte"
            )
        try:
            response_text = raw_response.decode("utf-8")
        except UnicodeDecodeError as error:
            raise self._failure(
                f"adapter {self.name!r} response is not valid UTF-8"
            ) from error
        try:
            response = _load_json(
                response_text,
                f"fixture {fixture.id!r}: adapter {self.name!r} response",
            )
        except RegexOracleError as error:
            raise self._failure(
                f"adapter {self.name!r} response is malformed JSON"
            ) from error
        if not isinstance(response, dict) or set(response) != RESPONSE_FIELDS:
            raise self._failure(
                f"adapter {self.name!r} response has an invalid envelope"
            )
        if type(response["v"]) is not int or response["v"] != PROTOCOL_VERSION:
            raise self._failure(
                f"adapter {self.name!r} response has the wrong protocol version"
            )
        if response["id"] != fixture.id:
            raise self._failure(
                f"adapter {self.name!r} response has the wrong case id"
            )
        observation = _validate_observation(
            response["observation"],
            fixture.stage,
            len(fixture.subjects),
            f"fixture {fixture.id!r}: adapter {self.name!r} response",
        )
        self._reject_extra_output()
        return observation

    def finish(self) -> None:
        try:
            self.process.stdin.close()
        except OSError:
            pass
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            if self._stdout_buffer:
                raise self._failure(
                    f"adapter {self.name!r} produced extra output"
                )
            readable, _, _ = select.select(
                [self._stdout_fd],
                [],
                [],
                min(0.02, deadline - time.monotonic()),
            )
            if readable:
                try:
                    chunk = os.read(self._stdout_fd, 8192)
                except OSError:
                    break
                if chunk:
                    self._stdout_buffer.extend(chunk)
                    continue
                break
            if self.process.poll() is not None:
                break
        try:
            return_code = self.process.wait(
                timeout=max(0.0, deadline - time.monotonic())
            )
        except subprocess.TimeoutExpired as error:
            raise self._failure(
                f"adapter {self.name!r} did not exit after its input closed"
            ) from error
        if return_code != 0:
            raise self._failure(
                f"adapter {self.name!r} exited nonzero ({return_code})"
            )

    def terminate(self) -> None:
        process_id = self.process.pid
        try:
            os.killpg(process_id, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        try:
            self.process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                pass
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        self._stderr_thread.join(timeout=0.25)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def run_fixtures(
    fixtures: Sequence[FixtureCase],
    adapters: Mapping[str, AdapterExecutable],
    *,
    startup_timeout: float = 30.0,
    case_timeout: float = 5.0,
    environment: Mapping[str, str] | None = None,
    reports: list[dict[str, Any]] | None = None,
) -> None:
    """Run fixtures against named persistent adapters in source order."""

    if not fixtures:
        raise RegexOracleError("no fixtures were supplied")
    if (
        not math.isfinite(startup_timeout)
        or not math.isfinite(case_timeout)
        or startup_timeout <= 0
        or case_timeout <= 0
    ):
        raise RegexOracleError("timeouts must be positive")
    for fixture in fixtures:
        if fixture.adapter not in adapters:
            raise RegexOracleError(
                f"fixture {fixture.id!r}: adapter {fixture.adapter!r} is unavailable"
            )

    processes: dict[str, _AdapterProcess] = {}
    try:
        for fixture in fixtures:
            process = processes.get(fixture.adapter)
            if process is None:
                process = _AdapterProcess(
                    adapters[fixture.adapter],
                    startup_timeout=startup_timeout,
                    case_timeout=case_timeout,
                    environment=environment,
                )
                processes[fixture.adapter] = process
            observation = process.exchange(fixture)
            if observation != fixture.expected:
                if reports is not None:
                    reports.append(
                        {
                            "schema": PROTOCOL_VERSION,
                            "id": fixture.id,
                            "adapter": fixture.adapter,
                            "stage": fixture.stage,
                            "expected": fixture.expected,
                            "observation": observation,
                            "status": "mismatch",
                        }
                    )
                raise RegexOracleError(
                    f"fixture {fixture.id!r}: observation mismatch for "
                    f"adapter {fixture.adapter!r}"
                )
            if reports is not None:
                reports.append(
                    {
                        "schema": PROTOCOL_VERSION,
                        "id": fixture.id,
                        "adapter": fixture.adapter,
                        "stage": fixture.stage,
                        "expected": fixture.expected,
                        "observation": observation,
                        "status": "matched",
                    }
                )
        for process in processes.values():
            process.finish()
    finally:
        for process in processes.values():
            process.terminate()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run strict JSONL fixtures against persistent regex oracle adapters."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser(
        "run",
        help="run a fixture corpus against local adapter executables",
    )
    run_parser.add_argument("--fixtures", type=Path, required=True)
    run_parser.add_argument(
        "--adapter",
        action="append",
        default=[],
        metavar="NAME=PATH",
        required=True,
    )
    run_parser.add_argument(
        "--startup-timeout",
        type=float,
        default=30.0,
        help="seconds allowed for the first response from each adapter",
    )
    run_parser.add_argument(
        "--case-timeout",
        type=float,
        default=5.0,
        help="seconds allowed for each later response",
    )
    run_parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="write normalized per-case observations as bounded JSONL",
    )
    return parser


def _write_report(
    path: Path,
    reports: Sequence[dict[str, Any]],
    *,
    failed: bool,
) -> None:
    records = list(reports)
    if not records or failed:
        records.append(
            {
                "schema": PROTOCOL_VERSION,
                "status": "failed",
                "observations": len(reports),
            }
        )
    encoded = "".join(
        json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        for record in records
    ).encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        raise RegexOracleError("observation report exceeds the size bound")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded)
    except OSError as error:
        raise RegexOracleError("observation report could not be written") from error


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line interface."""

    arguments = _parser().parse_args(argv)
    reports: list[dict[str, Any]] = []
    failed = False
    try:
        if arguments.command != "run":
            raise AssertionError("argparse accepted an unknown command")
        fixtures = load_fixtures(arguments.fixtures)
        adapters = parse_adapters(arguments.adapter)
        run_fixtures(
            fixtures,
            adapters,
            startup_timeout=arguments.startup_timeout,
            case_timeout=arguments.case_timeout,
            reports=reports,
        )
    except RegexOracleError as error:
        failed = True
        print(f"regex-oracle: {error}", file=sys.stderr)
        if arguments.report is not None:
            try:
                _write_report(arguments.report, reports, failed=True)
            except RegexOracleError as report_error:
                print(f"regex-oracle: {report_error}", file=sys.stderr)
        return 1
    if arguments.report is not None:
        try:
            _write_report(arguments.report, reports, failed=failed)
        except RegexOracleError as error:
            print(f"regex-oracle: {error}", file=sys.stderr)
            return 1
    print(
        f"regex oracle fixtures: verified "
        f"({len(fixtures)} cases, {len(adapters)} adapters)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
