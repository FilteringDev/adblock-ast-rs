"""Check hard-coded oracle adapter facts against admitted manifests."""

from __future__ import annotations

import re
from pathlib import Path

if __package__:
    from .reference_check_common import OracleAdapterCheckError
    from .reference_check_manifest import load_oracle_manifest
else:
    from reference_check_common import OracleAdapterCheckError
    from reference_check_manifest import load_oracle_manifest


COMMIT_CONSTANT_PATTERN = re.compile(
    r"\b[A-Z][A-Z0-9_]*COMMIT\s*=\s*[\"']([0-9a-f]{40})[\"']"
)
REQUIRE_HEAD_PATTERN = re.compile(
    r"\brequireHead\([^,]+,\s*[\"']([0-9a-f]{40})[\"']"
)
BLOB_CONSTANT_PATTERN = re.compile(
    r"\b[A-Z][A-Z0-9_]*BLOB\s*=\s*[\"']([0-9a-f]{40})[\"']"
)
RUNTIME_CONSTANT_PATTERN = re.compile(
    r"\bEXPECTED_(RUST|NODE|GO|SWIFT)\s*=\s*[\"']([^\"']+)[\"']"
)
RUNTIME_PREFIX = {"node": "v", "go": "go"}


def _read_adapter(path: Path) -> str:
    try:
        contents = path.read_bytes()
    except OSError as error:
        raise OracleAdapterCheckError(
            f"oracle adapter could not be read: {path.name}"
        ) from error
    if len(contents) > 1_000_000:
        raise OracleAdapterCheckError(
            f"oracle adapter exceeds the size limit: {path.name}"
        )
    try:
        return contents.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OracleAdapterCheckError(
            f"oracle adapter is not UTF-8: {path.name}"
        ) from error


def _normalize_runtime(runtime: str, value: str) -> str:
    prefix = RUNTIME_PREFIX.get(runtime)
    if prefix is not None and value.startswith(prefix):
        return value[len(prefix) :]
    return value


def check_oracle_adapters(manifest_path: Path, adapters_directory: Path) -> None:
    """Reject adapter pin constants absent from the admitted manifest."""

    try:
        sources = load_oracle_manifest(manifest_path)
    except (OSError, ValueError) as error:
        raise OracleAdapterCheckError(
            "oracle adapter manifest could not be read"
        ) from error
    if not adapters_directory.is_dir():
        raise OracleAdapterCheckError("oracle adapter directory is unavailable")

    expected_commits = {
        commit
        for source in sources
        for commit in (source.commit, *(item.commit for item in source.submodules))
    }
    expected_blobs = {
        blob.sha
        for source in sources
        for blob in source.blobs
    }
    expected_runtimes = {
        runtime: {
            version
            for source in sources
            for item_runtime, version in [
                (source.runtime, source.runtime_version),
                *[
                    (item.name, item.version)
                    for item in source.additional_runtimes
                ],
            ]
            if item_runtime == runtime and version is not None
        }
        for runtime in ("rust", "node", "go", "swift")
    }

    adapter_paths = sorted(
        path
        for path in adapters_directory.iterdir()
        if path.is_file() and path.suffix in {".py", ".mjs", ".js"}
    )
    if not adapter_paths:
        raise OracleAdapterCheckError("oracle adapter directory is empty")

    pin_count = 0
    for adapter_path in adapter_paths:
        text = _read_adapter(adapter_path)
        commits = {
            *COMMIT_CONSTANT_PATTERN.findall(text),
            *REQUIRE_HEAD_PATTERN.findall(text),
        }
        pin_count += len(commits)
        unexpected_commit = next(
            (commit for commit in commits if commit not in expected_commits),
            None,
        )
        if unexpected_commit is not None:
            raise OracleAdapterCheckError(
                f"adapter pin is absent from manifest: "
                f"{adapter_path.name} {unexpected_commit}"
            )

        unexpected_blob = next(
            (
                blob
                for blob in BLOB_CONSTANT_PATTERN.findall(text)
                if blob not in expected_blobs
            ),
            None,
        )
        if unexpected_blob is not None:
            raise OracleAdapterCheckError(
                f"adapter blob is absent from manifest: "
                f"{adapter_path.name} {unexpected_blob}"
            )

        for runtime_name, value in RUNTIME_CONSTANT_PATTERN.findall(text):
            runtime = runtime_name.lower()
            normalized = _normalize_runtime(runtime, value)
            if normalized not in expected_runtimes[runtime]:
                raise OracleAdapterCheckError(
                    f"adapter runtime is absent from manifest: "
                    f"{adapter_path.name} {runtime} {value}"
                )

    if pin_count == 0:
        raise OracleAdapterCheckError(
            "oracle adapter directory contains no exact pin constants"
        )
